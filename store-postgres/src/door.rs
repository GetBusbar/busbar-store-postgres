// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the PostgreSQL store on the store kind (`busbar_plugin_abi::Store`, IF §8.1). Every method
//! decodes its request records, takes one connection through the host's Need steps (OPEN, STARTTLS, WRITE,
//! READ, CLOSE: core owns the socket, its pool and its TLS), runs M1 over it and writes the answer records.
//!
//! Round 31: `open` is this store's migration. It settles the settings bag, runs the 1.5.5 data step
//! (`migrate::data`: one marker read when the store is current, nothing written then), asks the recoverable
//! gate (`h.migrate_admit`) before the first data, DDL or marker write, and only then admits the native store.
//! The wire `check` declares every endpoint the url names (TRANSPORT-SECURITY-POLICY §2, §5: the store applies
//! no loopback, unix or plaintext rule of its own; core judges what it is told).

use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{level, Digest, Hash, Host, HostExt};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::need::{egress, need_flag};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{endpoint_purpose, settled, Full, Out, Reply, Writer};
use busbar_plugin_abi::{store, Store};

use crate::native::{self, Failure, Info, Page, Read};
use crate::{requests, settings, ConnectionSettings, Session};

/// The JSON Schema of the settings bag. It covers every shape `open` accepts (round 31): the current one and a
/// 1.5.x bag, whose other keys the store drops and states back through CONFIG.
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// The answer's own bound: one `read` or `scan` page may carry up to the store ceiling (16 MiB), which a
/// scan page stops short of ([`native::ANSWER_MAX`]).
const OUT_MAX: u64 = native::ANSWER_MAX as u64;

/// One instance: one PostgreSQL dataset reached over the host's connections.
pub struct PostgresStore {
    store: ConnectionSettings,
    info: Info,
    /// The canonical bag `open` converted an older one to; `settled` states it back to core.
    canonical: Option<crate::secure::SecureVec>,
}

/// The refusal of a settings bag that does not parse.
fn config_fail(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// A connect failure: the policy's own text (BUSBAR-3142) is the operator's to read; everything else is
/// the fixed words (no server text, no settings value).
fn connect_fail(text: String) -> Fail {
    if text.contains("BUSBAR-3142") {
        Fail::refused_because(refused::R_CONFIG, text)
    } else {
        Fail::failed_because(failed::F_UNAVAILABLE, "postgres connection unavailable")
    }
}

impl PostgresStore {
    /// One connection for one op.
    async fn session(&self, h: &'static Host) -> Result<Session, Fail> {
        Session::open(h, self.store.shared())
            .await
            .map_err(|_| Fail::from(Failure::Unavailable))
    }
}

impl Open for PostgresStore {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let parsed = config.with(settings::parse).map_err(config_fail)?;
        for key in &parsed.dropped {
            h.log(
                level::WARN,
                &format!(
                    "removed settings `{key}`: busbar 1.5.5's postgres store read only `url`, so \
                     this key never had an effect"
                ),
            );
        }
        let store = parsed.store;
        let mut s = Session::open(h, store.shared())
            .await
            .map_err(connect_fail)?;
        let admitted = async {
            // The 1.5.5 data step: a current store returns at once; a 1.5.5 or empty one is migrated or
            // created, bound to its schema, before the admission.
            crate::migrate::data(&mut s, h).await?;
            native::open(&mut s).await.map_err(Fail::from)
        }
        .await;
        s.close().await;
        Ok(PostgresStore {
            store,
            info: admitted?,
            canonical: parsed.canonical,
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => settled::config(w, bag),
            None => Ok(()),
        }
    }

    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let parsed = settings::parse(config).map_err(config_fail)?;
        for endpoint in &parsed.store.shared().config.endpoints {
            ends.open(
                &endpoint.address,
                tls_of(endpoint, &parsed.store),
                egress::OPERATOR_INFRASTRUCTURE,
            );
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        // `FB_ATOMIC_COMMIT` (M17): `native::commit` runs the candidate as one READ COMMITTED transaction: the
        // per-namespace locks, the slot row, the fences, the guard and every predicate are read under the locks
        // before any write, and the slot row, the mutations and the generations are written in that transaction and
        // made durable by its one COMMIT. An error, a dropped transaction or a lost connection rolls it back. The
        // native crash case (`tests/crash_host.rs`) cuts a commit after each of its native writes.
        d.facts(store::FB_ATOMIC_COMMIT)
            .schema(SETTINGS_SCHEMA)
            .max_out(OUT_MAX)
            .ref_path("/url")
            .endpoint_path(endpoint_purpose::FETCH, "/url");
    }
}

/// The TLS mode an endpoint's OPEN states: in-band (SSLRequest, then STARTTLS) for every `sslmode` that
/// asks for TLS, none for `sslmode=disable` and for a `unix:` path.
pub(crate) fn tls_of(endpoint: &crate::pgwire::Endpoint, store: &ConnectionSettings) -> u32 {
    if endpoint.unix || store.shared().config.ssl == crate::pgwire::SslMode::Plain {
        need_flag::TLS_NONE
    } else {
        need_flag::TLS_INBAND
    }
}

impl Store for PostgresStore {
    async fn read(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let request = req.with(requests::decode_read)?;
        let mut s = self.session(h).await?;
        let answer = native::read(&mut s, h, self.info, request).await;
        s.close().await;
        let mut reply = Reply::new();
        match answer? {
            Read::GuardFailed { observed_at } => {
                reply.put_pod(
                    store::tag::READ_DONE,
                    &store::ReadDone {
                        code: store::READ_TIME_GUARD_FAILED,
                        _r: 0,
                        observed_at,
                        authority: self.info.authority,
                    },
                )?;
            }
            Read::Values {
                observed_at,
                values,
            } => {
                reply.put_pod(
                    store::tag::READ_DONE,
                    &store::ReadDone {
                        code: store::READ_VALUES,
                        _r: 0,
                        observed_at,
                        authority: self.info.authority,
                    },
                )?;
                for value in values {
                    match value {
                        Some(value) => reply.put_pod_tail(
                            store::tag::VALUE,
                            &store::ValueRec { found: 1, _r: 0 },
                            &value,
                        )?,
                        None => reply
                            .put_pod(store::tag::VALUE, &store::ValueRec { found: 0, _r: 0 })?,
                    }
                }
            }
        }
        Ok(reply)
    }

    async fn scan(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let request = req.with(requests::decode_scan)?;
        let mut s = self.session(h).await?;
        let answer = native::scan(&mut s, h, self.info, request).await;
        s.close().await;
        let mut reply = Reply::new();
        match answer? {
            Page::Stale { generation } => {
                reply.put_pod(
                    store::tag::SCAN_DONE,
                    &store::ScanDone {
                        code: store::SCAN_STALE,
                        continuation: store::SCAN_EXHAUSTED,
                        generation,
                    },
                )?;
            }
            Page::Rows {
                generation,
                rows,
                more,
            } => {
                reply.put_pod(
                    store::tag::SCAN_DONE,
                    &store::ScanDone {
                        code: store::SCAN_PAGE,
                        continuation: if more {
                            store::SCAN_CONTINUE
                        } else {
                            store::SCAN_EXHAUSTED
                        },
                        generation,
                    },
                )?;
                let mut scratch = busbar_plugin_abi::secure::SecureVec::new();
                for (key, value) in &rows {
                    busbar_plugin_abi::kinds::store::plumbing::write_row(
                        &mut reply,
                        &mut scratch,
                        key,
                        value,
                    )
                    .map_err(|e| match e {
                        busbar_plugin_abi::kinds::store::plumbing::RowErr::Full(e) => Fail::from(e),
                        _ => Fail::failed(failed::F_LIMIT),
                    })?;
                }
                if more {
                    if let Some((last, _)) = rows.last() {
                        reply.put(store::tag::NEXT, last)?;
                    }
                }
            }
        }
        Ok(reply)
    }

    async fn commit(&self, h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
        // The candidate's fingerprint: the digest of exactly what core sent. A retry of the same candidate
        // is the same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
        let (request, fp) = cand.with(|bytes| {
            let request = requests::decode_commit(bytes)?;
            let mut digest = Digest::empty();
            h.digest_into(Hash::Sha256, bytes, &mut digest)?;
            let fp = <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
                Fail::failed_because(failed::F_INTERNAL, "the host's SHA-256 is not 32 bytes")
            })?;
            Ok::<_, Fail>((request, fp))
        })?;
        let mut s = self.session(h).await?;
        let answer = native::commit(&mut s, h, self.info, fp, request).await;
        s.close().await;
        let mut reply = Reply::new();
        reply.put_pod(store::tag::COMMITTED, &answer?)?;
        Ok(reply)
    }

    async fn clock(&self, h: &'static Host, dataset: ChainBytes) -> Result<Reply, Fail> {
        let dataset = dataset.with(|bytes| {
            requests::admit(bytes)?;
            <[u8; 16]>::try_from(bytes)
                .map_err(|_| Fail::refused_because(refused::R_INVALID, "a dataset is 16 bytes"))
        })?;
        let mut s = self.session(h).await?;
        let answer = native::clock(&mut s, self.info, dataset).await;
        s.close().await;
        let mut reply = Reply::new();
        reply.put_pod(store::tag::CLOCK, &answer?)?;
        Ok(reply)
    }

    fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(store::tag::INFO, &self.info.rec())?;
        Ok(())
    }
}

busbar_plugin_abi::plugin!(Store, PostgresStore, former_names: "postgres,busbar-store-postgres-plugin");
