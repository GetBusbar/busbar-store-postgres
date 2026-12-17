// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the PostgreSQL store on the typed store trait (`busbar_plugin_sdk::typed::store::Store`, IF §8.1).
//! Every method copies what it must keep across awaits out of its request view, takes one connection through the
//! host's Need steps (OPEN, STARTTLS, WRITE, READ, CLOSE: core owns the socket, its pool and its TLS), runs M1 over
//! it and writes the answer.
//!
//! Round 31: `open` is this store's migration. It settles the settings bag, `opened` runs the 1.5.5 data step
//! (`migrate::data`: one marker read when the store is current, nothing written then), asks the recoverable
//! gate (`migrate_admit`) before the first data, DDL or marker write, and only then admits the native store.
//! The wire `check` declares every endpoint the url names (TRANSPORT-SECURITY-POLICY §2, §5: the store applies
//! no loopback, unix or plaintext rule of its own; core judges what it is told).

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::need::need_flag;
use busbar_plugin_sdk::typed::endpoint_purpose;
use busbar_plugin_sdk::typed::store::{
    ClockRec, CommitReq, Committed, InfoRec, ReadReq, Rows, ScanReq, Store, Values,
    READ_TIME_GUARD_FAILED, READ_VALUES, SCAN_CONTINUE, SCAN_EXHAUSTED, SCAN_PAGE, SCAN_STALE,
};
use busbar_plugin_sdk::typed::store::{ReadDone, ScanDone};
use busbar_plugin_sdk::typed::{egress, Ctx, Describe, Endpoints, Full, Plugin, Settled};

use crate::native::{self, Info, Page, Read};
use crate::{settings, ConnectionSettings, Session};

/// The JSON Schema of the settings bag. It covers every shape `open` accepts (round 31): the current one and a
/// 1.5.x bag, whose other keys the store drops and states back through CONFIG.
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// The answer's own bound: one `read` or `scan` page may carry up to the store ceiling (16 MiB), which a
/// scan page stops short of ([`native::ANSWER_MAX`]).
const OUT_MAX: u64 = native::ANSWER_MAX as u64;

/// One instance: one PostgreSQL dataset reached over the host's connections.
pub struct PostgresStore {
    store: ConnectionSettings,
    /// The dataset `opened` admitted.
    info: Option<Info>,
    /// The canonical bag `open` converted an older one to; `settled` states it back to core.
    canonical: Option<crate::secure::SecureVec>,
}

/// The refusal of a settings bag that does not parse.
fn config_fail(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// A connect failure: a transport-policy refusal on every endpoint (BUSBAR-3142, known by its kind,
/// never by its text) is the store's own text, the operator's to read; everything else is the fixed
/// words (no server text, no settings value) in the Fail, and the cause (each endpoint's SQLSTATE or
/// transport error, its password redacted, its control characters escaped, bounded) in the host's log
/// at WARN, so a refused role or a full server is not only "unavailable".
fn connect_fail(cx: Ctx<'static>, fail: crate::ConnectFail) -> Fail {
    if fail.policy {
        Fail::refused_because(refused::R_CONFIG, fail.text)
    } else {
        cx.services().log(level::WARN, &fail.text);
        Fail::failed_because(failed::F_UNAVAILABLE, "postgres connection unavailable")
    }
}

/// The report line for one dropped settings key. The key is the bag's, decoded from JSON escapes, so
/// its control characters are escaped (and its length bounded) as every other operator-log text is:
/// a key cannot write terminal escapes or forged lines into the operator's log.
pub(crate) fn dropped_line(key: &str) -> String {
    format!(
        "removed settings `{}`: busbar 1.5.5's postgres store read only `url`, so this key never \
         had an effect",
        crate::escape_and_bound_error(key)
    )
}

impl PostgresStore {
    /// One connection for one op.
    async fn session(&self, cx: Ctx<'static>) -> Result<Session, Fail> {
        Session::open(cx, self.store.shared())
            .await
            .map_err(|fail| connect_fail(cx, fail))
    }

    fn info_of(&self) -> Result<Info, Fail> {
        self.info.ok_or_else(|| {
            Fail::failed_because(failed::F_INTERNAL, "the postgres store is not open")
        })
    }
}

impl Plugin for PostgresStore {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, config: &[u8]) -> Result<Self, Fail> {
        let parsed = settings::parse(config).map_err(config_fail)?;
        for key in &parsed.dropped {
            cx.services().log(level::WARN, &dropped_line(key));
        }
        Ok(PostgresStore {
            store: parsed.store,
            info: None,
            canonical: parsed.canonical,
        })
    }

    async fn opened(self, cx: Ctx<'static>) -> Result<Self, Fail> {
        let mut s = Session::open(cx, self.store.shared())
            .await
            .map_err(|fail| connect_fail(cx, fail))?;
        let admitted = async {
            // The 1.5.5 data step: a current store returns at once; a 1.5.5 or empty one is migrated or
            // created, bound to its schema, before the admission.
            crate::migrate::data(&mut s, cx).await?;
            native::open(&mut s).await.map_err(Fail::from)
        }
        .await;
        s.close().await;
        Ok(PostgresStore {
            info: Some(admitted?),
            ..self
        })
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => out.config(bag),
            None => Ok(()),
        }
    }

    fn check(_cx: Ctx<'static>, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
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
        // `ATOMIC_COMMIT` (M17): `native::commit` runs the candidate as one READ COMMITTED transaction: the
        // per-namespace locks, the slot row, the fences, the guard and every predicate are read under the locks
        // before any write, and the slot row, the mutations and the generations are written in that transaction and
        // made durable by its one COMMIT. An error, a dropped transaction or a lost connection rolls it back. The
        // crash injection (`native::cut`) cuts a commit after each of its native writes.
        d.max_out(OUT_MAX)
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
    const ATOMIC_COMMIT: bool = true;

    /// The most bytes of one request the store decodes (the same ceiling as the store's reply).
    fn admit(&self, size: usize) -> Result<(), Fail> {
        if size > native::ANSWER_MAX {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "request exceeds the input budget",
            ));
        }
        Ok(())
    }

    fn info(&self) -> InfoRec {
        match self.info {
            Some(info) => info.rec(),
            None => InfoRec {
                dataset: [0; 16],
                atomic_domain: [0; 16],
                clock_authority: [0; 16],
                physical_version: 0,
                durability: busbar_plugin_sdk::typed::store::DUR_LOCAL,
            },
        }
    }

    async fn read(&self, cx: Ctx<'static>, q: ReadReq, out: &mut Values) -> Result<(), Fail> {
        let request = q.with(native::ReadReq::of)?;
        let info = self.info_of()?;
        let mut s = self.session(cx).await?;
        let answer = native::read(&mut s, cx, info, request).await;
        s.close().await;
        match answer? {
            Read::GuardFailed { observed_at } => out.done(&ReadDone {
                code: READ_TIME_GUARD_FAILED,
                _r: 0,
                observed_at,
                authority: info.authority,
            }),
            Read::Values {
                observed_at,
                values,
            } => {
                out.done(&ReadDone {
                    code: READ_VALUES,
                    _r: 0,
                    observed_at,
                    authority: info.authority,
                })?;
                for value in values {
                    out.value(value.as_deref())?;
                }
                Ok(())
            }
        }
    }

    async fn scan(&self, cx: Ctx<'static>, q: ScanReq, out: &mut Rows) -> Result<(), Fail> {
        let request = q.with(|scan| {
            scan.check()?;
            native::ScanReq::of(scan)
        })?;
        let info = self.info_of()?;
        let mut s = self.session(cx).await?;
        let answer = native::scan(&mut s, cx, info, request).await;
        s.close().await;
        match answer? {
            Page::Stale { generation } => out.done(&ScanDone {
                code: SCAN_STALE,
                continuation: SCAN_EXHAUSTED,
                generation,
            }),
            Page::Rows {
                generation,
                rows,
                more,
            } => {
                out.done(&ScanDone {
                    code: SCAN_PAGE,
                    continuation: if more { SCAN_CONTINUE } else { SCAN_EXHAUSTED },
                    generation,
                })?;
                for (key, value) in &rows {
                    out.row(key, value)?;
                }
                if more {
                    if let Some((last, _)) = rows.last() {
                        out.next(last)?;
                    }
                }
                Ok(())
            }
        }
    }

    async fn commit(&self, cx: Ctx<'static>, c: CommitReq) -> Result<Committed, Fail> {
        // The candidate is held, wiped on drop, across the connection's awaits.
        let held = c.hold();
        let commit = held.commit()?;
        let order = native::lock_plan(&commit)?;
        // The candidate's fingerprint: the digest of exactly what core sent. A retry of the same candidate
        // is the same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
        let fp = c.fingerprint()?;
        let info = self.info_of()?;
        let mut s = self.session(cx).await?;
        let answer = native::commit(&mut s, cx, info, fp, &commit, &order).await;
        s.close().await;
        Ok(answer?)
    }

    async fn clock(&self, cx: Ctx<'static>, dataset: [u8; 16]) -> Result<ClockRec, Fail> {
        let info = self.info_of()?;
        let mut s = self.session(cx).await?;
        let answer = native::clock(&mut s, info, dataset).await;
        s.close().await;
        Ok(answer?)
    }
}

busbar_plugin_sdk::typed_plugin!(Store, PostgresStore, former_names: "postgres,busbar-store-postgres-plugin");
