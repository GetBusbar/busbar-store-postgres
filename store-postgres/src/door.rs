// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed `Store` plugin implementation over host connection Needs.
//! `opened` runs 1.5.5 schema migration/initialization before admitting the native dataset.

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::need::need_flag;
use busbar_plugin_sdk::typed::endpoint_purpose;
use busbar_plugin_sdk::typed::store::{
    room, ClockRec, CommitReq, Committed, InfoRec, ReadDone, ReadReq, Rows, ScanDone, ScanReq,
    Store, ValueRec, Values, READ_TIME_GUARD_FAILED, READ_VALUES, SCAN_CONTINUE, SCAN_EXHAUSTED,
    SCAN_PAGE, SCAN_STALE,
};
use busbar_plugin_sdk::typed::{egress, Ctx, Describe, Endpoints, Full, Plugin, Settled};

use crate::native::{self, Info, Page, Read};
use crate::{settings, ConnectionSettings, Session};

pub(crate) const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

const OUT_MAX: u64 = native::ANSWER_MAX as u64;

/// PostgreSQL store plugin instance backed by host-managed connections.
pub struct PostgresStore {
    store: ConnectionSettings,
    info: Option<Info>,
    // Canonicalized settings bag emitted back via `settled` when unknown keys were dropped.
    canonical: Option<crate::secure::SecureVec>,
}

fn config_fail(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

// Policy refusals surface operator-readable `R_CONFIG`; transport/auth errors log redacted details
// at WARN and return fixed `F_UNAVAILABLE` so peer text never leaks in the Fail payload.
fn connect_fail(cx: Ctx<'static>, fail: crate::ConnectFail) -> Fail {
    if fail.policy {
        Fail::refused_because(refused::R_CONFIG, fail.text)
    } else {
        cx.services().log(level::WARN, &fail.text);
        Fail::failed_because(failed::F_UNAVAILABLE, "postgres connection unavailable")
    }
}

// Escape control chars and bound length so JSON keys cannot inject terminal escapes or forged lines.
pub(crate) fn dropped_line(key: &str) -> String {
    format!(
        "removed settings `{}`: busbar 1.5.5's postgres store read only `url`, so this key never \
         had an effect",
        crate::escape_and_bound_error(key)
    )
}

impl PostgresStore {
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
            crate::migrate::data(&mut s, cx).await?;
            native::open(&mut s).await.map_err(|f| f.into_fail(cx))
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
        // `ATOMIC_COMMIT`: `native::commit` executes locks, checks, and writes in one READ COMMITTED
        // transaction so any error or disconnect rolls back cleanly.
        d.max_out(OUT_MAX)
            .ref_path("/url")
            .endpoint_path(endpoint_purpose::FETCH, "/url");
    }
}

pub(crate) fn tls_of(endpoint: &crate::pgwire::Endpoint, store: &ConnectionSettings) -> u32 {
    if endpoint.unix || store.shared().config.ssl == crate::pgwire::SslMode::Plain {
        need_flag::TLS_NONE
    } else {
        need_flag::TLS_INBAND
    }
}

impl Store for PostgresStore {
    const ATOMIC_COMMIT: bool = true;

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
        match answer.map_err(|f| f.into_fail(cx))? {
            Read::GuardFailed { observed_at } => {
                out.reserve(room(std::mem::size_of::<ReadDone>()));
                out.done(&ReadDone {
                    code: READ_TIME_GUARD_FAILED,
                    _r: 0,
                    observed_at,
                    authority: info.authority,
                })
            }
            Read::Values {
                observed_at,
                values,
            } => {
                let mut bytes = room(std::mem::size_of::<ReadDone>());
                for value in &values {
                    let body =
                        std::mem::size_of::<ValueRec>() + value.as_deref().map_or(0, <[u8]>::len);
                    bytes = bytes.saturating_add(room(body));
                }
                out.reserve(bytes);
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
        match answer.map_err(|f| f.into_fail(cx))? {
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
        let held = c.hold();
        let commit = held.commit()?;
        let order = native::lock_plan(&commit)?;
        let fp = c.fingerprint()?;
        let info = self.info_of()?;
        let mut s = self.session(cx).await?;
        let answer = native::commit(&mut s, cx, info, fp, &commit, &order).await;
        s.close().await;
        answer.map_err(|f| f.into_fail(cx))
    }

    async fn clock(&self, cx: Ctx<'static>, dataset: [u8; 16]) -> Result<ClockRec, Fail> {
        let info = self.info_of()?;
        let mut s = self.session(cx).await?;
        let answer = native::clock(&mut s, info, dataset).await;
        s.close().await;
        answer.map_err(|f| f.into_fail(cx))
    }
}

busbar_plugin_sdk::typed_plugin!(Store, PostgresStore, former_names: "postgres,busbar-store-postgres-plugin");
