// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host-mediated connection wrapper (`OPEN`, `STARTTLS`, `WRITE`, `READ`, `CLOSE`) and a bounded
//! per-instance LRU tracking prepared statements per pooled connection ID.

use std::sync::{Mutex, PoisonError};

use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::conn::{Conn, Tls};
use busbar_plugin_sdk::typed::{egress, Ctx, NeedErr, TrustHandle};

// Max pooled connections whose statement state is tracked; evicted sessions reset before reuse.
pub(crate) const KEPT_SESSIONS: usize = 64;

const READ_MAX: u32 = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dial {
    Inband,
    Plain,
}

pub(crate) struct Wire {
    cx: Ctx<'static>,
    conn: Option<Conn>,
    pooled: u64,
    reused: bool,
    tls_done: bool,
    input: SecureVec,
}

impl Wire {
    pub(crate) async fn open(
        cx: Ctx<'static>,
        dest: &str,
        dial: Dial,
        sni: &str,
    ) -> Result<Self, NeedErr> {
        let tls = match dial {
            Dial::Plain => Tls::None,
            Dial::Inband => Tls::Inband {
                sni,
                alpn: &[],
                trust: TrustHandle::NONE,
                cert: None,
            },
        };
        let opened = cx
            .conn_open(dest, tls, egress::OPERATOR_INFRASTRUCTURE)
            .await?;
        Ok(Self {
            cx,
            conn: Some(opened.conn),
            pooled: opened.pooled,
            reused: opened.reused,
            tls_done: opened.tls_done,
            input: SecureVec::new(),
        })
    }

    pub(crate) fn pooled(&self) -> u64 {
        self.pooled
    }

    pub(crate) fn reused(&self) -> bool {
        self.reused
    }

    pub(crate) fn tls_done(&self) -> bool {
        self.tls_done
    }

    pub(crate) async fn upgrade_secure(&mut self, sni: &str) -> Result<(), NeedErr> {
        let conn = self.conn.as_ref().ok_or(NeedErr::Closed)?;
        self.cx
            .starttls(
                conn,
                Tls::Required {
                    sni,
                    alpn: &[],
                    trust: TrustHandle::NONE,
                },
            )
            .await
    }

    pub(crate) async fn write_all(&mut self, bytes: &[u8]) -> Result<(), NeedErr> {
        let conn = self.conn.as_ref().ok_or(NeedErr::Closed)?;
        self.cx.write(conn, bytes).await
    }

    // Reads at least one byte into `input`, or returns 0 on EOF.
    pub(crate) async fn fill(&mut self) -> Result<usize, NeedErr> {
        let conn = self.conn.as_ref().ok_or(NeedErr::Closed)?;
        let before = self.input.len();
        let eof = self.cx.read_into(conn, READ_MAX, &mut self.input).await?;
        if eof && self.input.len() == before {
            return Ok(0);
        }
        Ok(self.input.len() - before)
    }

    pub(crate) fn input(&mut self, take: impl FnOnce(&mut SecureVec)) {
        take(&mut self.input);
    }

    pub(crate) async fn close(&mut self, reusable: bool) {
        if let Some(conn) = self.conn.take() {
            let _ = self.cx.close(conn, reusable).await;
        }
    }
}

pub(crate) struct Registry<S> {
    kept: Mutex<Kept<S>>,
}

struct Kept<S> {
    by_conn: foldhash::HashMap<u64, (S, u64)>,
    tick: u64,
}

impl<S> Default for Registry<S> {
    fn default() -> Self {
        Self {
            kept: Mutex::new(Kept {
                by_conn: foldhash::HashMap::default(),
                tick: 0,
            }),
        }
    }
}

impl<S> Registry<S> {
    pub(crate) fn take(&self, id: u64) -> Option<S> {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.by_conn.remove(&id).map(|(state, _)| state)
    }

    // Stores state before reusable close, evicting the oldest entry past `KEPT_SESSIONS`.
    pub(crate) fn keep(&self, id: u64, state: S) {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.tick += 1;
        let tick = kept.tick;
        kept.by_conn.insert(id, (state, tick));
        if kept.by_conn.len() > KEPT_SESSIONS {
            let oldest = kept
                .by_conn
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(id, _)| *id);
            if let Some(oldest) = oldest {
                kept.by_conn.remove(&oldest);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_conn
            .len()
    }
}

pub(crate) fn why(e: NeedErr) -> &'static str {
    match e {
        NeedErr::Denied => "the connection was refused by busbar's egress or transport policy",
        NeedErr::Unavailable => "the server is unreachable",
        NeedErr::Timeout => "the server did not answer in time",
        NeedErr::Absent => "the connection target is absent",
        NeedErr::Taken => "the connection was taken",
        NeedErr::Limit => "a connection size or count limit was reached",
        NeedErr::Tls => "the TLS handshake or certificate check failed",
        NeedErr::Closed => "the connection was closed",
        NeedErr::Skipped => "the step was skipped",
        NeedErr::Invalid => "the connection step was malformed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_session_is_taken_out_once_and_the_oldest_goes_past_the_bound() {
        let registry = Registry::<u32>::default();
        for id in 1..=(KEPT_SESSIONS as u64 + 1) {
            registry.keep(id, id as u32);
        }
        assert_eq!(registry.len(), KEPT_SESSIONS);
        assert!(
            registry.take(1).is_none(),
            "the least recently kept was evicted"
        );
        assert_eq!(registry.take(2), Some(2));
        assert!(registry.take(2).is_none(), "taken out, not shared");
    }
}
