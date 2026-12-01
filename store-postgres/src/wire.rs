// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STORE'S ONE CONNECTION, over the host's Need steps (IF §6.1): OPEN, STARTTLS, WRITE, READ, CLOSE.
//! The store opens no socket of its own. Core owns the socket, its pool and its TLS; this module owns what
//! the server tied to that socket: the prepared statements (named `s<n>`, kept per pooled connection in a
//! bounded per-instance LRU keyed by the pooled-connection id, IF §6.1 rules (a)-(e), C-POOL-STATE).

use std::sync::{Mutex, PoisonError};

use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::conn::{Conn, Tls};
use busbar_plugin_sdk::typed::{egress, Ctx, NeedErr, TrustHandle};

/// The most pooled connections whose statement state the instance remembers: the template default
/// (IF §6.1 rule (e)); past it the least recently kept goes, and its server session is reset before reuse.
pub(crate) const KEPT_SESSIONS: usize = 64;

/// How much one READ asks for.
const READ_MAX: u32 = 32 * 1024;

/// How a connection is dialled: plaintext now with an in-band upgrade after the server's `S` (every
/// `sslmode` that asks for TLS), or plaintext for good (`sslmode=disable`, a `unix:` path), which core's
/// transport policy judges (TRANSPORT-SECURITY-POLICY, rule 14), not this store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dial {
    /// OPEN with `TLS_INBAND`: this store sends the SSLRequest and then STARTTLS.
    Inband,
    /// OPEN with `TLS_NONE`.
    Plain,
}

/// One host connection and what is read from it.
pub(crate) struct Wire {
    cx: Ctx<'static>,
    conn: Option<Conn>,
    /// The pooled-connection id (OPEN's data1): the key of this session's kept state.
    pooled: u64,
    /// OPEN handed back a pooled connection.
    reused: bool,
    /// OPEN handed back a pooled connection whose in-band TLS already completed.
    tls_done: bool,
    /// What the last READ appended: the client moves it out.
    input: SecureVec,
}

impl Wire {
    /// OPEN `dest` (`host:port` or `unix:/path`) for the server named `sni`.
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

    /// STARTTLS after the server's `S`: verified, always, against the host's trust store.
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

    /// Read at least one byte into the input buffer, or answer 0 at the peer's EOF.
    pub(crate) async fn fill(&mut self) -> Result<usize, NeedErr> {
        let conn = self.conn.as_ref().ok_or(NeedErr::Closed)?;
        let before = self.input.len();
        let eof = self.cx.read_into(conn, READ_MAX, &mut self.input).await?;
        if eof && self.input.len() == before {
            return Ok(0);
        }
        Ok(self.input.len() - before)
    }

    /// The bytes the last [`Wire::fill`] read, for the caller to take.
    pub(crate) fn input(&mut self, take: impl FnOnce(&mut SecureVec)) {
        take(&mut self.input);
    }

    /// CLOSE: pooled when `reusable` (the session is idle and whole), else dropped. Never fails.
    pub(crate) async fn close(&mut self, reusable: bool) {
        if let Some(conn) = self.conn.take() {
            let _ = self.cx.close(conn, reusable).await;
        }
    }
}

/// What the server tied to one pooled connection, by the statement cache (`pgwire::Statements`).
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
    /// The state kept for pooled connection `id`, taken out (a connection is held by one chain at a time).
    pub(crate) fn take(&self, id: u64) -> Option<S> {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        kept.by_conn.remove(&id).map(|(state, _)| state)
    }

    /// Put `state` back just before CLOSE(REUSABLE); past [`KEPT_SESSIONS`] the least recently kept goes.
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

/// A Need failure as the text a connect failure keeps: fixed words, never the peer's.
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
