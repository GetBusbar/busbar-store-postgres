// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE POSTGRES STORE for busbar's `kind: store` plugin family, on the MIN-3 SDK (`busbar-plugin-sdk`): a
//! driver that runs STORE-TRANSACTIONS M1 over PostgreSQL and reports facts. It reaches its server only through
//! the host's Need steps (OPEN, STARTTLS, WRITE, READ, CLOSE); domain records, claims, retention, fences and
//! epochs belong to core. This crate is the LOGIC and its header ([`PLUGIN`], from `typed_plugin!`); the dropped-in
//! `cdylib` is the sibling `busbar-store-postgres-plugin` crate, which exports the same header as
//! `busbar_plugin` (`export!`).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod cells;
mod credentials;
mod door;
// MIGRATE-ON-BOOT §A5, round 31: the settings the bag rule keeps and the 1.5.5 data step, both run by `open`.
mod migrate;
mod native;
// Value conversions (parameters and columns) and the built-in type table: pgwire's sibling.
mod pgtypes;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod pgwire;
mod secure;
// The cold sibling of the marked modules (LR-157): the text a failure keeps, only.
mod cold;
// Off the request path: a statement is prepared once per SQL text per connection (pgwire's sibling).
mod prepared;
mod settings;
mod wire;

use pgwire::Client;
use std::sync::Arc;

pub use door::PostgresStore;

/// Maximum number of source characters retained by [`render_pg_error`] before truncation.
const MAX_ERROR_CHARS: usize = 4096;

/// Render a driver error with its CAUSE before control-character escaping and truncation so
/// credential redaction can match complete spellings across boundaries.
fn render_pg_error_raw(e: &pgwire::Error) -> String {
    use std::fmt::Write as _;

    match e.as_db_error() {
        Some(db) => {
            let mut out = format!("{}: {}", db.code().code(), db.message());
            if let Some(constraint) = db.constraint() {
                let _ = write!(out, " (constraint {constraint})");
            }
            out
        }
        None => e.to_string(),
    }
}

fn escape_and_bound_error(rendered: &str) -> String {
    let mut safe = String::new();
    let mut chars = rendered.chars();
    for ch in chars.by_ref().take(MAX_ERROR_CHARS) {
        if ch.is_control() {
            safe.extend(ch.escape_default());
        } else {
            safe.push(ch);
        }
    }
    if chars.next().is_some() {
        safe.push_str(" [truncated]");
    }
    safe
}

/// Render a driver error with its CAUSE: `Display` for a server-side failure prints
/// `"db error: <severity>: <message>"`, omitting the SQLSTATE code, constraint, control-character
/// escaping, and length bound that this helper adds.
fn render_pg_error(e: &pgwire::Error) -> String {
    escape_and_bound_error(&render_pg_error_raw(e))
}

/// Parsed connection settings and what the instance keeps between ops; no business schema or migration
/// policy.
struct ConnectionSettings {
    shared: Arc<Shared>,
}

/// What every op of one instance shares.
pub(crate) struct Shared {
    /// The connection settings.
    pub(crate) config: pgwire::Config,
    /// The statements the server holds per pooled connection, by the host's pooled-connection id (a
    /// bounded LRU, IF §6.1 rules (a)-(e)).
    pub(crate) registry: Arc<wire::Registry<pgwire::Statements>>,
    /// The endpoint (an index into the DSN's list) that last connected: the next connect tries it
    /// first.
    pub(crate) endpoint: std::sync::atomic::AtomicUsize,
    /// Each namespace's advisory-lock key, computed once.
    pub(crate) ns_locks: native::NsLocks,
}

/// A connect that failed: its cause as the operator reads it (password redacted, control characters
/// escaped, bounded), and whether the transport policy refused it on every endpoint (BUSBAR-3142),
/// judged by the failure's kind, never by the text.
pub(crate) struct ConnectFail {
    pub(crate) text: String,
    pub(crate) policy: bool,
}

/// One op's connection: the store's bodies run on it.
pub(crate) struct Session {
    client: Client,
    shared: Arc<Shared>,
}

impl std::ops::Deref for Session {
    type Target = Shared;
    fn deref(&self) -> &Shared {
        &self.shared
    }
}

impl ConnectionSettings {
    /// Capture a borrowed DSN's password before parsing public connection options. Authentication
    /// and peer-error redaction use the captured, wiping credential; the store keeps no plaintext copy.
    #[cfg(test)]
    fn new(conn_str: &str) -> Result<Self, String> {
        let config = pgwire::Config::parse(conn_str).map_err(|e| e.to_string())?;
        Ok(Self::configured(config))
    }

    fn captured(captured: crate::credentials::CredUrl) -> Result<Self, String> {
        let config = pgwire::Config::captured(captured).map_err(|e| e.to_string())?;
        Ok(Self::configured(config))
    }

    fn configured(config: pgwire::Config) -> Self {
        Self {
            shared: Arc::new(Shared {
                config,
                registry: Arc::default(),
                endpoint: std::sync::atomic::AtomicUsize::new(0),
                ns_locks: native::NsLocks::default(),
            }),
        }
    }

    pub(crate) fn shared(&self) -> Arc<Shared> {
        self.shared.clone()
    }
}

impl Session {
    /// Open one op's connection through the host: connect, secure it when the settings ask,
    /// authenticate (a pooled connection the host hands back is already all three).
    pub(crate) async fn open(
        h: busbar_plugin_sdk::typed::Ctx<'static>,
        shared: Arc<Shared>,
    ) -> Result<Self, ConnectFail> {
        match Client::connect(h, &shared.registry, &shared.config, &shared.endpoint).await {
            Ok(client) => Ok(Self { client, shared }),
            Err(e) => Err(ConnectFail {
                text: format!(
                    "postgres store: failed to connect: {}",
                    escape_and_bound_error(&shared.config.redact(render_pg_error_raw(&e)))
                ),
                policy: e.is_policy(),
            }),
        }
    }

    /// The op is done: its connection is pooled for the next op if the session is idle, else
    /// dropped ([`Client::finish`]).
    pub(crate) async fn close(mut self) {
        self.client.finish().await;
    }

    fn client(&mut self) -> &mut Client {
        &mut self.client
    }
}

/// The header core's loader reads: this store as a linked row, and (through the sibling crate) as the
/// dropped-in image's one symbol.
pub use door::PLUGIN;

#[cfg(test)]
mod settings_schema_tests;
#[cfg(test)]
mod tests;
