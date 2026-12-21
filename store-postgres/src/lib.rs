// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PostgreSQL store plugin logic and [`PLUGIN`] header for Busbar's `kind: store` plugin family.
//! Reaches PostgreSQL strictly through host connection Needs; the sibling `busbar-store-postgres-plugin` crate exports `busbar_plugin`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

mod cells;
mod credentials;
mod door;
mod migrate;
mod native;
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
// Kept outside the request-path lint module for cold error formatting.
mod cold;
mod prepared;
mod settings;
mod wire;

use pgwire::Client;
use std::sync::Arc;

pub use door::PostgresStore;

const MAX_ERROR_CHARS: usize = 4096;

// Rendered unescaped/untruncated first so credential redaction matches across boundaries.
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

fn render_pg_error(e: &pgwire::Error) -> String {
    escape_and_bound_error(&render_pg_error_raw(e))
}

struct ConnectionSettings {
    shared: Arc<Shared>,
}

pub(crate) struct Shared {
    pub(crate) config: pgwire::Config,
    // Bounded LRU of prepared statements keyed by host pooled-connection id.
    pub(crate) registry: Arc<wire::Registry<pgwire::Statements>>,
    // Index of last connected endpoint; tried first on next connect.
    pub(crate) endpoint: std::sync::atomic::AtomicUsize,
    pub(crate) ns_locks: native::NsLocks,
}

// `policy` is true when transport policy refused every endpoint, judged by error kind rather than text.
pub(crate) struct ConnectFail {
    pub(crate) text: String,
    pub(crate) policy: bool,
}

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

    // Returns the connection to the host pool if idle, else closes it.
    pub(crate) async fn close(mut self) {
        self.client.finish().await;
    }

    fn client(&mut self) -> &mut Client {
        &mut self.client
    }
}

/// Plugin header read by the core loader and exported by `busbar-store-postgres-plugin`.
pub use door::PLUGIN;

#[cfg(test)]
mod settings_schema_tests;
#[cfg(test)]
mod tests;
