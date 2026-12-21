// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Droppable `kind: store` Postgres plugin exporting `busbar_plugin` via `export!`.
//! `export!` expands `#[unsafe(no_mangle)]` from the SDK macro while this crate forbids `unsafe`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_store_postgres::{PostgresStore, PLUGIN};

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_store_postgres::PLUGIN);
