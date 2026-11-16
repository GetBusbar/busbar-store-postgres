// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Postgres store over the IF §14 conformance suites (`busbar-plugin-test`): `suites::migrate` holds the
//! round-31 settings shape for the cases that need no server (a bad bag is refused as config before the store
//! dials anything); the store suite, C-STORE-COMMIT and the C-POOL-STATE (b) arm drive a real PostgreSQL server
//! and run in QA (the safe test host's `FakeNeeds` scripts conversations byte for byte and has no TCP-backed
//! `Needs`; see ASSERTION-MIGRATION.md). Each case runs against this plugin's own static (linked) and, when CI
//! sets `BUSBAR_PLUGIN_CDYLIB` to the release cdylib it built in its own step, that image through admit.

use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use busbar_store_postgres_plugin::PLUGIN;

fn refused_as_config(bag: &[u8]) {
    suites::migrate(
        &PLUGIN,
        bag,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
}

#[test]
fn a_bag_without_a_url_is_refused_as_config() {
    refused_as_config(b"{}");
}

#[test]
fn a_url_that_is_not_text_is_refused_as_config() {
    refused_as_config(br#"{"url":5}"#);
}

#[test]
fn a_blank_url_is_refused_as_config() {
    refused_as_config(br#"{"url":"   "}"#);
}

#[test]
fn a_url_that_is_not_a_connection_string_is_refused_as_config() {
    refused_as_config(br#"{"url":"not a connection string"}"#);
}

#[test]
fn an_opportunistic_sslmode_is_refused_as_config() {
    // BUSBAR-3142: prefer and allow fall back to plaintext without telling anyone.
    for mode in ["prefer", "allow"] {
        let bag = format!(r#"{{"url":"postgres://u:pw@db.internal/busbar?sslmode={mode}"}}"#);
        refused_as_config(bag.as_bytes());
    }
}

#[test]
fn a_url_without_a_user_is_refused_as_config() {
    refused_as_config(br#"{"url":"postgres://db.internal/busbar"}"#);
}
