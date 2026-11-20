// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The website's promise (data/plugins.ts:345): "store-postgres accepts sslmode verify-full, require
//! and verify-ca only; prefer and allow are refused". A store connection carries every key record and
//! the ledger, so a mode that silently falls back to clear is never accepted.
//!
//! Existing proofs: `a_bag_with_an_opportunistic_sslmode_is_refused_before_any_endpoint` (prefer and allow,
//! URL form, lower case) and `check_declares_the_sslmode_endpoint_table` (an absent sslmode asks for TLS).
//! This file adds the keyword form, letter case, the accepted trio, a repeated sslmode, and the message.
//!
//! Decision (logged in DECISIONS-LOG): `sslmode=disable` stays parseable because TRANSPORT-SECURITY-POLICY
//! section 5 makes plaintext an explicit, per-instance `insecure_transport` acceptance that core decides
//! (the endpoint is declared TLS_NONE and core refuses it without that line). An ABSENT sslmode is not a
//! clear-capable mode: it means `require`.

use super::*;
use crate::pgwire::SslMode;

const ACCEPTED: &str = "verify-full, verify-ca and require";

fn refusal(dsn: &str) -> String {
    let bag = serde_json::json!({ "url": dsn }).to_string();
    settings::parse(bag.as_bytes())
        .err()
        .unwrap_or_else(|| panic!("accepted: {dsn}"))
}

fn assert_names_sslmode_and_values(dsn: &str, secret: &str) {
    let e = refusal(dsn);
    assert!(e.contains("sslmode"), "{e}");
    assert!(e.contains(ACCEPTED), "{e}");
    assert!(!e.contains(secret), "password leaked: {e}");
}

#[test]
fn prefer_and_allow_are_refused_in_both_forms_and_every_case() {
    let secret = test_secret("sslpw");
    for mode in [
        "prefer",
        "allow",
        "PREFER",
        "Allow",
        "pReFeR",
        "ALLOW",
        "disable-ish",
    ] {
        assert_names_sslmode_and_values(
            &format!("postgres://u:{secret}@db.internal/d?sslmode={mode}"),
            &secret,
        );
        assert_names_sslmode_and_values(
            &format!("host=db.internal user=u password={secret} sslmode={mode}"),
            &secret,
        );
    }
}

#[test]
fn the_three_promised_modes_are_accepted_and_ask_for_tls() {
    for mode in ["verify-full", "verify-ca", "require"] {
        for dsn in [
            format!("postgres://u:pw@db.internal/d?sslmode={mode}"),
            format!("host=db.internal user=u password=pw sslmode={mode}"),
        ] {
            let bag = serde_json::json!({ "url": dsn }).to_string();
            let parsed = settings::parse(bag.as_bytes()).unwrap_or_else(|e| panic!("{dsn}: {e}"));
            assert_eq!(parsed.store.shared().config.ssl, SslMode::Require, "{dsn}");
        }
    }
}

#[test]
fn an_absent_sslmode_asks_for_tls_never_for_clear() {
    for dsn in [
        "postgres://u:pw@db.internal/d",
        "host=db.internal user=u password=pw",
    ] {
        let bag = serde_json::json!({ "url": dsn }).to_string();
        let parsed = settings::parse(bag.as_bytes()).unwrap_or_else(|e| panic!("{dsn}: {e}"));
        assert_eq!(parsed.store.shared().config.ssl, SslMode::Require, "{dsn}");
    }
}

#[test]
fn a_dsn_that_states_sslmode_twice_is_refused() {
    let secret = test_secret("sslpw2");
    for dsn in [
        format!("postgres://u:{secret}@db.internal/d?sslmode=require&sslmode=disable"),
        format!("postgres://u:{secret}@db.internal/d?sslmode=disable&sslmode=require"),
        format!("host=db.internal user=u password={secret} sslmode=require sslmode=require"),
        format!("host=db.internal user=u password={secret} sslmode=verify-full sslmode=disable"),
    ] {
        let e = refusal(&dsn);
        assert!(e.contains("sslmode"), "{e}");
        assert!(!e.contains(&secret), "password leaked: {e}");
    }
}
