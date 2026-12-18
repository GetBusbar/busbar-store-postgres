// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Shared connector and configuration assertions; the primitive invariants (requests' lock sets, time
//! guards and slot columns included) live in `native_tests`.
use super::*;

mod sslmode_promised;

/// A clearly synthetic password generated at test time, so no credential-shaped literal sits in
/// source: `test-only-<tag>-<random hex>`.
fn test_secret(tag: &str) -> String {
    use std::hash::BuildHasher;
    let hex = std::collections::hash_map::RandomState::new().hash_one(tag);
    format!("test-only-{tag}-{hex:016x}")
}

/// Constructors capture passwords once, and the only remaining error-redaction path uses the captured spellings.
#[test]
fn captured_dsn_passwords_redact_peer_errors_without_plaintext_custody() {
    let s = test_secret("dsn");
    for (dsn, expected) in [
        (format!("postgres://user:{s}@127.0.0.1:5432/db"), s.clone()),
        (
            format!("postgresql://u:{s}%40ss@127.0.0.1/db"),
            format!("{s}@ss"),
        ),
        (
            format!("host=127.0.0.1 user=u password={s} dbname=x"),
            s.clone(),
        ),
        (
            format!("host = 127.0.0.1 user = u password = {s} dbname = x"),
            s.clone(),
        ),
        (
            format!("host=127.0.0.1 password='{s} quoted' user=u"),
            format!("{s} quoted"),
        ),
        (
            format!("postgres://user@127.0.0.1:5432/db?password={s}"),
            s.clone(),
        ),
        (
            format!("postgres://user@127.0.0.1:5432/db?connect_timeout=10&password={s}"),
            s.clone(),
        ),
        (
            format!("postgres://u:{s}@127.0.0.1/db?options=label@other"),
            s.clone(),
        ),
        (
            format!(r"host=127.0.0.1 user=u password='{s}\' and\\slash'"),
            format!("{s}' and\\slash"),
        ),
        (
            format!(r"host=127.0.0.1 user=u password={s}\ space"),
            format!("{s} space"),
        ),
        (
            format!("host=127.0.0.1 user=u password='{s}  spaces'"),
            format!("{s}  spaces"),
        ),
        (
            format!("host=127.0.0.1 user=u password='{s}?password=after'"),
            format!("{s}?password=after"),
        ),
        (
            format!("host=127.0.0.1 user=u password='{s}://u:x@host'"),
            format!("{s}://u:x@host"),
        ),
    ] {
        let store = ConnectionSettings::new(&dsn).unwrap();
        assert_eq!(
            store.shared.config.redact(format!("auth: {expected}")),
            "auth: <redacted>"
        );
        assert!(!format!("{:?}", store.shared.config).contains(&expected));
    }
    for dsn in [
        "postgres://127.0.0.1:5432/db?user=u",
        "host=127.0.0.1 user=u",
    ] {
        let store = ConnectionSettings::new(dsn).unwrap();
        assert_eq!(store.shared.config.redact("plain".into()), "plain");
    }
    let hidden = test_secret("hidden");
    for dsn in [
        format!("host=db user=u password='{hidden}"),
        format!("host=db sslpassword={hidden} user=u"),
        format!("postgres://u:{hidden}@host/db?invalid={hidden}"),
    ] {
        let error = ConnectionSettings::new(&dsn).err().expect("invalid DSN");
        assert!(!error.contains(&hidden) && !error.contains(&format!("password='{hidden}")));
    }
}

#[test]
fn server_diagnostics_escape_controls_and_bound_output() {
    let error = pgwire::Error::server("22000", &format!("bad\n\u{1b}{}", "x".repeat(5000)));
    let rendered = render_pg_error(&error);
    assert!(rendered.starts_with("22000:"));
    assert!(!rendered.chars().any(char::is_control));
    assert!(rendered.ends_with("[truncated]"));
    assert!(rendered.len() < 4200);
}

/// What `check` declares for a DSN: each host's dest and TLS mode exactly as the OPEN will state them
/// (`door::check` loops these same pairs; TRANSPORT-SECURITY-POLICY §5 postgres row).
fn declared_endpoints(dsn: &str) -> Vec<(String, u32)> {
    let store = ConnectionSettings::new(dsn).unwrap_or_else(|e| panic!("{dsn}: {e}"));
    store
        .shared()
        .config
        .endpoints
        .iter()
        .map(|ep| (ep.address.clone(), door::tls_of(ep, &store)))
        .collect()
}

/// Policy §5 and §8 postgres P arm: the sslmode to ENDPOINT table. `require`, `verify-ca`, `verify-full` and
/// an ABSENT sslmode declare TLS_INBAND for every host, loopback included; `sslmode=disable` declares TLS_NONE;
/// a socket directory declares a `unix:` dest with TLS_NONE whatever the sslmode says (core refuses it
/// without `accept: plaintext`: there is no unix exemption).
#[test]
fn check_declares_the_sslmode_endpoint_table() {
    use busbar_plugin_sdk::need::need_flag::{TLS_INBAND, TLS_NONE};
    for dsn in [
        "postgres://u@db.internal:5432/d",
        "postgres://u@db.internal:5432/d?sslmode=require",
        "postgres://u@db.internal:5432/d?sslmode=verify-ca",
        "postgres://u@db.internal:5432/d?sslmode=verify-full",
    ] {
        assert_eq!(
            declared_endpoints(dsn),
            [("db.internal:5432".to_string(), TLS_INBAND)],
            "{dsn}"
        );
    }
    assert_eq!(
        declared_endpoints("postgres://u@127.0.0.1:5432/d"),
        [("127.0.0.1:5432".to_string(), TLS_INBAND)],
        "no loopback exemption"
    );
    assert_eq!(
        declared_endpoints("postgres://u@db.internal:5432/d?sslmode=disable"),
        [("db.internal:5432".to_string(), TLS_NONE)]
    );
    // Every host of a list is declared, each with the one sslmode's mode.
    assert_eq!(
        declared_endpoints("host=a.internal,127.0.0.1 port=5432,6000 user=u"),
        [
            ("a.internal:5432".to_string(), TLS_INBAND),
            ("127.0.0.1:6000".to_string(), TLS_INBAND)
        ]
    );
    for dsn in [
        "host=/run/postgresql user=u",
        "host=/run/postgresql user=u sslmode=disable",
        "host=/run/postgresql user=u sslmode=require",
    ] {
        let declared = declared_endpoints(dsn);
        assert_eq!(declared.len(), 1, "{dsn}");
        assert!(declared[0].0.starts_with("unix:/run/postgresql"), "{dsn}");
        assert_eq!(declared[0].1, TLS_NONE, "{dsn}");
    }
}

/// Policy §5 and §8 postgres P arm, through the settings bag `check` and `open` both parse: `prefer` and
/// `allow` are refused with the BUSBAR-3142 text before any dial, so `check` never declares an endpoint
/// for them.
#[test]
fn a_bag_with_an_opportunistic_sslmode_is_refused_before_any_endpoint() {
    for mode in ["prefer", "allow"] {
        let bag = format!(r#"{{"url":"postgres://u:zq9pw@db.internal/d?sslmode={mode}"}}"#);
        let e = settings::parse(bag.as_bytes())
            .err()
            .unwrap_or_else(|| panic!("{mode} was accepted"));
        assert!(
            e.contains(&format!("BUSBAR-3142: sslmode={mode} is opportunistic")),
            "{e}"
        );
        assert!(e.contains("insecure_transport"), "{e}");
        assert!(!e.contains("zq9pw"), "{e}");
    }
}

/// A dropped settings key is the bag's own text, JSON escapes decoded: its report line escapes control
/// characters, so a key cannot write terminal escapes or a forged line into the operator's log.
#[test]
fn a_dropped_settings_key_is_reported_with_its_control_characters_escaped() {
    let parsed = settings::parse(br#"{"url":"host=db user=u","k\u001b[2J\nforged":1}"#)
        .expect("a 1.5.x bag with an extra key");
    assert_eq!(parsed.dropped, ["k\u{1b}[2J\nforged"]);
    let line = crate::door::dropped_line(&parsed.dropped[0]);
    assert!(!line.chars().any(char::is_control), "{line:?}");
    assert!(line.contains("`k\\u{1b}[2J\\nforged`"), "{line}");
}
