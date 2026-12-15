// SPDX-License-Identifier: Apache-2.0
// Native capture assertions transferred from the SDK. Secret bytes are observed only by test-seal.
use super::*;
fn password(url: &CredUrl) -> Option<Vec<u8>> {
    url.password().map(|value| value.original.to_vec())
}
#[test]
fn postgres_capture_preserves_last_wins_and_native_decoding() {
    let p = CredUrl::parse_postgres(
        "postgres://u:first@h/db?password=second&%70assword=last+%2B&sslmode=require",
    )
    .unwrap();
    assert_eq!(password(&p).as_deref(), Some(&b"last++"[..]));
    assert_eq!(p.public(), "postgres://u@h/db?sslmode=require");
    assert_eq!(
        p.redact_echo("first second last++ last+%2B"),
        "<redacted> <redacted> <redacted> <redacted>"
    );
    let p =
        CredUrl::parse_postgres("host=db password='one' password=two\\ words user=app").unwrap();
    assert_eq!(password(&p).as_deref(), Some(&b"two words"[..]));
    assert_eq!(
        p.redact_echo(r"one two words two\ words"),
        "<redacted> <redacted> <redacted>"
    );
    assert_eq!(
        CredUrl::parse_postgres("user=u password=")
            .unwrap()
            .password()
            .unwrap()
            .len(),
        0
    );
    assert!(CredUrl::parse_postgres("user=u")
        .unwrap()
        .password()
        .is_none());
    for invalid in ["%", "%1", "%GG", "%ff"] {
        assert!(CredUrl::parse_postgres(&format!("postgres://u:{invalid}@h/db")).is_err());
        assert!(CredUrl::parse_postgres(&format!("postgres://u@h/db?password={invalid}")).is_err());
    }

    let p = CredUrl::parse_postgres("postgres://u@h/db?pass=value").unwrap();
    assert!(p.password().is_none());
    assert!(p.public().contains("pass=value"));
}

#[test]
fn postgres_capture_applies_exact_keyword_and_query_auth_policy() {
    for text in [
        r"user=u password=p require_auth=pass\word",
        "user=u password=p require_auth = 'md5,password'",
        "user=u\u{2003}password=p\u{2003}require_auth\u{2003}=\u{2003}password",
        "postgres://u:p@h/db?options=x#y&%72equire_auth=%70assword",
    ] {
        let p = CredUrl::parse_postgres(text).unwrap();
        assert!(p.floor().allows(PgAuth::Password));
        assert!(p.password().unwrap().pg_password_message().is_ok());
    }
    assert!(CredUrl::parse_postgres("  postgres://u:p@h/db  ").is_err());
}

#[test]
fn raw_delimiters_do_not_turn_a_path_or_query_into_native_userinfo() {
    for text in [
        "postgres://u:secret?tail@db/d",
        "postgres://u:secret/tail@db/d",
    ] {
        assert!(CredUrl::parse_postgres(text).is_err());
    }
}

/// The strict decoder every captured spelling goes through (DEPENDENCY-LADDER S19): any `%` not
/// followed by two hex digits refuses, and the decoded bytes must be UTF-8.
#[test]
fn strict_percent_decoding_refuses_malformed_escapes_and_non_utf8() {
    for (text, want) in [
        ("postgres://u:p%41@h/db", &b"pA"[..]),
        ("postgres://u:%2f%2F@h/db", b"//"),
        ("postgres://u:a+b@h/db", b"a+b"),
        ("postgres://u:%e2%82%ac@h/db", "\u{20ac}".as_bytes()),
        ("postgres://u@h/db?%70assword=%25", b"%"),
    ] {
        let p = CredUrl::parse_postgres(text).unwrap();
        assert_eq!(password(&p).as_deref(), Some(want), "{text:?}");
    }
    for text in [
        "postgres://u:p%@h/db",
        "postgres://u:p%4@h/db",
        "postgres://u:p%zz@h/db",
        "postgres://u:%%41@h/db",
        "postgres://u:%FF@h/db",
        "postgres://u@h/db?password=%4",
        "postgres://u@h/db?pass%word=x",
        "postgres://u@h/db?sslmode=%C3",
    ] {
        assert!(CredUrl::parse_postgres(text).is_err(), "{text:?}");
    }
}

#[test]
fn redaction_covers_encoded_spellings_and_expanding_intermediate_outputs() {
    let p = CredUrl::parse_postgres("host=db password='!é' password=x").unwrap();
    assert_eq!(
        p.redact_echo("!é %21%C3%A9 IcOp x eA== x"),
        "<redacted> <redacted> <redacted> <redacted> <redacted> <redacted>"
    );
    assert_eq!(p.redact_echo("nothing sensitive"), "nothing sensitive");
}

#[test]
fn parse_postgres_accepts_multihost_trailing_ipv6_and_empty_port_with_at_in_query() {
    for dsn in [
        "postgres://host1:5432,host2/db?user=u&password=p@ss",
        "postgres://host1,[::1]/db?user=u&password=p@ss",
        "postgres://host1:/db?user=u&password=p@ss",
    ] {
        let parsed = CredUrl::parse_postgres(dsn).unwrap_or_else(|e| panic!("{dsn}: {e}"));
        assert_eq!(password(&parsed).as_deref(), Some(&b"p@ss"[..]), "{dsn}");
    }
}

#[test]
fn redact_echo_bounds_expansion_on_repeated_secret() {
    let p = CredUrl::parse_postgres("host=db password=z").unwrap();
    let input = "z".repeat(10_000);
    let redacted = p.redact_echo(&input);
    assert!(!redacted.contains('z'));
    assert!(
        redacted.len() <= 64 * 1024,
        "redacted len exceeded bound: {}",
        redacted.len()
    );
}

#[test]
fn unterminated_ipv6_invalid_ports_and_overlapping_password_redaction() {
    for bad in [
        "postgres://[::1/db?user=u",
        "postgres://db:abc/db?user=u",
        "postgres://db:65536/db?user=u",
    ] {
        assert!(CredUrl::parse_postgres(bad).is_err(), "{bad}");
    }
    for bad in [
        "postgres://u@[::1/db",
        "postgres://u@db:abc/db",
        "postgres://u@db:65536/db",
    ] {
        assert!(crate::pgwire::Config::parse(bad).is_err(), "{bad}");
    }

    let overlapping = CredUrl::parse_postgres("host=db password='secret' password='sec'").unwrap();
    assert_eq!(
        overlapping.redact_echo("secret sec secret_tail"),
        "<redacted> <redacted> <redacted>_tail"
    );
}

#[test]
fn redact_echo_collapses_aliases_without_rescanning_markers_or_quadratic_search() {
    // Alternating equal-length overridden aliases and aliases that collide with `<redacted>`
    // must never amplify or re-redact emitted markers.
    let marker_aliases = CredUrl::parse_postgres(
        "host=db password=redacted password=aaaa password=bbbb password=aaaa password=bbbb password=secret",
    )
    .unwrap();
    assert_eq!(marker_aliases.redact_echo("secret"), "<redacted>");
    assert_eq!(
        marker_aliases.redact_echo("aaaa bbbb redacted secret"),
        "<redacted> <redacted> <redacted> <redacted>"
    );
    assert_eq!(marker_aliases.redact_echo("aaaabbbb"), "<redacted>");

    // Partially overlapping spellings merge into one covered run without leaking the tail.
    let overlap = CredUrl::parse_postgres("host=db password=ab password=bc").unwrap();
    assert_eq!(
        overlap.redact_echo("prefix abc suffix"),
        "prefix <redacted> suffix"
    );

    // Repeated-prefix needle in a long repeated-prefix haystack uses linear standard search.
    let needle = format!("{}b", "a".repeat(256));
    let dsn = format!("host=db password={needle}");
    let p = CredUrl::parse_postgres(&dsn).unwrap();
    let haystack = format!("{} {needle} tail", "a".repeat(32_768));
    let redacted = p.redact_echo(&haystack);
    assert!(redacted.ends_with(" <redacted> tail"));
    assert!(!redacted.contains(&needle));
}
