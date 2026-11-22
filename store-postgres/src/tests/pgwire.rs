// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn a_url_parses_into_its_parts() {
    let c = Config::parse(
        "postgres://u%40x:p%3Ass@db.internal:6543/busbar?sslmode=require&application_name=bb",
    )
    .unwrap();
    assert_eq!(c.user, "u@x");
    assert_eq!(c.redact("auth: p:ss".into()), "auth: <redacted>");
    assert_eq!(c.targets()[0].1, "db.internal:6543");
    assert_eq!(c.dbname.as_deref(), Some("busbar"));
    assert_eq!(c.ssl, SslMode::Require);
    assert_eq!(c.application_name.as_deref(), Some("busbar-1.6:bb"));
    let c = Config::parse("postgresql://u@[::1]/d").unwrap();
    assert_eq!(c.targets()[0].1, "[::1]:5432");
    assert!(c.credentials.password().is_none());
}

#[test]
fn the_keyword_form_parses_with_spaces_and_quotes() {
    let c = Config::parse("host = db port=5433 user=u password='se cret' dbname=x sslmode=require")
        .unwrap();
    assert_eq!(c.targets()[0].1, "db:5433");
    assert_eq!(c.redact("auth: se cret".into()), "auth: <redacted>");
    assert_eq!(c.ssl, SslMode::Require);
}

#[test]
fn what_the_host_cannot_dial_is_refused() {
    assert!(Config::parse("host=db sslmode=disable").is_err(), "no user");
    assert!(Config::parse("host=db user=u bogus=1 sslmode=disable").is_err());
    assert!(Config::parse("host=db user=u sslmode=sometimes").is_err());
    assert!(Config::parse("host=a,b port=1,2,3 user=u sslmode=disable").is_err());
    assert!(Config::parse("host=db port=0 user=u sslmode=disable").is_err());
    assert!(Config::parse("postgres://u@db:0/x?sslmode=disable").is_err());
    assert!(Config::parse("host=a,b port=5432,0 user=u sslmode=disable").is_err());
    assert!(Config::parse("host=db port=65535 user=u sslmode=disable").is_ok());
}

#[test]
fn a_multi_host_list_names_every_endpoint_in_order() {
    let c = Config::parse("postgres://u:p@127.0.0.1:1,db:5433,[::1]/d?sslmode=disable").unwrap();
    let t: Vec<String> = c.targets().into_iter().map(|(_, t)| t).collect();
    assert_eq!(t, ["127.0.0.1:1", "db:5433", "[::1]:5432"]);
    let c = Config::parse("host=a,b port=6000 user=u sslmode=disable").unwrap();
    let t: Vec<String> = c.targets().into_iter().map(|(_, t)| t).collect();
    assert_eq!(t, ["a:6000", "b:6000"]);
    let c = Config::parse("host=a,b port=1,2 user=u sslmode=disable").unwrap();
    assert_eq!(c.targets()[1], ("b", "b:2".to_string()));
}

#[test]
fn hostaddr_is_dialled_and_host_is_the_name() {
    let c = Config::parse("host=db.internal hostaddr=10.1.2.3 port=6000 user=u sslmode=disable")
        .unwrap();
    assert_eq!(c.targets(), [("db.internal", "10.1.2.3:6000".to_string())]);
    let c = Config::parse("host=a,b hostaddr=10.0.0.1,::1 user=u sslmode=disable").unwrap();
    assert_eq!(
        c.targets(),
        [
            ("a", "10.0.0.1:5432".to_string()),
            ("b", "[::1]:5432".to_string())
        ]
    );
    let c = Config::parse("hostaddr=10.1.2.3 user=u sslmode=disable").unwrap();
    assert_eq!(c.targets(), [("10.1.2.3", "10.1.2.3:5432".to_string())]);
    let e = Config::parse("host=db hostaddr=not-an-ip user=u sslmode=disable").unwrap_err();
    assert!(e.to_string().contains("hostaddr"), "{e}");
    assert!(Config::parse("host=a,b hostaddr=10.0.0.1 user=u sslmode=disable").is_err());

    let c = Config::parse("hostaddr=10.0.0.1,10.0.0.2 port=1,2 user=u sslmode=disable").unwrap();
    assert_eq!(c.targets()[1].1, "10.0.0.2:2");
}

#[test]
fn target_session_attrs_takes_the_drivers_values_only() {
    for ok in ["any", "read-write"] {
        Config::parse(&format!(
            "host=db user=u sslmode=disable target_session_attrs={ok}"
        ))
        .unwrap();
    }
    let e =
        Config::parse("host=db user=u target_session_attrs=primary sslmode=disable").unwrap_err();
    assert!(e.to_string().contains("target_session_attrs"), "{e}");
    assert!(
        e.to_string().contains("read-write"),
        "names the accepted values: {e}"
    );
    let e =
        Config::parse("host=db user=u target_session_attrs=read-only sslmode=disable").unwrap_err();
    assert!(e.to_string().contains("writable primary"), "{e}");
}

#[test]
fn what_this_client_cannot_honour_is_refused_not_ignored() {
    let e = Config::parse("host=db user=u channel_binding=require sslmode=disable").unwrap_err();
    assert!(e.to_string().contains("channel_binding"), "{e}");
    Config::parse("host=db user=u channel_binding=prefer sslmode=disable").unwrap();
    Config::parse("host=db user=u channel_binding=disable sslmode=disable").unwrap();
    assert!(Config::parse("host=db user=u channel_binding=sometimes sslmode=disable").is_err());
    let e = Config::parse("host=db user=u sslrootcert=/etc/ca.pem sslmode=disable").unwrap_err();
    assert!(e.to_string().contains("sslrootcert"), "{e}");
    let e = Config::parse("postgres://u@db/d?sslmode=verify-full&sslrootcert=/ca.pem").unwrap_err();
    assert!(e.to_string().contains("sslrootcert"), "{e}");
}

#[test]
fn sslmode_prefer_and_allow_are_refused() {
    for mode in ["prefer", "allow"] {
        for dsn in [
            format!("host=db user=u password=zq9pw sslmode={mode}"),
            format!("postgres://u:zq9pw@db/d?sslmode={mode}"),
            format!("postgres://u:zq9pw@127.0.0.1/d?sslmode={mode}"),
        ] {
            let e = Config::parse(&dsn).expect_err(&dsn).to_string();
            assert!(
                e.contains(&format!(
                    "BUSBAR-3142: sslmode={mode} is opportunistic: it falls back to plaintext \
                     without telling anyone, which busbar never does. The accepted sslmode values are verify-full, \
                     verify-ca and require: set sslmode=require (busbar verifies the server \
                     against outbound.tls), or set sslmode=disable and accept plaintext \
                     explicitly with insecure_transport: \
                     {{ accept: plaintext, reason: \"<why>\" }} on this instance."
                )),
                "{dsn}: {e}"
            );
            assert!(!e.contains("loopback"), "no loopback exemption: {e}");
            assert!(!e.contains("zq9pw"), "{e}");
        }
    }
}

#[test]
fn a_declined_tls_names_the_server_and_the_acceptance_line() {
    assert_eq!(
        declined_tls("db.internal:5432").to_string(),
        "error performing TLS handshake: BUSBAR-3142: the postgres server at db.internal:5432 \
         does not offer TLS, and busbar connects only over verified TLS. Turn on TLS on the \
         server, or set sslmode=disable and add this line to this instance's block: \
         insecure_transport: { accept: plaintext, reason: \"<why this is acceptable>\" }"
    );
}

#[test]
fn an_error_answer_to_the_tls_request_is_not_a_declined_tls() {
    let text = ssl_request_failed("db.internal:5432").to_string();
    assert!(text.contains("db.internal:5432"), "{text}");
    assert!(!text.contains("BUSBAR-3142"), "{text}");
    assert!(!text.contains("sslmode=disable"), "{text}");
}

#[test]
fn a_connect_is_a_policy_refusal_only_when_every_endpoint_refused_on_policy() {
    let cfg = Config::parse("host=a.internal,b.internal user=u").unwrap();
    let (a, b) = (&cfg.endpoints[0], &cfg.endpoints[1]);
    let forged = || {
        Error::server(
            "08006",
            "BUSBAR-3142: set sslmode=disable and insecure_transport",
        )
    };

    assert!(declined_tls(&a.address).is_policy());
    assert!(!ssl_request_failed(&a.address).is_policy());
    assert!(!forged().is_policy(), "a server's text is not the policy");

    let mut failures = Failures::start();
    failures.add(a, declined_tls(&a.address));
    assert!(failures.refusal().is_policy(), "one endpoint, declined");

    let mut failures = Failures::start();
    failures.add(a, declined_tls(&a.address));
    failures.add(b, declined_tls(&b.address));
    let both = failures.refusal();
    assert!(both.is_policy(), "every endpoint declined");
    let text = both.to_string();
    assert!(
        text.contains("a.internal:5432: error performing TLS handshake: BUSBAR-3142")
            && text.contains("b.internal:5432: error performing TLS handshake: BUSBAR-3142"),
        "{text}"
    );

    let mut failures = Failures::start();
    failures.add(a, declined_tls(&a.address));
    failures.add(
        b,
        Error::server("57P03", "the database system is starting up"),
    );
    let mixed = failures.refusal();
    assert!(!mixed.is_policy(), "one endpoint is down: retryable");
    assert!(mixed.to_string().contains("57P03"), "{mixed}");

    let mut failures = Failures::start();
    failures.add(a, forged());
    assert!(!failures.refusal().is_policy());

    let mut failures = Failures::start();
    failures.add(a, forged());
    failures.add(b, forged());
    assert!(!failures.refusal().is_policy());

    assert!(!Failures::start().refusal().is_policy());
}

#[test]
fn a_missing_sslmode_asks_for_verified_tls_to_every_host() {
    for dsn in [
        "postgres://oracle:oracle-pw@10.255.255.1:5432/busbar",
        "host=db user=u",
        "host=127.0.0.1,db.internal user=u",
        "hostaddr=127.0.0.1,10.0.0.1 user=u",
        "postgres://u@127.0.0.1:5432/busbar",
        "postgres://u@localhost/busbar",
        "postgres://u@[::1]/busbar",
        "postgres://u@127.0.0.1:1,127.0.0.1:2/busbar",
        "host=127.0.0.1 user=u",
    ] {
        assert_eq!(
            Config::parse(dsn)
                .unwrap_or_else(|e| panic!("{dsn}: {e}"))
                .ssl,
            SslMode::Require,
            "{dsn}"
        );
    }
    for dsn in [
        "postgres://u@db.internal/busbar?sslmode=disable",
        "host=127.0.0.1 user=u sslmode=disable",
    ] {
        assert_eq!(Config::parse(dsn).unwrap().ssl, SslMode::Plain, "{dsn}");
    }
}

#[test]
fn sslmode_values_map_to_their_modes() {
    assert_eq!(
        Config::parse("host=db user=u sslmode=disable").unwrap().ssl,
        SslMode::Plain
    );
    for mode in ["require", "verify-ca", "verify-full"] {
        let c = Config::parse(&format!("host=db user=u sslmode={mode}")).unwrap();
        assert_eq!(c.ssl, SslMode::Require, "{mode}");
    }
}

#[test]
fn socket_options_accept_only_effective_settings() {
    let logged = |dsn: &str| -> Result<(), String> {
        Config::parse(dsn).map(drop).map_err(|e| e.to_string())
    };

    for opt in [
        "keepalives=1",
        "keepalives=7",
        "keepalives=-1",
        "keepalives_idle=60",
        "keepalives_idle=0",
        "keepalives_idle=-1",
        "keepalives_interval=0",
        "keepalives_interval=-1",
        "keepalives_count=0",
        "keepalives_retries=0",
        "tcp_user_timeout=0",
        "tcp_user_timeout=-1",
        "load_balance_hosts=disable",
        "sslnegotiation=postgres",
    ] {
        for dsn in [
            format!("host=db user=u sslmode=disable password=zq9pw {opt}"),
            format!("postgres://u:zq9pw@db/d?sslmode=disable&{opt}"),
        ] {
            assert_eq!(logged(&dsn), Ok(()), "{dsn}");
        }
    }

    for (opt, why) in [
        ("keepalives_idle=30", "after 60 s idle"),
        ("keepalives_interval=10", "no per-store setting"),
        ("keepalives_count=3", "no per-store setting"),
        ("keepalives_retries=3", "no per-store setting"),
        ("tcp_user_timeout=5000", "no per-store setting"),
        ("load_balance_hosts=random", "tried in the order given"),
        ("sslnegotiation=direct", "SSLRequest"),
    ] {
        for dsn in [
            format!("host=db user=u sslmode=disable password=zq9pw {opt}"),
            format!("postgres://u:zq9pw@db/d?sslmode=disable&{opt}"),
        ] {
            let error = logged(&dsn).expect_err("unsupported behavior must fail validation");
            let name = opt.split('=').next().unwrap();
            assert!(
                error.contains(name)
                    && error.contains("not supported")
                    && error.contains(why)
                    && !error.contains("zq9pw"),
                "{dsn}: {error}"
            );
            let settings = serde_json::json!({ "url": dsn }).to_string();
            let error = crate::settings::parse(settings.as_bytes())
                .err()
                .expect("the native lifecycle must reject the same unsupported settings");
            assert!(
                error.contains("invalid postgres plugin config: url:"),
                "{error}"
            );
            assert!(error.contains(name) && !error.contains("zq9pw"), "{error}");
        }
    }

    for dsn in [
        "host=db user=u password=zq9pw keepalives=0 sslmode=disable",
        "postgres://u:zq9pw@db/d?keepalives=0&sslmode=disable",
    ] {
        let e = Config::parse(dsn).unwrap_err().to_string();
        assert!(
            e.contains("keepalives=0 is not supported")
                && e.contains("cannot turn it off")
                && !e.contains("zq9pw"),
            "{dsn}: {e}"
        );
    }

    for opt in [
        "keepalives=yes",
        "keepalives_idle=soon",
        "keepalives_interval=1.5",
        "keepalives_count=-1",
        "keepalives_retries=x",
        "tcp_user_timeout=x",
        "load_balance_hosts=roundrobin",
        "sslnegotiation=tls",
    ] {
        let name = opt.split('=').next().unwrap();
        let e = Config::parse(&format!("postgres://u:zq9pw@db/d?sslmode=disable&{opt}"))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!("invalid value for option `{name}`")) && !e.contains("zq9pw"),
            "{opt}: {e}"
        );
    }
}

#[test]
fn connect_timeout_is_whole_seconds() {
    for ok in ["5", "0", "-1"] {
        Config::parse(&format!(
            "host=db user=u sslmode=disable connect_timeout={ok}"
        ))
        .unwrap();
    }
    let e = Config::parse("host=db user=u connect_timeout=soon sslmode=disable").unwrap_err();
    assert!(e.to_string().contains("connect_timeout"), "{e}");
    assert!(
        e.to_string().contains("the host sets the timeout"),
        "the refusal must not promise a bound this option does not set: {e}"
    );
    let fractional =
        Config::parse("postgres://u@db/d?connect_timeout=2.5&sslmode=disable").unwrap_err();
    assert!(fractional.to_string().contains("whole number of seconds"));
}

#[test]
fn a_config_error_never_echoes_a_password_tail() {
    for dsn in [
        "host=db user=u password=pa zq9tail sslmode=disable",
        "postgres://u:pa?zq9tail@h/db&sslmode=disable",
        "postgres://u:pa?zq9tail=value@h/db&sslmode=disable",
        "postgres://u:12?zq9tail=value@h/db",
        "postgres://u:?zq9tail=value@h/db",
        "postgres://u@b:12?zq9tail=value@h/db",
        "u:zq9tail@h/db",
        "host=db user=u password='pa zq9tail' zq9tail sslmode=disable",
    ] {
        let e = Config::parse(dsn).unwrap_err().to_string();
        assert!(
            !e.contains("zq9tail"),
            "{dsn}: the error echoed a fragment: {e}"
        );
    }

    let e = Config::parse("host=db user=u zq9key=1 sslmode=disable")
        .unwrap_err()
        .to_string();
    assert!(e.contains("zq9key"), "{e}");
    let e = Config::parse("host=db user=u password=s3 zq9key=1 sslmode=disable")
        .unwrap_err()
        .to_string();
    assert!(!e.contains("zq9key") && e.contains("unknown option"), "{e}");
    let e = Config::parse("postgres://u:s3@db/d?zq9key=1&sslmode=disable")
        .unwrap_err()
        .to_string();
    assert!(!e.contains("zq9key") && e.contains("unknown option"), "{e}");
}

#[test]
fn a_url_with_another_scheme_is_refused_without_its_password() {
    for dsn in [
        "postgresql+psycopg2://busbar:S3cret@db:5432/busbar?sslmode=require",
        "POSTGRES://busbar:S3cret@db:5432/busbar?sslmode=require",
        "cockroachdb://busbar:S3cret@db:5432/busbar?sslmode=require",
        "jdbc:postgresql://busbar:S3cret@db:5432/busbar?sslmode=require",
        "busbar:S3cret@db/busbar?sslmode=require",
    ] {
        let e = Config::parse(dsn).unwrap_err().to_string();
        assert!(!e.contains("S3cret"), "{dsn}: {e}");
        assert!(
            e.contains("the url must start with postgres:// or postgresql://"),
            "{dsn}: {e}"
        );
    }
}

#[test]
fn an_unknown_option_is_named_only_when_its_name_is_a_plain_word() {
    for dsn in [
        "busbar:S3=cret@db/busbar?sslmode=require",
        "host=db user=u S3cret@db=1 sslmode=disable",
        "host=db user=u S3cret=1 sslmode=disable",
    ] {
        let e = Config::parse(dsn).unwrap_err().to_string();
        assert!(!e.contains("S3"), "{dsn}: {e}");
        assert!(e.contains("unknown option"), "{dsn}: {e}");
    }
}

#[test]
fn a_url_with_several_ports_and_no_hosts_names_localhost_for_each() {
    let c = Config::parse("postgres://u:p@:6001,:6002/busbar?sslmode=disable").unwrap();
    assert_eq!(
        c.targets(),
        [
            ("localhost", "localhost:6001".to_string()),
            ("localhost", "localhost:6002".to_string())
        ]
    );
    let c = Config::parse("postgres://u:p@:6001/busbar?sslmode=disable").unwrap();
    assert_eq!(c.targets(), [("localhost", "localhost:6001".to_string())]);
}

#[test]
fn a_failure_on_several_endpoints_is_redacted_before_it_is_escaped_or_cut() {
    for (dsn, message) in [
        (
            "postgres://u:zq9%0Asecret@a,b/d?sslmode=disable",
            "column zq9\nsecret".to_string(),
        ),
        (
            // The diagnostic bound falls inside the password.
            "postgres://u:zq9secret@a,b/d?sslmode=disable",
            format!("{}zq9secret", "x".repeat(crate::MAX_ERROR_CHARS - 12)),
        ),
    ] {
        let config = Config::parse(dsn).unwrap();
        let mut failures = Failures::start();
        for endpoint in &config.endpoints {
            failures.add(endpoint, Error::server("22000", &message));
        }
        let raw = crate::render_pg_error_raw(&failures.refusal());
        let shown = crate::escape_and_bound_error(&config.redact(raw));
        assert!(!shown.contains("zq9"), "{dsn}: part of the password shows");
        assert!(!shown.chars().any(char::is_control), "{dsn}");
    }
}

#[test]
fn a_socket_directory_host_is_a_unix_endpoint_in_every_url_form() {
    for dsn in [
        "postgres://u@%2Fvar%2Frun%2Fpostgresql/d?sslmode=disable",
        "postgres://u@/d?host=/var/run/postgresql",
        "host=/var/run/postgresql user=u",
    ] {
        let c = Config::parse(dsn).unwrap_or_else(|e| panic!("{dsn}: {e}"));
        assert_eq!(c.endpoints.len(), 1, "{dsn}");
        assert!(c.endpoints[0].unix, "{dsn}");
        assert_eq!(
            c.endpoints[0].address, "unix:/var/run/postgresql/.s.PGSQL.5432",
            "{dsn}"
        );
    }
    let c = Config::parse("host=/tmp/ port=6543 user=u").unwrap();
    assert_eq!(c.endpoints[0].address, "unix:/tmp/.s.PGSQL.6543");
    let c = Config::parse("postgres://u@db1,%2Ftmp/d?sslmode=disable").unwrap();
    assert_eq!(
        c.endpoints.iter().map(|e| e.unix).collect::<Vec<_>>(),
        [false, true]
    );
}

#[test]
fn a_socket_path_host_beside_a_hostaddr_is_dialled_by_address() {
    let c = Config::parse("host=/tmp hostaddr=127.0.0.1 user=u sslmode=disable").unwrap();
    assert_eq!(c.targets(), [("127.0.0.1", "127.0.0.1:5432".to_string())]);
    let c = Config::parse("postgres://u@%2Ftmp/d?hostaddr=127.0.0.1&sslmode=disable").unwrap();
    assert_eq!(c.targets(), [("127.0.0.1", "127.0.0.1:5432".to_string())]);
}

#[test]
fn a_data_row_short_of_its_columns_is_an_error_not_a_panic() {
    use crate::pgtypes::Type;
    use crate::pgwire::backend::Message;
    use bytes::BytesMut;
    use fallible_iterator::FallibleIterator;
    use std::sync::Arc;

    let mut raw = BytesMut::from(&b"D\0\0\0\x0c\0\x01\0\0\0\x02ab"[..]);
    let Some(Message::DataRow(body)) = Message::parse(&mut raw).unwrap() else {
        panic!("a data row");
    };
    let column = |name: &str| super::Column {
        name: name.to_string(),
        type_: Type::TEXT,
    };
    let columns: Arc<[super::Column]> = Arc::new([column("a"), column("b")]);
    let fields = body.ranges().count().unwrap();
    let row = super::Row {
        columns,
        body,
        fields,
    };
    assert_eq!(row.try_get::<_, &str>(0).unwrap(), "ab");
    let e = row.try_get::<_, &str>(1).unwrap_err();
    assert!(e.to_string().contains("column `b`"), "{e}");
}

#[test]
fn a_primitive_transaction_pins_isolation_and_timeouts() {
    assert_eq!(
        begin_sql(),
        "BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL lock_timeout = '30s'; SET LOCAL idle_in_transaction_session_timeout = '60s'; SET LOCAL synchronous_commit = on"
    );
}

#[test]
fn the_outgoing_buffer_keeps_the_batch_before_a_cut() {
    let mut out = super::Outgoing::default();
    out.0
        .extend_from_slice(b"earlier-statement|failed-statement");
    out.cut(b"earlier-statement|".len());
    assert_eq!(&out.0[..], b"earlier-statement|");
    out.cut(0);
    assert!(out.0.is_empty());
}

#[test]
fn prepared_statements_drop_the_least_recently_run_past_the_bound() {
    use std::sync::Arc;

    let stmt = |n: usize| {
        Arc::new(super::Statement {
            name: format!("s{n}"),
            types: Vec::new(),
            columns: Arc::new([]),
        })
    };
    let mut c = super::Cache::default();
    for n in 0..super::STATEMENTS_KEPT {
        c.get(&format!("q{n}"));
        c.insert(&format!("q{n}"), stmt(n));
    }
    assert!(c.closing.is_empty());

    assert_eq!(c.get("q0").map(|s| s.name.clone()).as_deref(), Some("s0"));
    c.get("new");
    c.insert("new", stmt(9999));
    assert_eq!(c.by_sql.len(), super::STATEMENTS_KEPT);
    let closing = |c: &super::Cache| c.closing.iter().map(|s| s.name.clone()).collect::<Vec<_>>();
    assert_eq!(closing(&c), ["s1"]);
    assert!(c.get("q1").is_none() && c.get("q0").is_some());

    c.forget("q0");
    assert_eq!(closing(&c), ["s1", "s0"]);
    c.forget_all();
    assert!(c.by_sql.is_empty());
    assert_eq!(c.closing.len(), super::STATEMENTS_KEPT + 1);

    let stale = super::Error::server("26000", "prepared statement \"s3\" does not exist");
    assert!(super::is_stale_statement(&stale));
    let changed = super::Error::server("0A000", "cached plan must not change result type");
    assert!(super::is_stale_statement(&changed));
    assert!(!super::is_stale_statement(&super::Error::server(
        "42P01", "no table"
    )));
}

#[test]
fn bracketed_hosts_must_be_ipv6_literals() {
    for host in ["[]", "[db]", "[127.0.0.1]", "[:::]", "[::1],[]"] {
        let url = format!("postgres://user@{host}/db");
        assert!(Config::parse(&url).is_err(), "{host}");
    }
    assert!(Config::parse("postgres://user@[%3A%3A1]:5432/db").is_ok());
}

#[test]
fn an_unbracketed_ipv6_host_in_a_uri_is_refused() {
    for url in [
        "postgres://u@2001:db8::a:25/db?sslmode=disable",
        "postgres://u@::1/db?sslmode=disable",
        "postgres://u@db1,::1:5432/db?sslmode=disable",
    ] {
        assert!(Config::parse(url).is_err(), "{url}");
    }
    let c = Config::parse("postgres://u@[2001:db8::a]:25/db?sslmode=disable").unwrap();
    assert_eq!(c.targets()[0].1, "[2001:db8::a]:25");
    let c = Config::parse("host=::1 user=u sslmode=disable").unwrap();
    assert_eq!(c.targets()[0].1, "[::1]:5432");
}

#[test]
fn text_after_a_bracketed_ipv6_host_is_not_silently_discarded() {
    for suffix in ["garbage", ":5432trailer"] {
        let url = format!("postgres://user:hidden@[::1]{suffix}/db");
        let error = match Config::parse(&url) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("malformed host/port tail must be refused"),
        };
        assert!(!error.contains("hidden"));
    }
    assert!(Config::parse("postgres://user@[::1]:5432/db").is_ok());
    assert!(Config::parse("postgres://user@[::1]/db").is_ok());
}

#[test]
fn nul_bytes_in_postgres_startup_fields_are_refused_during_parse() {
    for option in ["user", "dbname", "application_name", "options"] {
        let url = format!("postgres://user:hidden@host/db?{option}=before%00after");
        let error = match Config::parse(&url) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("startup strings cannot encode NUL"),
        };
        assert!(error.contains(option), "{error}");
        assert!(!error.contains("before") && !error.contains("after") && !error.contains("hidden"));
    }
    let error = match Config::parse("host=host user='before\0after'") {
        Err(error) => error.to_string(),
        Ok(_) => panic!("keyword startup strings also refuse NUL"),
    };
    assert!(error.contains("user"));
}

#[test]
fn captured_passwords_preserve_last_wins_and_decode_semantics() {
    for (dsn, decoded) in [
        (
            "postgres://u:first@host/db?password=second&sslmode=disable",
            "second",
        ),
        (
            "postgres://u:first@host/db?password=second&password=third&sslmode=disable",
            "third",
        ),
        (
            "postgres://u:first@host/db?%70assword=second%40value&sslmode=disable",
            "second@value",
        ),
        (
            "postgres://u:first@host/db?password=second&password=&sslmode=disable",
            "",
        ),
        (
            "host=db user=u password=first password=second sslmode=disable",
            "second",
        ),
        (
            "host=db user=u sslmode=disable password=first password=",
            "",
        ),
        (
            "postgres://u@host/db?password=literal+plus&sslmode=disable",
            "literal+plus",
        ),
        (
            "postgres://u@host/db?password=literal%2Bplus&sslmode=disable",
            "literal+plus",
        ),
    ] {
        let config = Config::parse(dsn).unwrap();
        assert_eq!(config.credentials.password().unwrap().len(), decoded.len());
        assert_eq!(
            config.redact(format!("auth: {decoded}")),
            if decoded.is_empty() {
                "auth: "
            } else {
                "auth: <redacted>"
            },
            "the effective password stays sealed and still redacts peer echoes"
        );
        if !decoded.is_empty() {
            assert!(!format!("{config:?}").contains(decoded));
        }
    }
}

#[test]
fn captured_passwords_do_not_hide_invalid_options_or_invalid_encoding() {
    for dsn in [
        "postgres://u@host/db?pass=hidden&sslmode=disable",
        "postgres://u@host/db?password=bad%zz&sslmode=disable",
        "postgres://u@host/db?password=bad%ff&sslmode=disable",
        "postgres://u:bad%4@host/db?sslmode=disable",
        "host=db user=u password='unterminated sslmode=disable",
        "host=db user=u password=hidden unknown=hidden sslmode=disable",
    ] {
        let error = Config::parse(dsn).unwrap_err().to_string();
        assert!(!error.contains("hidden"), "{error}");
    }
}

#[test]
fn require_auth_is_validated_and_captured_without_relaxing_the_floor() {
    use crate::credentials::PgAuth;
    let strict = Config::parse("postgres://u:hidden@host/db?sslmode=disable").unwrap();
    assert!(strict.credentials.floor().allows(PgAuth::ScramSha256));
    assert!(strict.credentials.floor().allows(PgAuth::None));
    assert!(!strict.credentials.floor().allows(PgAuth::Password));
    assert!(!strict.credentials.floor().allows(PgAuth::Md5));
    let explicit =
        Config::parse("host=db user=u password=hidden require_auth=md5,password sslmode=disable")
            .unwrap();
    assert!(explicit.credentials.floor().allows(PgAuth::Password));
    assert!(explicit.credentials.floor().allows(PgAuth::Md5));
    assert!(!explicit.credentials.floor().allows(PgAuth::None));
    assert!(!explicit.credentials.floor().allows(PgAuth::ScramSha256));
    for dsn in [
        r"host=db user=u password=hidden sslmode=disable require_auth=pass\word",
        "host=db user=u password=hidden require_auth = 'password' sslmode=disable",
        "postgres://u:hidden@host/db?%72equire_auth=%70assword&sslmode=disable",
    ] {
        let config = Config::parse(dsn).unwrap();
        assert!(config.credentials.floor().allows(PgAuth::Password));
        assert!(!config.credentials.floor().allows(PgAuth::Md5));
    }
    for value in ["", "hidden", "md5,md5", "password,!md5"] {
        let error = Config::parse(&format!(
            "host=db user=u sslmode=disable require_auth={value}"
        ))
        .unwrap_err()
        .to_string();
        assert!(!error.contains("hidden"), "{error}");
    }
}

#[test]
fn scram_public_message_validation_preserves_strict_native_grammar() {
    for first in [
        "s=QUJD,r=nonce,i=4096",
        "r=nonce,s=QUJD,i=4096,r=other",
        "m=required,r=nonce,s=QUJD,i=4096",
        "r=bad nonce,s=QUJD,i=4096",
        "r=nonce,s=QUJD,i=4096x",
        "r=nonce,s=QUJD,i=100001",
        "r=nonce,s=QUJD,i=0",
        "r=nonce,s=QUJD,i=01",
        "r=nonce,s=QUJD,i=04096",
        "r=nonce,s=QUJD,i=4294967296",
    ] {
        assert!(
            super::scram_server_first(first.as_bytes()).is_err(),
            "{first}"
        );
    }
    for first in [
        "r=nonce,s=QUJD,i=1",
        "r=nonce,s=QUJD,i=4095",
        "r=nonce,s=QUJD,i=4096",
        "r=nonce,s=QUJD,i=100000",
    ] {
        assert_eq!(super::scram_server_first(first.as_bytes()).unwrap(), first);
    }
    for final_message in [
        "e=invalid-proof",
        "v=QUJD,e=invalid-proof",
        "e=invalid-proof,v=QUJD",
        "v=QUJD,v=QUJD",
        "v=QUJD,",
        "v=not base64",
    ] {
        assert!(super::scram_server_final(final_message.as_bytes()).is_err());
    }
    assert!(super::scram_server_first(b"r=nonce,s=QUJD,i=4096\xff").is_err());
    assert!(super::scram_server_final(b"v=QUJD\xff").is_err());
    assert_eq!(super::scram_server_final(b"v=QUJD").unwrap(), "v=QUJD");
}

#[test]
fn captured_dsn_redaction_covers_raw_decoded_and_superseded_passwords() {
    let config =
        Config::parse("postgres://u:first%40value@host/db?password=last%2Bvalue&sslmode=disable")
            .unwrap();
    assert_eq!(
        config.redact("first%40value first@value last%2Bvalue last+value".into()),
        "<redacted> <redacted> <redacted> <redacted>",
    );
}

impl Config {
    #[must_use]
    fn targets(&self) -> Vec<(&str, String)> {
        self.endpoints
            .iter()
            .map(|e| (e.name.as_str(), target(&e.dial, e.port)))
            .collect()
    }
}
impl Error {
    #[must_use]
    pub fn server(code: &str, message: &str) -> Self {
        Self::new(Kind_::Db(DbError {
            severity: SecureString::from("ERROR"),
            code: SqlState(code.to_string()),
            message: SecureString::from(message),
            constraint: None,
        }))
    }
}

#[test]
fn authentication_and_control_message_limits_preserve_data_rows() {
    assert_eq!(message_limit(b'R', false), 30_000);
    assert_eq!(message_limit(b'D', false), 30_000);
    assert_eq!(message_limit(b'R', true), 30_000);
    assert!(message_limit(b'D', true) > MAX_CONTROL_MESSAGE_LEN);
    assert!(message_limit(b'D', true) <= 32 * 1024 * 1024);
    // Diagnostic and description frames stay bounded well below 1 GiB after authentication.
    for tag in *b"ENAdT" {
        assert!(message_limit(tag, true) <= 1_048_576, "{}", char::from(tag));
        assert_eq!(message_limit(tag, false), 30_000, "{}", char::from(tag));
    }
    // ParameterDescription: the length word, the u16 count and 65,535 OIDs.
    assert_eq!(message_limit(b't', true), 262_146);
    assert_eq!(message_limit(b't', false), 30_000);
    assert_eq!(message_limit(b'S', true), 30_000);
}

#[test]
fn malformed_server_error_is_a_protocol_error() {
    let cfg = Config::parse(concat!("postgres://", "u:pw@db/busbar?sslmode=disable")).unwrap();
    for body in [
        b"Munterminated".as_slice(),
        b"Mmessage\0\0".as_slice(),
        b"SERROR\0C23514\0\0".as_slice(),
    ] {
        let mut frame = BytesMut::new();
        frame.extend_from_slice(b"E");
        frame.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        frame.extend_from_slice(body);
        let Message::ErrorResponse(body) = Message::parse(&mut frame).unwrap().unwrap() else {
            panic!("error response");
        };
        let error = Error::response(&body, &cfg.credentials);
        assert!(error.code().is_none());
        assert!(error.to_string().contains("error parsing response"));
    }
}

#[test]
fn an_empty_server_message_preserves_its_sqlstate() {
    let cfg = Config::parse(concat!("postgres://", "u:pw@db/busbar?sslmode=disable")).unwrap();
    let body = b"SERROR\0C23514\0M\0\0";
    let mut frame = BytesMut::new();
    frame.extend_from_slice(b"E");
    frame.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    frame.extend_from_slice(body);
    let Message::ErrorResponse(body) = Message::parse(&mut frame).unwrap().unwrap() else {
        panic!("error response");
    };
    let error = Error::response(&body, &cfg.credentials);
    assert_eq!(error.code().map(SqlState::code), Some("23514"));
    assert_eq!(error.as_db_error().unwrap().message(), "");
}

#[test]
fn a_long_row_description_keeps_the_data_ceiling_after_authentication() {
    // libpq's VALID_LONG_MESSAGE_TYPE includes RowDescription: a wide result's description may
    // exceed the 30,000-byte control cap, while staying bounded below 1 MiB.
    assert!(message_limit(b'T', true) > MAX_CONTROL_MESSAGE_LEN);
    assert!(message_limit(b'T', true) <= 1_048_576);
    assert_eq!(message_limit(b'T', false), MAX_CONTROL_MESSAGE_LEN);
}

#[test]
fn native_row_debug_does_not_expose_cell_bytes() {
    let mut frame = vec![b'D'];
    let secret = b"private-native-row";
    frame.extend_from_slice(&(10u32 + secret.len() as u32).to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&(secret.len() as i32).to_be_bytes());
    frame.extend_from_slice(secret);
    let mut buffer = receive::ReceiveBuffer::default();
    buffer.append(&frame);
    let Message::DataRow(body) = buffer.message().unwrap().unwrap() else {
        panic!("row");
    };
    let fields = body.ranges().count().unwrap();
    let row = Row {
        columns: Arc::new([Column {
            name: "secret".to_owned(),
            type_: Type::TEXT,
        }]),
        body,
        fields,
    };
    assert_eq!(row.try_get::<_, &str>(0).unwrap(), "private-native-row");
    assert!(!format!("{row:?}").contains("private-native-row"));
}

#[test]
fn native_database_error_debug_redacts_source_values() {
    let error = Error::server("23514", "private-source-value");
    assert!(!format!("{error:?}").contains("private-source"));
    assert_eq!(
        error.as_db_error().unwrap().message(),
        "private-source-value"
    );
    assert_eq!(error.code().unwrap().code(), "23514");
}

#[test]
fn url_parts_percent_decode_strictly() {
    let c = Config::parse("postgres://a%2Fb@h%2Dx/d%20b?application_name=a%2Bb+c&sslmode=require")
        .unwrap();
    assert_eq!(c.user, "a/b");
    assert_eq!(c.targets()[0].1, "h-x:5432");
    assert_eq!(c.dbname.as_deref(), Some("d b"));
    assert_eq!(c.application_name.as_deref(), Some("busbar-1.6:a+b+c"));
    let c = Config::parse("postgres://u@h/%64%62?sslmode=require").unwrap();
    assert_eq!(c.dbname.as_deref(), Some("db"));
    for text in [
        "postgres://a%2@h/d",
        "postgres://a%zz@h/d",
        "postgres://u@h/d%",
        "postgres://u@h/d%FF",
        "postgres://u@h/d?application_name=%4",
    ] {
        assert!(Config::parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn bind_measurement_matches_the_outgoing_encoder_including_every_length_word() {
    let bytes: &[u8] = b"payload";
    let number = 19_i64;
    let text = "18446744073709551615";
    let params: &[Param<'_>] = &[&bytes, &number, &text];
    for name in ["s1", "s18446744073709551615"] {
        let stmt = super::Statement {
            name: name.into(),
            types: vec![Type::BYTEA, Type::INT8, Type::TEXT],
            columns: Arc::new([]),
        };
        let mut encoded = SecureVec::new();
        super::encode_bind(&stmt, params, &mut encoded).unwrap();
        let length = i32::from_be_bytes(encoded[1..5].try_into().unwrap()) as usize;
        assert_eq!(
            super::bind_length(name.len(), &[bytes.len(), 8, text.len()]),
            Some(length)
        );
        assert_eq!(encoded.len(), length + 16, "Bind tag, Execute and Sync");
    }
}

#[test]
fn bind_representation_checks_exact_boundary_one_over_and_overflow_without_allocating() {
    let limit = i32::MAX as usize;
    // Empty portal; actual statement s1; four length bytes, counts and result format;
    // one binary parameter adds a format code and a four-byte length.
    let framing = 14 + 2 + 6;
    assert_eq!(super::bind_length(2, &[limit - framing]), Some(limit));
    assert_eq!(super::bind_length(2, &[limit - framing + 1]), None);
    assert_eq!(super::bind_length(2, &[limit + 1]), None);
    assert_eq!(super::bind_length(usize::MAX, &[]), None);
    assert_eq!(super::bind_length(2, &[usize::MAX]), None);
    // Receive policy is not a request bound. This is arithmetic proof, not a large native send.
    assert!(super::bind_length(2, &[super::MAX_MESSAGE_LEN as usize + 1]).is_some());
    assert!(super::bind_length(2, &vec![0; u16::MAX as usize]).is_some());
    assert_eq!(super::bind_length(2, &vec![0; u16::MAX as usize + 1]), None);
}

#[test]
fn bind_parameter_count_boundary_is_the_actual_frontend_encoder_boundary() {
    let empty: &[u8] = &[];
    for count in [u16::MAX as usize, u16::MAX as usize + 1] {
        let params: Vec<Param<'_>> = std::iter::repeat_n(&empty as Param<'_>, count).collect();
        let stmt = super::Statement {
            name: "s1".into(),
            types: vec![Type::BYTEA; count],
            columns: Arc::new([]),
        };
        let mut encoded = SecureVec::new();
        assert_eq!(
            super::encode_bind(&stmt, params.as_slice(), &mut encoded).is_ok(),
            count == u16::MAX as usize
        );
    }
}

#[test]
fn frontend_encoders_reject_embedded_nul_bytes() {
    let mut out = SecureVec::new();
    assert!(frontend::parse("s\0", "SELECT 1", std::iter::empty(), &mut out).is_err());
    assert!(frontend::parse("s1", "SELECT\x001", std::iter::empty(), &mut out).is_err());
    assert!(frontend::query("SELECT\x001", &mut out).is_err());
    assert!(frontend::close(b'S', "s\0", &mut out).is_err());
    assert!(frontend::describe(b'S', "s\0", &mut out).is_err());
    assert!(frontend::execute("p\0", 0, &mut out).is_err());
    assert!(frontend::startup_message([("user", "a\0b")], &mut out).is_err());
    assert!(frontend::startup_message([("u\0ser", "a")], &mut out).is_err());
    assert!(frontend::sasl_initial_response("SCRAM\0", b"data", &mut out).is_err());
    assert!(frontend::bind(
        "p\0",
        "s1",
        std::iter::empty(),
        std::iter::empty::<u8>(),
        |_, _| Ok(IsNull::Yes),
        std::iter::empty(),
        &mut out,
    )
    .is_err());
    assert!(frontend::bind(
        "p",
        "s\0",
        std::iter::empty(),
        std::iter::empty::<u8>(),
        |_, _| Ok(IsNull::Yes),
        std::iter::empty(),
        &mut out,
    )
    .is_err());
}

#[test]
fn scram_server_final_distinguishes_refusal_from_malformed_and_handles_short_values() {
    for refused in ["e=invalid-proof", "e="] {
        let err = super::scram_server_final(refused.as_bytes()).unwrap_err();
        assert!(
            err.to_string()
                .contains("the server refused SCRAM authentication"),
            "{refused}: {err}"
        );
    }
    for malformed in [
        "v=QUJD,e=invalid-proof",
        "e=invalid-proof,v=QUJD",
        "e=a=b",
        "e=a\0b",
    ] {
        let err = super::scram_server_final(malformed.as_bytes()).unwrap_err();
        assert!(
            err.to_string().contains("malformed SCRAM server-final"),
            "{malformed}: {err}"
        );
    }
    assert_eq!(
        super::scram_server_first(b"r=nonce,s=,i=4096").unwrap(),
        "r=nonce,s=,i=4096"
    );
    assert_eq!(
        super::scram_server_first(b"r=nonce,s=A,i=4096").unwrap(),
        "r=nonce,s=A,i=4096"
    );
    assert_eq!(super::scram_server_final(b"v=").unwrap(), "v=");
    assert_eq!(super::scram_server_final(b"v=A").unwrap(), "v=A");
}

#[test]
fn malformed_sqlstate_stays_rejected_without_exposing_payload() {
    let cfg = Config::parse(concat!("postgres://", "u:pw@db/busbar?sslmode=disable")).unwrap();
    for body in [
        b"SERROR\0Cechoed-secret\0Mmsg\0\0".as_slice(),
        b"SERROR\0C2351a\0Mmsg\0\0".as_slice(),
        b"SERROR\0C\xff\xfe\xfd\xfa\xfb\0Mmsg\0\0".as_slice(),
        b"SERROR\0C23514\0Cechoed-secret\0Mmsg\0\0".as_slice(),
    ] {
        let mut frame = BytesMut::new();
        frame.extend_from_slice(b"E");
        frame.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        frame.extend_from_slice(body);
        let Message::ErrorResponse(body) = Message::parse(&mut frame).unwrap().unwrap() else {
            panic!("error response");
        };
        let error = Error::response(&body, &cfg.credentials);
        assert!(error.as_db_error().is_none());
        assert!(error.code().is_none());
        assert!(!error.to_string().contains("echoed-secret"));
        assert!(!format!("{error:?}").contains("echoed-secret"));
    }
}

#[test]
fn error_field_redacts_password_straddling_truncation_boundary() {
    let secret = "SuperSecretPassword1234567890";
    let cfg = Config::parse(&format!("postgres://u:{secret}@db/busbar?sslmode=disable")).unwrap();
    let pad = "a".repeat(super::MAX_DB_ERROR_FIELD_BYTES - 8);
    let msg = format!("{pad}{secret}tail");
    let decoded = super::decode_error_field(msg.as_bytes(), Some(&cfg.credentials));
    assert!(
        !decoded.as_str().contains("SuperSec"),
        "password prefix must be redacted before truncating: {}",
        &decoded.as_str()[decoded.as_str().len().saturating_sub(32)..]
    );
}
