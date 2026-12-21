// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::cells::{self, table, Cell};
use busbar_plugin_sdk::store::{R0_HEAD, R0_KEY, R0_METERING, R0_USAGE};

#[test]
fn r0_rows_head_names_every_cell() {
    assert_eq!(table::HEAD, R0_HEAD);
    let mut names: Vec<&str> = super::legacy_names().collect();
    names.sort();
    assert_eq!(
        names,
        ["keys", "usage_ledger", "usage_metering", "usage_windows"]
    );
    assert_eq!(super::role_of("keys"), Some(R0_KEY));
    assert_eq!(super::role_of("usage_ledger"), Some(R0_USAGE));
    assert_eq!(super::role_of("usage_windows"), Some(R0_USAGE));
    assert_eq!(super::role_of("usage_metering"), Some(R0_METERING));
    let columns = ["bucket_id", "window_start", "model"];
    let Ok((key, value)) = super::head_row_secure("usage_ledger", R0_USAGE, 3, &columns) else {
        panic!("a head row encodes");
    };
    let mut want = vec![
        Cell::Text("usage_ledger"),
        Cell::Int(i64::from(R0_USAGE)),
        Cell::Int(3),
    ];
    want.extend(columns.map(Cell::Text));
    let want_key = cells::key_secure(R0_HEAD, &[Cell::Text("usage_ledger")]).expect("a key");
    assert_eq!(key.as_slice()[0], R0_HEAD);
    assert_eq!(key.as_slice(), want_key.as_slice());
    assert_eq!(
        value.as_slice(),
        cells::value_secure(&want).expect("a value").as_slice(),
        "the table id, role, pk_cells, then one name per cell that follows the table id in each row"
    );
}

fn read_back(bytes: &[u8]) -> Vec<(u32, Vec<u8>)> {
    let mut recs = busbar_plugin_sdk::records::Records::new(bytes);
    let mut out = Vec::new();
    while let Some(rec) = recs.next_rec() {
        let (head, tail) = rec
            .expect("a well-formed record")
            .pod_tail::<busbar_plugin_sdk::store::CellRec>()
            .expect("a CellRec");
        out.push((head.kind, tail.to_vec()));
    }
    out
}

#[test]
fn r0_rows_round_trip_totals_exact() {
    use super::V;
    use busbar_plugin_sdk::store::{CELL_INT, CELL_TEXT};
    let names = [
        "bucket_id",
        "window_start",
        "model",
        "tokens_input",
        "tokens_output",
        "tokens_cache_read",
        "tokens_cache_write",
    ];
    let legacy = super::Legacy {
        name: "usage_ledger",
        role: R0_USAGE,
        names: names.iter().map(|n| (*n).to_owned()).collect(),
        cols: names.iter().map(|n| (*n).to_owned()).collect(),
        kinds: b"titiiii".to_vec(),
        pk: vec![0, 1, 2],
    };
    let text = |t: &str| V::T(t.to_owned());
    let source: Vec<Vec<V>> = vec![
        vec![
            text("vk_x08"),
            V::I(1_700_000_000),
            text("m-x08"),
            V::I(i64::MAX),
            V::I(7),
            V::I(-3),
            V::I(0),
        ],
        vec![
            text("vk_x08"),
            V::I(1_700_000_000),
            text("m-other"),
            V::I(11),
            V::I(-5),
            V::I(13),
            V::I(17),
        ],
    ];
    let (mut copied, mut want) = ([0_i128; 4], [0_i128; 4]);
    for row in &source {
        let Ok((key, value)) = legacy.encode_secure(row) else {
            panic!("a legacy row encodes");
        };
        let cells: Vec<Cell<'_>> = row.iter().map(V::cell).collect();
        let mut want_key = vec![Cell::Text("usage_ledger")];
        want_key.extend_from_slice(&cells[..3]);
        assert_eq!(
            key.as_slice(),
            cells::key_secure(table::ROW, &want_key)
                .expect("a key")
                .as_slice(),
            "the key: the tag, the table id, the primary-key cells"
        );
        let read = read_back(value.as_slice());
        assert_eq!(
            read.len(),
            1 + names.len(),
            "the table id, then every column"
        );
        assert_eq!(read[0], (CELL_TEXT, b"usage_ledger".to_vec()));
        for (i, ((kind, tail), stored)) in read[1..].iter().zip(row).enumerate() {
            match stored {
                V::I(v) => {
                    assert_eq!(*kind, CELL_INT, "`{}` is an INT cell", names[i]);
                    let got = i64::from_le_bytes(tail[..].try_into().expect("an i64"));
                    assert_eq!(got, *v, "`{}` copied as read", names[i]);
                    if i >= 3 {
                        copied[i - 3] += i128::from(got);
                        want[i - 3] += i128::from(*v);
                    }
                }
                V::T(t) => assert_eq!((*kind, tail), (CELL_TEXT, &t.as_bytes().to_vec())),
                _ => panic!("the fixture holds INT and TEXT cells only"),
            }
        }
    }
    assert_eq!(copied, want, "every counter column's total, exactly");
    assert_eq!(copied, [i128::from(i64::MAX) + 11, 2, 10, 17]);
}

#[test]
fn native_creation_failures_keep_their_fail_codes() {
    use busbar_plugin_sdk::fail::{failed, refused};

    use crate::native::Failure;

    for (failure, expected) in [
        (Failure::Unavailable, failed::F_UNAVAILABLE),
        (Failure::Corrupt, failed::F_INTERNAL),
        (Failure::Overloaded, failed::F_LIMIT),
        (Failure::Invalid("invalid request"), refused::R_INVALID),
        (Failure::Version("unsupported format"), refused::R_VERSION),
    ] {
        let fail = match super::native_failed(failure) {
            super::Stop::Host(fail) => fail,
            super::Stop::Refuse(text) => super::fail_of(text),
            _ => panic!("unexpected migration stop for {failure:?}"),
        };
        assert_eq!(fail.code(), expected, "{failure:?}");
        assert_eq!(
            fail.text(),
            busbar_plugin_sdk::fail::Fail::from(failure).text()
        );
    }
}

#[test]
fn live_writer_session_text_is_control_escaped() {
    assert_eq!(
        super::escaped("app\x1b[2J\nforged"),
        "app\\u{1b}[2J\\nforged"
    );
    assert_eq!(super::escaped("plain café"), "plain café");
}

#[test]
fn live_writer_session_text_is_bounded() {
    let quoted = super::escaped(&"é".repeat(1 << 20));
    assert!(quoted.ends_with(" [truncated]"), "{}", quoted.len());
    assert_eq!(
        quoted.chars().filter(|c| *c == 'é').count(),
        super::QUOTED_CHARS
    );
    let exact = "a".repeat(super::QUOTED_CHARS);
    assert_eq!(
        super::escaped(&exact),
        exact,
        "a name at the bound is whole"
    );
}

#[test]
fn the_live_writer_check_leaves_out_waiters_on_the_migration_key() {
    let (high, low) = (super::MIGRATE_KEY >> 32, super::MIGRATE_KEY & 0xffff_ffff);
    assert_eq!((high, low), (1_651_864_418, 1_634_885_488));
    for part in [
        "l.locktype = 'advisory' AND NOT l.granted".to_string(),
        format!("l.classid = {high}::oid AND l.objid = {low}::oid AND l.objsubid = 1"),
    ] {
        assert!(super::SESSIONS.contains(&part), "{part}");
    }
}

#[test]
fn migration_durability_check_matches_native_open_refusal() {
    use busbar_plugin_sdk::fail::refused;

    for setting in [
        "current_setting('fsync') = 'on'",
        "current_setting('full_page_writes') = 'on'",
        "current_setting('synchronous_commit') = 'on'",
        "NOT pg_catalog.pg_is_in_recovery()",
        "current_setting('transaction_read_only') = 'off'",
    ] {
        assert!(crate::native::DURABLE.contains(setting), "{setting}");
    }
    assert!(super::admit_durability(true, true).is_ok());
    let refusal = |configured, writable| match super::admit_durability(configured, writable) {
        Err(super::Stop::Host(fail)) => fail,
        other => panic!("expected Host refusal, got {}", other.is_ok()),
    };
    for writable in [true, false] {
        let fail = refusal(false, writable);
        assert_eq!(fail.code(), refused::R_INVALID);
        assert_eq!(fail.text(), crate::native::NOT_DURABLE);
    }
    let fail = refusal(true, false);
    assert_eq!(fail.code(), refused::R_CONFLICT);
    assert!(fail.text().ends_with("(SQLSTATE 25006)"), "{}", fail.text());
}

#[test]
fn migration_diagnostic_identifiers_escape_control_characters() {
    let bad_schema = "pub\x1b[2J\nlic";
    let bad_db = "db\r\x07name";
    let bad_source = "src\x1b]0;title\x07";
    let held = vec!["pid 7".to_owned()];
    let counts = [0_i64; super::TAGS];

    for diagnostic in [
        super::fresh_report(bad_schema),
        super::migrate_report(bad_schema, &counts, &counts),
        super::live_writer_locked_refusal(bad_schema, bad_db, &held),
        super::schema_mismatch_refusal(bad_db, bad_source, Some(bad_schema)),
    ] {
        assert!(
            !diagnostic.chars().any(char::is_control),
            "unescaped control character in diagnostic: {diagnostic:?}"
        );
    }
    assert_eq!(super::ident(bad_schema), "\"pub\x1b[2J\nlic\"");
}

#[test]
fn the_data_step_transaction_bounds_its_lock_waits() {
    for bound in [
        "BEGIN ISOLATION LEVEL READ COMMITTED",
        "SET LOCAL lock_timeout = '30s'",
        "SET LOCAL idle_in_transaction_session_timeout = '60s'",
        "SET LOCAL synchronous_commit = on",
    ] {
        assert!(super::MIGRATION_BEGIN.contains(bound), "{bound}");
    }
}

#[test]
fn only_a_lock_wait_on_the_legacy_relations_is_a_live_writer_refusal() {
    use super::{legacy_locked, stopped, LegacyLock, Stop};
    use crate::pgwire::{Config, Error};
    use busbar_plugin_sdk::fail::failed;

    let lock_wait = || Error::server("55P03", "canceling statement due to lock timeout");
    assert!(matches!(Stop::from(lock_wait()), Stop::Locked));
    assert!(matches!(
        legacy_locked(lock_wait(), LegacyLock::Exclusive),
        Stop::LegacyLocked(LegacyLock::Exclusive)
    ));
    assert!(matches!(
        legacy_locked(
            Error::server("42501", "permission denied"),
            LegacyLock::AccessExclusive
        ),
        Stop::Db(_)
    ));

    let config = Config::parse("host=db user=u sslmode=disable").unwrap();
    let fail = stopped(Stop::from(lock_wait()), &config);
    assert_eq!(fail.code(), failed::F_UNAVAILABLE);
    assert!(fail.text().contains("open again once that session ends"));
    assert!(!fail.text().contains("LIVE_WRITER"));
}

// CVE-2018-1058: polymorphic calls/operators are `pg_catalog`-qualified; multi-arg `unnest` is rewritten by PostgreSQL.
#[test]
fn the_data_step_names_its_polymorphic_calls_in_pg_catalog() {
    let catalog = super::catalog_sql();
    assert!(
        catalog.contains("c.relname OPERATOR(pg_catalog.~~) 'busbar155\\_%'"),
        "{catalog}"
    );
    assert!(!catalog.contains(" LIKE "), "{catalog}");
    assert!(
        super::LEGACY_COLUMNS.contains("LATERAL pg_catalog.unnest(i.indkey) WITH ORDINALITY"),
        "{}",
        super::LEGACY_COLUMNS
    );
    assert!(super::INSERT.contains(" FROM unnest($1::bytea[], $3::bytea[], $4::bytea[]) "));
}

// Connections prefix `application_name` with `APPLICATION_NAME` (`busbar-1.6`), and `SESSIONS`
// excludes that prefix via the same constant so peers with custom `application_name` values are
// never treated as 1.5.5 live writers.
#[test]
fn every_1_6_connection_is_named_so_the_live_writer_check_leaves_it_out() {
    use crate::pgwire::{Config, APPLICATION_NAME};

    let named = Config::parse("host=db user=u sslmode=disable application_name=fleet-a").unwrap();
    assert_eq!(
        named.application_name.as_deref(),
        Some("busbar-1.6:fleet-a")
    );
    let url = Config::parse("postgres://u@db/d?sslmode=disable&application_name=fleet-a").unwrap();
    assert_eq!(url.application_name, named.application_name);
    assert_eq!(
        Config::parse("host=db user=u sslmode=disable")
            .unwrap()
            .application_name,
        None,
        "the connection is then named APPLICATION_NAME itself"
    );
    assert!(named
        .application_name
        .as_deref()
        .is_some_and(|name| name.starts_with(APPLICATION_NAME)));
    assert!(
        super::SESSIONS.contains("coalesce(a.application_name, '') <> $1::text")
            && super::SESSIONS
                .contains("coalesce(a.application_name, '') NOT LIKE ($1::text || ':%')"),
        "the check's pattern is bound from APPLICATION_NAME, not spelled"
    );
    assert!(!super::SESSIONS.contains("busbar-1.6"));
}

#[test]
fn source_pages_bound_projected_bytes_before_the_driver_retains_rows() {
    use super::{source_page_sql, BATCH_BYTES, PAGE, SPECS};
    for spec in &SPECS {
        assert_eq!(spec.cols.len(), spec.kinds.len());
        let sql = source_page_sql("s", spec.from, spec.cols, spec.kinds, "pk", "");
        assert!(sql.contains("ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING"));
        assert!(sql.contains(&format!("ORDER BY pk LIMIT {PAGE}")));
        assert!(sql.ends_with(&format!("WHERE ahead < {BATCH_BYTES} ORDER BY ahead")));
        assert_eq!(
            sql.matches("pg_catalog.octet_length(").count(),
            spec.kinds.iter().filter(|&&kind| kind != b'i').count()
        );
    }
    let sql = source_page_sql(
        "s",
        "keys",
        &["id::text", "payload", "n::int8"],
        b"tbi",
        "id",
        " WHERE id > $1",
    );
    assert!(sql.contains("coalesce(pg_catalog.octet_length(payload), 0)"));
    assert!(sql.contains("WHERE id > $1 ORDER BY id LIMIT"));
}

#[test]
fn legacy_timeout_reports_only_possible_conflicting_holders() {
    use super::{holders_sql, LegacyLock};
    let lock = holders_sql(LegacyLock::Exclusive);
    let rename = holders_sql(LegacyLock::AccessExclusive);
    for sql in [&lock, &rename] {
        assert!(sql.contains("a.datid = l.database"));
        assert!(sql.contains("a.datname = current_database()"));
        assert!(sql.contains("l.locktype = 'relation' AND l.granted"));
        assert!(sql.contains("n.nspname = $1::text AND c.relname IN ("));
        for (name, _) in super::RELATIONS {
            assert!(sql.contains(&format!("'{name}'")));
        }
    }
    assert!(lock.contains("l.mode <> 'AccessShareLock'"));
    assert!(!rename.contains("AccessShareLock"));
    let text = super::live_writer_locked_refusal("public", "db", &["pid 7".into()]);
    assert!(text.contains("Possible holders") && text.contains("pid 7"));
    assert!(!text.contains("close"));
}

#[test]
fn migration_server_errors_share_runtime_classes_and_redact_diagnostics() {
    use crate::pgwire::{Config, Error};
    use busbar_plugin_sdk::fail::Fail;
    let config = Config::parse("postgres://u:secret%0Aword@db/d?sslmode=disable").unwrap();
    for state in ["42501", "28P01", "25006", "53100", "57014"] {
        let error = Error::server(state, "denied secret\nword");
        let code = crate::native::SqlCode::of(&error).unwrap();
        let expected = Fail::from(crate::native::Failure::Server(code));
        let got = super::stopped(error.into(), &config);
        assert_eq!(
            (got.status().0, got.code()),
            (expected.status().0, expected.code())
        );
        assert!(
            got.text().contains(&format!("{state}: denied <redacted>")),
            "{}",
            got.text()
        );
    }
}
