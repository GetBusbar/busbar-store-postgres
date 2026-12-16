// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE R2 (ARCH X08, OP-S2): the 1.5.5 data step heads every legacy table with one `R0_HEAD` (its role,
//! its key-cell count, the name of every cell of its rows), so core reads the legacy rows by name, never by this
//! backend's table names or column order.

use crate::cells::{self, table, Cell};
use busbar_plugin_sdk::store::{R0_HEAD, R0_KEY, R0_METERING, R0_USAGE};

/// Every legacy relation has a role (`usage_ledger` and `usage_windows` both held usage; `keys` held keys), and a
/// head is the tag and the TEXT table id, then the table id, the role, `pk_cells` and one TEXT name per cell.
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

/// A value's cells as the SDK's own reader sees them: each cell's kind and its tail.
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

/// OP-S1..S3 (ARCH X08, money), server-free: one 1.5.5 `usage_ledger` row as the store reads it (bigint as INT,
/// text as TEXT) becomes one legacy row whose key is the tag, the table id and the primary-key cells in key order,
/// and whose value is the table id then every column as read: a negative count stays negative, the largest stays
/// whole, nothing is clamped, grouped or dropped. Read back through the SDK's reader, every counter column's
/// total over the legacy rows equals its total over the rows read, exactly.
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
        // The primary key (bucket_id, window_start, model), in key order.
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

/// Native failures keep the same ABI classification through migration as through native open.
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

/// A LIVE_WRITER refusal quotes server-chosen session text (user, application name) with its control
/// characters escaped, so a name cannot write terminal escapes or forged lines into the operator's log.
#[test]
fn live_writer_session_text_is_control_escaped() {
    assert_eq!(
        super::escaped("app\x1b[2J\nforged"),
        "app\\u{1b}[2J\\nforged"
    );
    assert_eq!(super::escaped("plain café"), "plain café");
}

/// The live-writer check leaves out a session waiting for the migration key, as `pg_locks` shows a bigint
/// advisory key: its high half, its low half, `objsubid` 1. A 1.6.0 peer booting beside the data step with its
/// own `application_name` waits there, and is not a 1.5.5 writer.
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
    assert!(super::admit_durability(true).is_ok());
    let fail = match super::admit_durability(false) {
        Err(super::Stop::Host(fail)) => fail,
        other => panic!("expected Host refusal, got {}", other.is_ok()),
    };
    assert_eq!(fail.code(), refused::R_INVALID);
    assert_eq!(fail.text(), crate::native::NOT_DURABLE);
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
