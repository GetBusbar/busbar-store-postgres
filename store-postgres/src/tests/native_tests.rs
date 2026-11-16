// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The native layer's host-free pieces (`native.rs`): the metadata the store writes and judges, the answer
//! records, the failure mapping and the statement parameters. The statements run against a real server in QA.

use super::*;

fn info() -> Info {
    Info {
        dataset: [1; 16],
        atomic_domain: [2; 16],
        authority: [3; 16],
    }
}

#[test]
fn the_metadata_round_trips_and_names_the_store_format() {
    let bytes = metadata::encode(&info()).expect("nonzero identities");
    assert_eq!(bytes.len(), 64);
    let facts = metadata::decode(&bytes).expect("what encode wrote");
    assert_eq!(facts.info, info());
    assert_eq!(facts.physical_version, PHYSICAL_VERSION);
    assert_eq!(PHYSICAL_VERSION, 3, "STORE-TRANSACTIONS r39");
    assert!(facts.local);
}

#[test]
fn a_zero_identity_or_a_damaged_row_is_not_metadata() {
    let mut zero = info();
    zero.dataset = [0; 16];
    assert!(metadata::encode(&zero).is_none());
    let good = metadata::encode(&info()).unwrap();
    for at in [0usize, 7, 61, 63] {
        let mut bad = good;
        bad[at] ^= 0xff;
        assert!(metadata::decode(&bad).is_none(), "byte {at}");
    }
    assert!(metadata::decode(&good[..63]).is_none());
    // An earlier store format decodes (so open can refuse it by name, M4), it is not "damaged".
    let mut old = good;
    old[56..60].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(metadata::decode(&old).unwrap().physical_version, 2);
    old[56..60].copy_from_slice(&0u32.to_le_bytes());
    assert!(metadata::decode(&old).is_none());
}

#[test]
fn info_answers_durable_local_facts_with_the_same_three_identities() {
    let rec = info().rec();
    assert_eq!(
        (rec.dataset, rec.atomic_domain, rec.clock_authority),
        ([1; 16], [2; 16], [3; 16])
    );
    assert_eq!(rec.physical_version, 3);
    assert_eq!(rec.durability, wire::DUR_LOCAL);
}

#[test]
fn a_failure_maps_to_the_class_core_acts_on() {
    let unavailable = Fail::from(Failure::Unavailable);
    assert_eq!(unavailable.code(), failed::F_UNAVAILABLE);
    let invalid = Fail::from(Failure::Invalid("why"));
    assert_eq!(
        (invalid.code(), invalid.text()),
        (refused::R_INVALID, "why")
    );
    assert_eq!(Fail::from(Failure::Corrupt).code(), failed::F_INTERNAL);
    assert_eq!(Fail::from(Failure::Overloaded).code(), failed::F_LIMIT);
    let old = Fail::from(Failure::Version(slot::RECEIPT_ERA_REFUSAL));
    assert_eq!(old.code(), refused::R_VERSION);
    assert_eq!(old.text(), slot::RECEIPT_ERA_REFUSAL);
}

#[test]
fn a_generation_key_of_any_other_length_names_nothing_and_asks_no_server() {
    let at = |ns: [u8; 16], key: &'static [u8]| At {
        namespace: ns,
        key,
        locator: [0; 32],
    };
    assert!(queried(at(wire::GENERATION_NS, &[0; 16])));
    assert!(!queried(at(wire::GENERATION_NS, &[0; 15])));
    assert!(!queried(at(wire::GENERATION_NS, &[0; 17])));
    assert!(queried(at([5; 16], &[0; 3])));
}

#[test]
fn every_statement_binds_the_parameters_its_text_takes() {
    let at = At {
        namespace: [5; 16],
        key: b"k",
        locator: [6; 32],
    };
    let ns = [5u8; 16];
    let writer = [2u8; 16];
    let fp = [4u8; 32];
    for (q, n) in [
        (Q::Lock(true, 1), 1),
        (Q::Bind, 0),
        (Q::Now, 0),
        (Q::Get(at), 1),
        (Q::SlotRow(writer, 1), 2),
        (
            Q::Scan {
                namespace: &ns,
                prefix: b"",
                resume: false,
                after: b"",
                limit: 5,
            },
            5,
        ),
        (Q::Put(at, b"v"), 4),
        (Q::Advance(at, &ns, [1; 8]), 4),
        (Q::Delete(at), 3),
        (Q::DeleteRange(&ns, b"p", 3), 3),
        (
            Q::Record {
                writer: &writer,
                slot: 1,
                seq: 2,
                fp: &fp,
                verdict: 1,
                observed: 9,
            },
            6,
        ),
        (Q::CloseSlots(writer), 1),
    ] {
        assert_eq!(q.count(), n);
        let sql = match q.sql() {
            Sql::Bound(sql) | Sql::Simple(sql) => sql,
        };
        let highest = (1..=9).rev().find(|k| sql.contains(&format!("${k}")));
        assert_eq!(highest.unwrap_or(0), n, "{sql}");
    }
}

#[test]
fn a_key_length_is_written_as_decimal_text_without_allocating() {
    for n in [0u64, 7, 20, 1_000_000, u64::MAX] {
        let (text, len) = length_text(&n).unwrap();
        assert_eq!(std::str::from_utf8(&text[..len]).unwrap(), n.to_string());
    }
}

#[test]
fn the_slot_row_a_replay_answers_is_the_recorded_verdict_at_its_original_time() {
    let row = SlotRow {
        seq: 5,
        fp: [9; 32],
        verdict: Verdict::Conflict,
        observed: 123,
    };
    let answer = row.replay(info().authority);
    assert_eq!(
        (answer.code, answer.observed_at, answer.authority),
        (wire::COMMIT_CONDITION_CONFLICT, 123, [3; 16])
    );
    assert_eq!(slot::judge(Some(&row), 5, &[9; 32]), Judgement::Replay);
    assert_eq!(
        slot::judge(Some(&row), 5, &[1; 32]),
        Judgement::OpIdConflict
    );
    assert_eq!(slot::judge(Some(&row), 4, &[9; 32]), Judgement::Stale);
    assert_eq!(slot::judge(None, 1, &[9; 32]), Judgement::Fresh);
}
