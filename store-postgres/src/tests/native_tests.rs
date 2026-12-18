// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The native layer's host-free pieces (`native.rs`): the metadata the store writes and judges, the answer
//! records, the failure mapping and the statement parameters. The statements run against a real server in QA.

use super::*;

use busbar_plugin_sdk::types::Status;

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
    assert_eq!(
        PHYSICAL_VERSION, 4,
        "STORE-TRANSACTIONS r39 plus the scan index"
    );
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
    assert_eq!(rec.physical_version, 4);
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
    // A host crypto failure keeps the host's class, never "postgres connection unavailable".
    for e in [CryptoErr::Unavailable, CryptoErr::Rng, CryptoErr::Limit] {
        let fail = Fail::from(Failure::Crypto(e));
        assert_eq!(fail.code(), Fail::from(e).code(), "{e:?}");
        assert_ne!(fail.text(), unavailable.text(), "{e:?}");
    }
}

/// A server's `ErrorResponse` keeps its SQLSTATE: a refused role or grant, a read-only standby and a full server
/// are not a lost connection, so core does not retry them as one; every other class stays unavailable and names
/// its SQLSTATE; a driver error with no SQLSTATE (the connection) is unavailable as before. No server text.
#[test]
fn a_server_error_keeps_its_sqlstate_and_a_permanent_one_is_not_unavailable() {
    for (code, status, class) in [
        (*b"42501", Status::REFUSED, refused::R_DENIED),
        (*b"28P01", Status::REFUSED, refused::R_DENIED),
        (*b"25006", Status::REFUSED, refused::R_CONFLICT),
        (*b"53100", Status::FAILED, failed::F_UPSTREAM),
        (*b"40001", Status::FAILED, failed::F_UNAVAILABLE),
        (*b"57P01", Status::FAILED, failed::F_UNAVAILABLE),
    ] {
        let fail = Fail::from(Failure::Server(SqlCode(code)));
        let name = std::str::from_utf8(&code).unwrap();
        assert_eq!(
            (fail.status().0, fail.code()),
            (status.0, class),
            "SQLSTATE {name}"
        );
        assert!(
            fail.text().ends_with(&format!("(SQLSTATE {name})")),
            "{name}: {}",
            fail.text()
        );
    }
    assert_eq!(
        db(crate::pgwire::Error::connect("reset by peer")),
        Failure::Unavailable
    );
}

/// A scan page's statement does the work of the rows it returns: it walks the index one probe per row and
/// takes the next row only after one that fits both bounds, instead of summing a window over every candidate
/// up to the row bound (`LIMIT $7`) under the namespace lock. The statement runs against a live server in QA.
#[test]
fn a_scan_page_walks_only_the_rows_it_returns() {
    assert!(SCAN.starts_with("WITH RECURSIVE walk"), "{SCAN}");
    assert!(!SCAN.contains(" OVER "), "no window over the candidates");
    assert!(!SCAN.contains("LIMIT $7"), "no row-bound candidate set");
    assert_eq!(SCAN.matches("LIMIT 1\n").count(), 2, "one probe per row");
    assert!(
        SCAN.contains("WHERE w.position<$7 AND w.total<=$8::text::numeric\n"),
        "a step follows only a row inside both bounds"
    );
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
        (Q::Durable, 0),
        (Q::Commit, 0),
        (Q::Lock(true, 1), 1),
        (Q::Bind, 0),
        (Q::Now, 0),
        (Q::Get(at), 1),
        (Q::GetMany(&[&at.locator]), 1),
        (Q::Address(at), 1),
        (Q::Match(at, 1), 2),
        (Q::SlotRow(writer, 1), 2),
        (Q::Placeholder(writer, 1), 2),
        (
            Q::Scan {
                namespace: &ns,
                lower: b"",
                prefix: b"",
                resume: false,
                after: b"",
                limit: 5,
                max_bytes: 100,
            },
            8,
        ),
        (Q::Put(at, b"v"), 4),
        (Q::Advance(at, &ns, [1; 8]), 4),
        (Q::Delete(at), 3),
        (Q::DeleteRange(&ns, b"p", 3), 5),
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

/// The scan index holds a key's first 1,024 bytes: a prefix's keys are exactly the keys whose head
/// lies between the two bounds, whatever the prefix's and the key's lengths.
#[test]
fn a_prefixs_index_bounds_hold_every_key_with_it_and_no_other() {
    let head = |key: &[u8]| key[..key.len().min(KEY_HEAD)].to_vec();
    let long = [7u8; KEY_HEAD + 9];
    let prefixes: [&[u8]; 6] = [b"", b"a", b"ab", &[0xff], &[0xff, 0xff], &long];
    let mut keys: Vec<Vec<u8>> = vec![
        vec![],
        b"a".to_vec(),
        b"a\0".to_vec(),
        b"ab".to_vec(),
        b"ab\xff\xff".to_vec(),
        b"ac".to_vec(),
        b"b".to_vec(),
        b"`".to_vec(),
        vec![0xff],
        vec![0xff, 0xff, 0],
        vec![0xfe, 0xff],
        long.to_vec(),
        [&long[..], b"tail"].concat(),
        long[..KEY_HEAD].to_vec(),
    ];
    keys.push([b"a".as_slice(), &[0xff; KEY_HEAD + 3]].concat());
    for prefix in prefixes {
        let lower = key_head(prefix);
        let upper = upper_head(prefix);
        for key in &keys {
            let inside = lower <= &head(key)[..] && head(key)[..] <= upper[..];
            assert!(
                inside || !key.starts_with(prefix),
                "a key with the prefix is outside its bounds: {prefix:?} {key:?}"
            );
            if prefix.len() <= KEY_HEAD {
                assert_eq!(inside, key.starts_with(prefix), "{prefix:?} {key:?}");
            }
        }
    }
    // Ordering by head, then key, is key order: a page reads the index in the order core asked for.
    let mut by_key = keys.clone();
    by_key.sort();
    keys.sort_by(|a, b| (head(a), a).cmp(&(head(b), b)));
    assert_eq!(keys, by_key);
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

#[test]
fn capacity_dimensions_are_the_actual_mutation_parameter_encodings() {
    use crate::pgtypes::Type;
    use crate::secure::SecureVec;

    let namespace = [5; 16];
    let key = b"a-key";
    let value = b"a-value";
    for (tag, ns, length) in [
        (wire::MUTATION_PUT, namespace, 0),
        (wire::MUTATION_DELETE, namespace, 0),
        (wire::MUTATION_DELETE_RANGE, namespace, u64::MAX),
        (wire::MUTATION_DELETE_RANGE, wire::SLOT_NS, 16),
    ] {
        let key: &[u8] = if ns == wire::SLOT_NS { &[7; 16] } else { key };
        let mutation = slot::Mut {
            namespace: ns,
            tag,
            key,
            value,
            exact_length: length,
        };
        let at = At {
            namespace: ns,
            key,
            locator: [9; 32],
        };
        let query = match tag {
            wire::MUTATION_PUT => Q::Put(at, value),
            wire::MUTATION_DELETE => Q::Delete(at),
            _ if ns == wire::SLOT_NS => Q::CloseSlots([7; 16]),
            _ => Q::DeleteRange(&ns, key, length),
        };
        let (sql, lengths, count) = mutation_bind(&mutation).unwrap();
        assert_eq!(count, query.count());
        let Sql::Bound(actual_sql) = query.sql() else {
            panic!("bound mutation")
        };
        assert_eq!(sql, actual_sql);
        for (k, expected) in lengths[..count].iter().enumerate() {
            let mut bytes = SecureVec::new();
            let ty = if sql == DELETE_RANGE && k == 4 {
                Type::TEXT
            } else {
                Type::BYTEA
            };
            query
                .put(k, &mut |p| p.to_sql_checked(&ty, &mut bytes))
                .unwrap();
            assert_eq!(*expected, bytes.len(), "{sql} parameter {k}");
        }
    }
}

/// A scan page stops where the 16 MiB answer is full, whatever `max_bytes` core asks for (its scans ask
/// for 32 MiB): of three 6 MiB rows the answer carries two, so the page answers two and continues,
/// instead of every scan of the namespace failing with a full reply.
#[test]
fn a_scan_page_stops_where_the_answer_is_full() {
    const ROW: usize = 6 << 20;
    let mut room = sized(std::mem::size_of::<wire::ScanDone>());
    for _ in 0..2 {
        room = answer_admits(room, ROW).expect("two 6 MiB rows fit one answer");
    }
    assert_eq!(answer_admits(room, ROW), None, "a third does not");
    assert!(answer_admits(sized(0), ANSWER_MAX).is_none());
    assert_eq!(u64::try_from(ANSWER_MAX).ok(), Some(16 << 20));
}

/// When rows remain, NEXT repeats the last key: a page gives back its last rows until that key fits the
/// answer too, and a page that can keep none refuses as no page can hold its first row.
#[test]
fn a_continued_page_gives_back_rows_until_its_continuation_fits() {
    let key = |len: usize| held(&vec![7u8; len]).unwrap();
    let start = sized(std::mem::size_of::<wire::ScanDone>());
    // A short key first, then a long one that leaves no room for itself again as NEXT.
    let long = ANSWER_MAX / 2;
    let mut rows = vec![(key(8), key(8)), (key(long), key(0))];
    let room = [8 + 8, long]
        .into_iter()
        .try_fold(start, answer_admits)
        .expect("both rows fit the answer");
    give_back(&mut rows, room).expect("the short-keyed row stays");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.as_slice().len(), 8);
    // A page whose only row fits with room for its key as NEXT keeps it.
    let mut rows = vec![(key(8), key(8))];
    give_back(&mut rows, answer_admits(start, 16).unwrap()).unwrap();
    assert_eq!(rows.len(), 1);
    // One row that fits alone but not with its key repeated: no page can hold it.
    let mut rows = vec![(key(long), key(0))];
    let room = answer_admits(start, long).expect("the row alone fits");
    assert!(matches!(
        give_back(&mut rows, room),
        Err(Failure::Invalid(_))
    ));
    assert!(rows.is_empty());
}

/// Counts how many times `NsLocks` asks for a namespace's key (each ask is a host SHA-256 in `native`).
fn asks(locks: &NsLocks, namespaces: &[[u8; 16]], rounds: usize) -> (usize, Vec<i64>) {
    let n = std::cell::Cell::new(0usize);
    let mut seen = Vec::new();
    for _ in 0..rounds {
        for ns in namespaces {
            let key = locks
                .get(ns, || {
                    n.set(n.get() + 1);
                    Ok(i64::from(ns[0]) * 1000 + 7)
                })
                .expect("a key");
            seen.push(key);
        }
    }
    (n.get(), seen)
}

#[test]
fn a_namespace_lock_key_is_hashed_once_per_namespace_not_once_per_op() {
    let locks = NsLocks::default();
    let (n, seen) = asks(&locks, &[[1; 16], [2; 16], [3; 16]], 100);
    eprintln!("namespace lock hashes for 100 ops over 3 namespaces: {n}");
    // Golden: every answer is the namespace's own key, in order, every round.
    for (i, key) in seen.iter().enumerate() {
        let ns = u8::try_from(i % 3 + 1).unwrap();
        assert_eq!(*key, i64::from(ns) * 1000 + 7);
    }
    assert_eq!(n, 3, "one hash per namespace, not one per op");
}

#[test]
fn the_lock_key_cache_is_bounded_and_past_its_bound_still_answers_exactly() {
    let locks = NsLocks::default();
    let many: Vec<[u8; 16]> = (1..=40u8).map(|b| [b; 16]).collect();
    let (n, seen) = asks(&locks, &many, 3);
    eprintln!("namespace lock hashes for 3 rounds over 40 namespaces: {n}");
    for (i, key) in seen.iter().enumerate() {
        let ns = u8::try_from(i % 40 + 1).unwrap();
        assert_eq!(*key, i64::from(ns) * 1000 + 7);
    }
    // 16 are kept (hashed once); the 24 past the bound are hashed on each of the 3 rounds.
    assert_eq!(n, 16 + 24 * 3);
}

#[test]
fn a_failed_hash_is_not_kept() {
    let locks = NsLocks::default();
    assert!(locks.get(&[9; 16], || Err(Failure::Unavailable)).is_err());
    assert_eq!(locks.get(&[9; 16], || Ok(5)).unwrap(), 5);
    assert_eq!(locks.get(&[9; 16], || Err(Failure::Corrupt)).unwrap(), 5);
}

#[test]
fn mutation_bind_rejects_unknown_tag_in_slot_ns() {
    let mutation = slot::Mut {
        namespace: wire::SLOT_NS,
        tag: 99,
        key: &[7; 16],
        value: &[],
        exact_length: 16,
    };
    assert!(matches!(mutation_bind(&mutation), Err(Failure::Invalid(_))));
    let bad_len = slot::Mut {
        namespace: wire::SLOT_NS,
        tag: wire::MUTATION_DELETE_RANGE,
        key: &[7; 15],
        value: &[],
        exact_length: 16,
    };
    assert!(matches!(mutation_bind(&bad_len), Err(Failure::Invalid(_))));
}

#[test]
fn time_guard_permits_bounds_and_rejects_unknown_flags() {
    let unguarded = wire::TimeGuard {
        flags: 0,
        _r: 0,
        not_before: 100,
        before: 50,
    };
    assert_eq!(permits(&unguarded, 0), Ok(true));
    assert_eq!(permits(&unguarded, u64::MAX), Ok(true));

    let lower = wire::TimeGuard {
        flags: wire::TIME_NOT_BEFORE,
        _r: 0,
        not_before: 10,
        before: 0,
    };
    assert_eq!(permits(&lower, 9), Ok(false));
    assert_eq!(permits(&lower, 10), Ok(true));

    let upper = wire::TimeGuard {
        flags: wire::TIME_BEFORE,
        _r: 0,
        not_before: 0,
        before: 20,
    };
    assert_eq!(permits(&upper, 19), Ok(true));
    assert_eq!(permits(&upper, 20), Ok(false));

    let window = wire::TimeGuard {
        flags: wire::TIME_NOT_BEFORE | wire::TIME_BEFORE,
        _r: 0,
        not_before: 10,
        before: 20,
    };
    assert_eq!(permits(&window, 9), Ok(false));
    assert_eq!(permits(&window, 10), Ok(true));
    assert_eq!(permits(&window, 19), Ok(true));
    assert_eq!(permits(&window, 20), Ok(false));

    let invalid_flag = wire::TimeGuard {
        flags: wire::TIME_NOT_BEFORE | 0x80,
        _r: 0,
        not_before: 0,
        before: 0,
    };
    assert!(matches!(
        permits(&invalid_flag, 10),
        Err(Failure::Invalid(_))
    ));
}

#[test]
fn lock_plan_orders_and_upgrades_shared_to_exclusive_per_namespace() {
    let ns_a = [1_u8; 16];
    let ns_b = [2_u8; 16];
    let ns_c = [3_u8; 16];
    let commit = slot::Commit {
        head: slot::CommitHead {
            id: wire::AttemptId {
                dataset: [0x11; 16],
                writer: [0x22; 16],
                operation: [0x33; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: 0,
            guard: wire::TimeGuard {
                flags: 0,
                _r: 0,
                not_before: 0,
                before: 0,
            },
            slot: slot::CommitSlot::SelfFenced,
            fences: vec![slot::Cond {
                namespace: ns_c,
                tag: wire::PREDICATE_ABSENT,
                key: b"k1",
                expected: b"",
            }],
        },
        predicates: vec![slot::Cond {
            namespace: ns_a,
            tag: wire::PREDICATE_ABSENT,
            key: b"k2",
            expected: b"",
        }],
        mutations: vec![
            slot::Mut {
                namespace: ns_b,
                tag: wire::MUTATION_PUT,
                key: b"k3",
                value: b"v3",
                exact_length: 0,
            },
            slot::Mut {
                namespace: ns_a,
                tag: wire::MUTATION_DELETE,
                key: b"k2",
                value: b"",
                exact_length: 0,
            },
        ],
        result: b"",
    };
    let plan = lock_plan(&commit).unwrap();
    assert_eq!(plan, [(ns_a, true), (ns_b, true), (ns_c, false)]);
}

#[test]
fn metadata_decode_checks_identities_and_durability_values() {
    let good = metadata::encode(&info()).unwrap();
    for offset in [24_usize, 40] {
        let mut zero_id = good;
        zero_id[offset..offset + 16].fill(0);
        assert!(metadata::decode(&zero_id).is_none());
    }
    for (durability, expected_local) in [
        (0_u8, Some(false)),
        (1, Some(true)),
        (2, Some(false)),
        (3, None),
    ] {
        let mut buf = good;
        buf[60] = durability;
        assert_eq!(
            metadata::decode(&buf).map(|f| f.local),
            expected_local,
            "durability {durability}"
        );
    }
}

#[test]
fn give_back_pops_multiple_trailing_long_key_rows_and_read_admits_bounds_answer() {
    let key = |len: usize| held(&vec![7_u8; len]).unwrap();
    let start = sized(std::mem::size_of::<wire::ScanDone>());
    let long1 = ANSWER_MAX / 2;
    let long2 = ANSWER_MAX / 4;
    let mut rows = vec![
        (key(8), key(8)),
        (key(16), key(16)),
        (key(long1), key(0)),
        (key(long2), key(0)),
    ];
    let room = [16_usize, 32, long1, long2]
        .into_iter()
        .try_fold(start, answer_admits)
        .expect("four rows fit");
    give_back(&mut rows, room).expect("pops both long-key rows");
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0.as_slice().len(), 8);
    assert_eq!(rows[1].0.as_slice().len(), 16);

    let read_start = sized(std::mem::size_of::<wire::ReadDone>());
    assert!(read_admits(read_start, ANSWER_MAX).is_none());
    let mut used = read_start;
    used = read_admits(used, 1024).expect("1 KiB value fits");
    assert!(read_admits(used, ANSWER_MAX).is_none());
}

/// A scan page asks the server for no more rows than the store can hold for one answer: each row the store
/// keeps costs its framing in the answer and its own retention (the received `Row` and the two wiping copies),
/// so a page of a million empty rows, which the 16 MiB answer's framing alone would admit, is cut to the rows
/// whose retention stays within the answer bound. Core's smaller `max_rows` is kept as asked.
#[test]
fn a_scan_page_of_tiny_rows_keeps_the_stores_own_memory_within_the_answer_bound() {
    let framing_only = ANSWER_MAX / row_room(0);
    let cap = page_row_cap(usize::MAX);
    assert!(cap > 0);
    assert!(
        cap.saturating_mul(row_room(0) + RETAINED_ROW) <= ANSWER_MAX,
        "{cap} rows"
    );
    assert!(
        cap.saturating_mul(10) <= framing_only,
        "{cap} rows against the framing's {framing_only}"
    );
    assert!(RETAINED_ROW >= std::mem::size_of::<Row>() + 2 * std::mem::size_of::<Held>());
    assert_eq!(page_row_cap(10), 10);
    assert_eq!(page_row_cap(cap + 1), cap);
}

/// A PUT whose row no continued scan page can carry (it fits alone, not with its key as NEXT) is
/// refused at preflight as capacity, so it never stalls the namespace's scans; deletes are not judged.
#[test]
fn a_put_no_continued_scan_page_can_carry_is_refused_before_the_transaction() {
    let long = vec![7u8; ANSWER_MAX / 2];
    let start = sized(std::mem::size_of::<wire::ScanDone>());
    assert!(
        answer_admits(start, long.len()).is_some(),
        "the row alone fits"
    );
    let put = |key: &'static [u8], value: &'static [u8]| slot::Mut {
        namespace: [5; 16],
        tag: wire::MUTATION_PUT,
        key,
        value,
        exact_length: 0,
    };
    let long: &'static [u8] = long.leak();
    assert!(!scannable(&put(long, b"")));
    assert!(scannable(&put(b"k", b"v")));
    assert!(scannable(&slot::Mut {
        tag: wire::MUTATION_DELETE,
        ..put(long, b"")
    }));
}

/// Every check binds the metadata again: a marker of another durability than local is not this
/// dataset, as open refuses it, even with the same identities and format.
#[test]
fn a_bound_marker_must_be_local() {
    let good = metadata::encode(&info()).unwrap();
    assert_eq!(bound_facts(&good, info()), Ok(()));
    for durability in [0u8, 2] {
        let mut other = good;
        other[60] = durability;
        assert_eq!(
            bound_facts(&other, info()),
            Err(Failure::Corrupt),
            "durability {durability}"
        );
    }
}

/// A sequence past int8 cannot be recorded: refused before any read, never stored negative.
#[test]
fn a_slot_sequence_past_int8_is_refused_before_any_read() {
    assert_eq!(
        slot_columns(CommitSlot::Slotted {
            slot: 3,
            seq: 1 << 63
        }),
        Err(Failure::Invalid("sequence beyond int8"))
    );
    assert_eq!(
        slot_columns(CommitSlot::Slotted {
            slot: 3,
            seq: u64::try_from(i64::MAX).unwrap()
        }),
        Ok(Some((3, i64::MAX)))
    );
    assert_eq!(slot_columns(CommitSlot::SelfFenced), Ok(None));
}

/// A condition reads only what it judges: an absence the address alone, an exact value its stored
/// value only at the expected length, so a check holds no more stored bytes than its request.
#[test]
fn a_condition_reads_only_what_it_judges() {
    let at = At {
        namespace: [5; 16],
        key: b"k",
        locator: [6; 32],
    };
    let cond = |tag: u32, expected: &'static [u8]| slot::Cond {
        namespace: [5; 16],
        tag,
        key: b"k",
        expected,
    };
    assert!(matches!(
        cond_q(&cond(wire::PREDICATE_ABSENT, b""), at),
        Q::Address(_)
    ));
    assert!(matches!(
        cond_q(&cond(wire::PREDICATE_EXACT, b"abc"), at),
        Q::Match(_, 3)
    ));
    assert!(MATCH.contains("CASE WHEN octet_length(value)=$2::int4 THEN value END"));
    assert!(!ADDRESS.contains("value"));
    // A generation key of another length asks no server, so it reads nothing.
    let conds = [cond(wire::PREDICATE_ABSENT, b"")];
    let unasked = [At {
        namespace: wire::GENERATION_NS,
        key: b"short",
        locator: [0; 32],
    }];
    assert_eq!(cond_reads(&conds, &unasked).count(), 0);
}
