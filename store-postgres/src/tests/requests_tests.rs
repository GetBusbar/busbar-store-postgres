// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The decode of a read, a scan page and a commit (`requests.rs`), host-free: requests are written with the
//! SDK's own records and read back with the store's decode. The statements themselves run against a real
//! PostgreSQL server (QA owns that matrix); what is checked here is what the statements are handed.

use super::*;
use busbar_plugin_sdk::kinds::store::plumbing::CommitSlot;
use busbar_plugin_sdk::records::{Reply, Writer};

const DATASET: [u8; 16] = [7; 16];
const WRITER: [u8; 16] = [2; 16];
const NS: [u8; 16] = [9; 16];
const OTHER: [u8; 16] = [8; 16];

fn unguarded() -> wire::TimeGuard {
    wire::TimeGuard {
        flags: 0,
        _r: 0,
        not_before: 0,
        before: 0,
    }
}

fn head(slot: u32, seq: u64) -> wire::CandHead {
    wire::CandHead {
        id: wire::AttemptId {
            dataset: DATASET,
            writer: WRITER,
            operation: [3; 16],
            writer_epoch: 1,
            execution_epoch: 1,
        },
        codec: wire::CODEC_VERSION,
        slot,
        seq,
        guard: unguarded(),
    }
}

fn condition(w: &mut Reply, record: u16, ns: [u8; 16], key: &[u8], expected: Option<&[u8]>) {
    let (tag, tail) = match expected {
        None => (wire::PREDICATE_ABSENT, &[][..]),
        Some(value) => (wire::PREDICATE_EXACT, value),
    };
    let head = wire::PredicateRec {
        namespace: ns,
        tag,
        key_len: key.len() as u32,
    };
    w.put_pod_tail(record, &head, &[key, tail].concat())
        .unwrap();
}

fn mutation(w: &mut Reply, ns: [u8; 16], tag: u32, key: &[u8], value: &[u8], exact: u64) {
    let head = wire::MutationRec {
        namespace: ns,
        tag,
        key_len: key.len() as u32,
        exact_length: exact,
    };
    w.put_pod_tail(wire::tag::MUTATION, &head, &[key, value].concat())
        .unwrap();
}

fn candidate(slot: u32, seq: u64, build: impl FnOnce(&mut Reply)) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod(wire::tag::CAND_HEAD, &head(slot, seq)).unwrap();
    build(&mut w);
    w.put(wire::tag::RESULT, b"result").unwrap();
    w.as_bytes().to_vec()
}

#[test]
fn a_commit_decodes_to_owned_conditions_and_mutations_in_order() {
    let bytes = candidate(4, 9, |w| {
        condition(w, wire::tag::FENCE, NS, b"root", Some(b"v1"));
        condition(w, wire::tag::PREDICATE, NS, b"a", None);
        condition(w, wire::tag::PREDICATE, OTHER, b"b", Some(b"old"));
        mutation(w, NS, wire::MUTATION_PUT, b"a", b"new", 0);
        mutation(w, NS, wire::MUTATION_DELETE, b"c", b"", 0);
        mutation(w, NS, wire::MUTATION_DELETE_RANGE, b"p", b"", 3);
    });
    let c = decode_commit(&bytes).expect("a well-formed candidate");
    assert_eq!(c.id.dataset, DATASET);
    assert_eq!(c.id.writer, WRITER);
    assert_eq!(c.slot, CommitSlot::Slotted { slot: 4, seq: 9 });
    assert_eq!(c.fences.len(), 1);
    assert_eq!(
        (c.fences[0].key.as_slice(), &c.fences[0].expected[..]),
        (&b"root"[..], &b"v1"[..])
    );
    assert_eq!(c.predicates.len(), 2);
    assert_eq!(c.predicates[0].tag, wire::PREDICATE_ABSENT);
    assert!(c.predicates[0].expected.is_empty());
    assert_eq!(c.predicates[1].namespace, OTHER);
    let tags: Vec<u32> = c.mutations.iter().map(|m| m.tag).collect();
    assert_eq!(
        tags,
        [
            wire::MUTATION_PUT,
            wire::MUTATION_DELETE,
            wire::MUTATION_DELETE_RANGE
        ]
    );
    assert_eq!(c.mutations[2].exact_length, 3);
    assert_eq!(&c.mutations[0].value[..], b"new");
}

#[test]
fn a_self_fenced_send_has_no_slot_and_a_bad_slot_is_refused() {
    let fenced = candidate(wire::SLOT_SELF_FENCED, 0, |_| {});
    assert_eq!(decode_commit(&fenced).unwrap().slot, CommitSlot::SelfFenced);
    // N1: slot below MAX_SLOTS needs seq >= 1; the self-fenced slot needs seq 0; nothing else is a slot.
    for (slot, seq) in [(0, 0), (wire::MAX_SLOTS, 1), (wire::SLOT_SELF_FENCED, 1)] {
        let bytes = candidate(slot, seq, |_| {});
        let e = decode_commit(&bytes).err().expect("N1 refuses it");
        assert_eq!(e.code(), refused::R_INVALID, "{slot} {seq}");
    }
}

#[test]
fn the_sdk_decode_faults_what_g2_forbids() {
    // G2: a mutation of the generation namespace, a slot-namespace Put, and a generation condition whose
    // key is not a 16-byte namespace never reach the store.
    for build in [
        (|w: &mut Reply| mutation(w, wire::GENERATION_NS, wire::MUTATION_PUT, b"k", b"v", 0))
            as fn(&mut Reply),
        |w| mutation(w, wire::SLOT_NS, wire::MUTATION_PUT, &[1; 16], b"v", 0),
        |w| {
            mutation(
                w,
                wire::SLOT_NS,
                wire::MUTATION_DELETE_RANGE,
                &[1; 15],
                b"",
                20,
            )
        },
        |w| {
            mutation(
                w,
                wire::SLOT_NS,
                wire::MUTATION_DELETE_RANGE,
                &[1; 16],
                b"",
                19,
            )
        },
        |w| condition(w, wire::tag::PREDICATE, wire::GENERATION_NS, b"short", None),
    ] {
        assert!(decode_commit(&candidate(1, 1, build)).is_err());
    }
    // G1: the one slot-namespace mutation is the per-writer DeleteRange.
    let ok = candidate(1, 1, |w| {
        mutation(
            w,
            wire::SLOT_NS,
            wire::MUTATION_DELETE_RANGE,
            &[1; 16],
            b"",
            20,
        );
    });
    assert!(decode_commit(&ok).is_ok());
}

#[test]
fn the_lock_order_is_one_entry_per_namespace_in_byte_order_exclusive_when_mutated() {
    let bytes = candidate(1, 1, |w| {
        condition(w, wire::tag::FENCE, OTHER, b"f", None);
        condition(w, wire::tag::PREDICATE, NS, b"p", None);
        // A condition on a generation record locks the namespace its key names (G2).
        condition(w, wire::tag::PREDICATE, wire::GENERATION_NS, &NS, None);
        mutation(w, NS, wire::MUTATION_PUT, b"k", b"v", 0);
    });
    let commit = decode_commit(&bytes).unwrap();
    let order = commit.lock_order();
    assert_eq!(order, [(OTHER, false), (NS, true)]);
}

#[test]
fn a_read_decodes_its_addresses_and_locks_them_shared() {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::READ_HEAD,
        &wire::ReadHead {
            dataset: DATASET,
            guard: wire::TimeGuard {
                flags: wire::TIME_BEFORE,
                _r: 0,
                not_before: 0,
                before: 50,
            },
        },
    )
    .unwrap();
    for (ns, key) in [(NS, &b"a"[..]), (OTHER, b"b"), (NS, b"c")] {
        w.put_pod_tail(wire::tag::ADDRESS, &wire::AddressRec { namespace: ns }, key)
            .unwrap();
    }
    let r = decode_read(w.as_bytes()).unwrap();
    assert_eq!(r.dataset, DATASET);
    assert_eq!(r.addresses.len(), 3);
    assert_eq!(&r.addresses[1].key[..], b"b");
    assert_eq!(r.lock_order(), [(OTHER, false), (NS, false)]);
    assert!(permits(&r.guard, 49).unwrap());
    assert!(!permits(&r.guard, 50).unwrap());
}

#[test]
fn a_time_guard_is_an_interval_and_stray_flags_are_malformed() {
    let g = |flags, not_before, before| wire::TimeGuard {
        flags,
        _r: 0,
        not_before,
        before,
    };
    assert!(permits(&g(0, 0, 0), 5).unwrap(), "zero is unguarded");
    let both = g(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE, 10, 20);
    assert!(!permits(&both, 9).unwrap());
    assert!(permits(&both, 10).unwrap());
    assert!(permits(&both, 19).unwrap());
    assert!(!permits(&both, 20).unwrap());
    assert!(permits(&g(4, 0, 0), 5).is_err());
}

fn scan_head(flags: u32, max_rows: u32, max_bytes: u64, generation: u64) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_pod(
        wire::tag::SCAN_HEAD,
        &wire::ScanHead {
            dataset: DATASET,
            namespace: NS,
            flags,
            max_rows,
            generation,
            max_bytes,
        },
    )
    .unwrap();
    w.put(wire::tag::SCAN_PREFIX, b"pre").unwrap();
    if flags & wire::SCAN_FLAG_AFTER != 0 {
        w.put(wire::tag::SCAN_AFTER, b"pre-last").unwrap();
    }
    w.as_bytes().to_vec()
}

#[test]
fn a_scan_decodes_its_page_and_pins_a_continuation_to_its_generation() {
    let first = decode_scan(&scan_head(0, 10, 1000, 0)).unwrap();
    assert_eq!((first.max_rows, first.max_bytes), (10, 1000));
    assert!(first.after.is_none() && first.pinned.is_none());
    assert_eq!(&first.prefix[..], b"pre");
    let next = decode_scan(&scan_head(
        wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION,
        10,
        1000,
        7,
    ))
    .unwrap();
    assert_eq!(next.after.as_deref(), Some(&b"pre-last"[..]));
    assert_eq!(next.pinned, Some(7));
    // A continuation without its generation is refused unless the caller allows change; so is an empty page.
    assert!(decode_scan(&scan_head(wire::SCAN_FLAG_AFTER, 10, 1000, 0)).is_err());
    assert!(decode_scan(&scan_head(
        wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_ALLOW_CHANGE,
        10,
        1000,
        0
    ))
    .is_ok());
    assert!(decode_scan(&scan_head(0, 0, 1000, 0)).is_err());
    assert!(decode_scan(&scan_head(0, 10, 0, 0)).is_err());
    assert!(decode_scan(&scan_head(0x80, 10, 1000, 0)).is_err());
}

#[test]
fn prepared_commit_keeps_owned_payloads_after_the_input_is_wiped() {
    let mut bytes = candidate(1, 1, |w| {
        condition(w, wire::tag::FENCE, OTHER, b"fence", Some(b"expected"));
        mutation(w, NS, wire::MUTATION_PUT, b"key", b"payload", 0);
    });
    let c = decode_commit(&bytes).unwrap();
    bytes.fill(0);
    assert_eq!(&c.fences[0].key[..], b"fence");
    assert_eq!(&c.fences[0].expected[..], b"expected");
    assert_eq!(&c.mutations[0].key[..], b"key");
    assert_eq!(&c.mutations[0].value[..], b"payload");
}

#[test]
fn generation_targets_are_only_mutated_namespaces_including_slot_closure() {
    let bytes = candidate(1, 1, |w| {
        condition(w, wire::tag::FENCE, OTHER, b"fence", None);
        condition(w, wire::tag::PREDICATE, wire::GENERATION_NS, &WRITER, None);
        mutation(w, NS, wire::MUTATION_PUT, b"second", b"two", 0);
        mutation(w, NS, wire::MUTATION_PUT, b"first", b"one", 0);
        mutation(
            w,
            wire::SLOT_NS,
            wire::MUTATION_DELETE_RANGE,
            &WRITER,
            b"",
            20,
        );
    });
    let c = decode_commit(&bytes).unwrap();
    let plan = c.lock_order();
    let targets: Vec<_> = plan
        .iter()
        .filter_map(|(ns, exclusive)| exclusive.then_some(*ns))
        .collect();
    let mut wanted = vec![NS, wire::SLOT_NS];
    wanted.sort();
    assert_eq!(targets, wanted);
    assert!(plan.contains(&(OTHER, false)));
    assert!(plan.contains(&(WRITER, false)));
    assert_eq!(&c.mutations[0].key[..], b"second");
    assert_eq!(&c.mutations[1].key[..], b"first");
    let no_effects = decode_commit(&candidate(1, 1, |w| {
        condition(w, wire::tag::PREDICATE, NS, b"read-only", None);
    }))
    .unwrap();
    assert!(no_effects
        .lock_order()
        .iter()
        .all(|(_, exclusive)| !exclusive));
}

fn read_of_len(len: usize) -> Vec<u8> {
    let build = |key: usize| {
        let mut w = Reply::new();
        w.put_pod(
            wire::tag::READ_HEAD,
            &wire::ReadHead {
                dataset: DATASET,
                guard: unguarded(),
            },
        )
        .unwrap();
        w.put_pod_tail(
            wire::tag::ADDRESS,
            &wire::AddressRec { namespace: NS },
            &vec![1u8; key],
        )
        .unwrap();
        w.as_bytes().to_vec()
    };
    let base = build(0).len();
    let bytes = build(len - base);
    assert_eq!(bytes.len(), len);
    bytes
}

#[test]
fn a_request_over_the_ceiling_is_refused_before_decoding() {
    let over = vec![0u8; REQUEST_MAX + 1];
    let refusals = [
        decode_read(&over).err().expect("a read over the ceiling"),
        decode_scan(&over).err().expect("a scan over the ceiling"),
        decode_commit(&over)
            .err()
            .expect("a commit over the ceiling"),
    ];
    for refusal in refusals {
        assert_eq!(refusal.code(), refused::R_INVALID);
        assert_eq!(refusal.text(), "request exceeds the input budget");
    }
    // Exactly the ceiling is not a size refusal: this valid read decodes.
    let at = read_of_len(REQUEST_MAX);
    assert_eq!(decode_read(&at).unwrap().addresses.len(), 1);
    // An at-ceiling scan and commit that fail for another reason do not fail for size.
    let at = vec![0u8; REQUEST_MAX];
    for refusal in [decode_scan(&at).err(), decode_commit(&at).err()]
        .into_iter()
        .flatten()
    {
        assert_ne!(refusal.text(), "request exceeds the input budget");
    }
}

/// B1 (STORE-ATOMIC, lane 1A) as it stands for this store: it has no instance input budget (its settings hold only
/// `url`); the one bound it admits a request by is the fixed [`REQUEST_MAX`], and that must not fall below the
/// `max_out` it declares (`native::ANSWER_MAX`, the one commit bound core sizes a commit by), or a commit core is
/// entitled to send would be refused R_INVALID for ever.
#[test]
fn the_request_ceiling_is_not_below_the_declared_max_out() {
    assert!(
        REQUEST_MAX >= crate::native::ANSWER_MAX,
        "the request ceiling {REQUEST_MAX} is below max_out {}",
        crate::native::ANSWER_MAX
    );
    let at_bound = vec![0u8; crate::native::ANSWER_MAX];
    assert!(
        admit(&at_bound).is_ok(),
        "a request of exactly max_out bytes is admitted"
    );
}
