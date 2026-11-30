// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, info) for each settings bag of the conformance cases and one valid bag was recorded
//! from the image before its port to the typed interface, and the image must answer exactly it. The open's NEEDs get
//! the answer core gives when the database cannot be reached ([`golden::unreachable`]), which is deterministic. A
//! changed byte fails here with the transcript.

mod golden;

const BAGS: &[&[u8]] = &[
    br#"{}"#,
    br#"{"url":5}"#,
    br#"{"url":"   "}"#,
    br#"{"url":"not a connection string"}"#,
    br#"{"url":"postgres://u:pw@db.internal/busbar?sslmode=prefer"}"#,
    br#"{"url":"postgres://u:pw@db.internal/busbar?sslmode=allow"}"#,
    br#"{"url":"postgres://db.internal/busbar"}"#,
    br#"{"url":"postgres://u:pw@db.internal/busbar?sslmode=require","legacy":true}"#,
    br#"{"url":"postgres://u:pw@db.internal/busbar?sslmode=disable"}"#,
];

#[test]
fn the_wire_is_the_recorded_golden() {
    let mut wire = String::new();
    for bag in BAGS {
        wire += &golden::store(&busbar_store_postgres::PLUGIN, bag, golden::unreachable);
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
