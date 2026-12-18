// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The original settings and unreachable-database golden covers describe, check and open.
//! The companion `successful_open_and_info_match_the_wire_golden` in `r2_audit.rs` runs this
//! same recorder against its deterministic native database and pins successful open and INFO.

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
