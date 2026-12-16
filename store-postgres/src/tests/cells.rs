// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The R0 cell encoding read back through the SDK's own record reader.

use super::*;
use busbar_plugin_sdk::records::Records;

/// What the SDK's own reader sees in a value: every cell a well-formed `CellRec` record.
#[test]
fn a_value_is_a_run_of_cell_records_the_sdk_reads_back() {
    let bytes = value_secure(&[
        Cell::Int(-5),
        Cell::Null,
        Cell::Text("abc"),
        Cell::Blob(&[1, 2, 3, 4, 5, 6, 7, 8]),
    ])
    .expect("a value");
    assert_eq!(bytes.as_slice().len() % 8, 0);
    let mut recs = Records::new(bytes.as_slice());
    let mut kinds = Vec::new();
    while let Some(rec) = recs.next_rec() {
        let (head, tail) = rec
            .expect("a well-formed record")
            .pod_tail::<wire::CellRec>()
            .expect("a CellRec");
        kinds.push((head.kind, tail.to_vec()));
    }
    assert_eq!(
        kinds,
        vec![
            (wire::CELL_INT, (-5i64).to_le_bytes().to_vec()),
            (wire::CELL_NULL, vec![]),
            (wire::CELL_TEXT, b"abc".to_vec()),
            (wire::CELL_BLOB, vec![1, 2, 3, 4, 5, 6, 7, 8]),
        ]
    );
}

#[test]
fn a_key_leads_with_its_table_tag() {
    let k = key_secure(table::DENY, &[Cell::Text("sub")]).expect("a key");
    assert_eq!(tag_of(k.as_slice()), Some(table::DENY));
    assert_eq!(tag_of(&[]), None);
}
