// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE R0 ROWS (MIGRATE-ON-BOOT §4, IF §8.1 `CellRec`): how this store's data step hands core its 1.5.5
//! logical rows. A row is written under `IMPORT_NS`: key = the table tag (one byte) followed by the row's
//! primary-key cells; value = the row's cells in the table's fixed column order. A cell is one record, byte
//! for byte the MIN-3 `CellRec` (the record head: `tag` u16 = `store::tag::CELL`, `_r` u16 = 0, `len` u32;
//! the cell head: `kind` u32, `_r` u32 = 0; the tail; zero padding to a multiple of 8). INT: the tail is an
//! `i64` LE; REAL: the `f64` bits LE; TEXT and BLOB: the bytes; NULL: none.
//! A legacy row (`R0_ROW`) carries no meaning of its own: key = the tag, the TEXT table id (the 1.5.5 table's own
//! name), then the row's primary-key cells; value = the TEXT table id, then every cell of the row in the table's
//! column order, as stored. Core's migrate gives it meaning; this store converts, clamps and groups nothing.

use crate::secure::SecureVec;
use busbar_plugin_sdk::secure::Overflow;
use busbar_plugin_sdk::typed::store as wire;

pub(crate) use wire::IMPORT_NS;

/// The R0 tables, by tag (IF §8.1 `R0_*`). This store writes no row under the tags whose column order named plane
/// meaning (1 key, 5 usage, 6 metering): those tables are legacy rows.
pub(crate) mod table {
    use super::wire;
    pub(crate) const SUMMARY: u8 = wire::R0_SUMMARY;
    pub(crate) const CREDENTIAL: u8 = wire::R0_CREDENTIAL;
    pub(crate) const REVISION: u8 = wire::R0_REVISION;
    pub(crate) const DENY: u8 = wire::R0_DENY;
    pub(crate) const AUDIT: u8 = wire::R0_AUDIT;
    /// A legacy row: the table id, then the row's cells (E01 `R0_ROW`).
    pub(crate) const ROW: u8 = wire::R0_ROW;
    /// The head of one legacy table: its role, its key-cell count and its column names (E01 `R0_HEAD`).
    pub(crate) const HEAD: u8 = wire::R0_HEAD;
    /// The last tag.
    pub(crate) const LAST: u8 = ROW;
}

/// One cell, borrowed from what it is made from.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Cell<'a> {
    Null,
    Int(i64),
    Blob(&'a [u8]),
    Text(&'a str),
}

/// A row's cells may hold a credential: never printed.
impl std::fmt::Debug for Cell<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Int(v) => write!(f, "Int({v})"),
            Self::Text(_) => f.write_str("Text(..)"),
            Self::Blob(_) => f.write_str("Blob(..)"),
        }
    }
}

const ZEROS: [u8; 8] = [0; 8];

/// Exact encoded byte length of `cells`.
fn encoded_size(cells: &[Cell<'_>]) -> usize {
    cells.iter().fold(0usize, |acc, cell| {
        let tail = match cell {
            Cell::Null => 0,
            Cell::Int(_) => 8,
            Cell::Text(text) => text.len(),
            Cell::Blob(bytes) => bytes.len(),
        };
        acc.saturating_add(16)
            .saturating_add(tail.next_multiple_of(8))
    })
}

/// Append `cells` through `out`, each as one record.
fn encode_with(
    cells: &[Cell<'_>],
    out: &mut impl FnMut(&[u8]) -> Result<(), Overflow>,
) -> Result<(), Overflow> {
    for cell in cells {
        let scalar;
        let (kind, tail): (u32, &[u8]) = match cell {
            Cell::Null => (wire::CELL_NULL, &[]),
            Cell::Int(v) => {
                scalar = v.to_le_bytes();
                (wire::CELL_INT, &scalar[..])
            }
            Cell::Text(text) => (wire::CELL_TEXT, text.as_bytes()),
            Cell::Blob(bytes) => (wire::CELL_BLOB, bytes),
        };
        let len = 8 + tail.len();
        let pad = (8 - len % 8) % 8;
        out(&wire::CELL_RECORD.to_le_bytes())?;
        out(&0u16.to_le_bytes())?;
        out(&u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes())?;
        out(&kind.to_le_bytes())?;
        out(&0u32.to_le_bytes())?;
        out(tail)?;
        if pad > 0 {
            out(&ZEROS[..pad])?;
        }
    }
    Ok(())
}

/// An R0 key: the table `tag`, then the primary-key cells.
#[cfg(test)]
pub(crate) fn key(tag: u8, primary: &[Cell<'_>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1usize.saturating_add(encoded_size(primary)));
    out.push(tag);
    let _ = encode_with(primary, &mut |bytes| {
        out.extend_from_slice(bytes);
        Ok(())
    });
    out
}

/// An R0 value: the row's cells in its table's order.
#[cfg(test)]
pub(crate) fn value(cells: &[Cell<'_>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_size(cells));
    let _ = encode_with(cells, &mut |bytes| {
        out.extend_from_slice(bytes);
        Ok(())
    });
    out
}

/// An R0 key in wiping custody: the table `tag`, then the primary-key cells.
pub(crate) fn key_secure(tag: u8, primary: &[Cell<'_>]) -> Result<SecureVec, Overflow> {
    let cap = 1usize.checked_add(encoded_size(primary)).ok_or(Overflow)?;
    let mut out = SecureVec::with_capacity(cap)?;
    out.push(tag)?;
    encode_with(primary, &mut |bytes| out.extend(bytes))?;
    Ok(out)
}

/// An R0 value in wiping custody: the row's cells in its table's order.
pub(crate) fn value_secure(cells: &[Cell<'_>]) -> Result<SecureVec, Overflow> {
    let mut out = SecureVec::with_capacity(encoded_size(cells))?;
    encode_with(cells, &mut |bytes| out.extend(bytes))?;
    Ok(out)
}

/// The table tag of an R0 key (`None` for an empty key).
pub(crate) fn tag_of(key: &[u8]) -> Option<u8> {
    key.first().copied()
}

#[cfg(test)]
#[path = "tests/cells.rs"]
mod tests;
