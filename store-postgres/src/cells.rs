// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Encodes 1.5.5 rows under `IMPORT_NS` as 8-byte-padded `CellRec` records (`key = tag || pk cells`,
//! `value = row cells`; legacy `R0_ROW` entries prefix both with the table name).

use crate::secure::SecureVec;
use busbar_plugin_sdk::secure::Overflow;
use busbar_plugin_sdk::typed::store as wire;

pub(crate) use wire::IMPORT_NS;

// Tags 1 (key), 5 (usage), and 6 (metering) are omitted here and exported as legacy `ROW` records.
pub(crate) mod table {
    use super::wire;
    pub(crate) const SUMMARY: u8 = wire::R0_SUMMARY;
    pub(crate) const CREDENTIAL: u8 = wire::R0_CREDENTIAL;
    pub(crate) const REVISION: u8 = wire::R0_REVISION;
    pub(crate) const DENY: u8 = wire::R0_DENY;
    pub(crate) const AUDIT: u8 = wire::R0_AUDIT;
    pub(crate) const ROW: u8 = wire::R0_ROW;
    pub(crate) const HEAD: u8 = wire::R0_HEAD;
    pub(crate) const LAST: u8 = ROW;
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Cell<'a> {
    Null,
    Int(i64),
    Blob(&'a [u8]),
    Text(&'a str),
}

// Cells may hold credentials; redact text and blob payloads in Debug.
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

pub(crate) fn key_secure(tag: u8, primary: &[Cell<'_>]) -> Result<SecureVec, Overflow> {
    let cap = 1usize.checked_add(encoded_size(primary)).ok_or(Overflow)?;
    let mut out = SecureVec::with_capacity(cap)?;
    out.push(tag)?;
    encode_with(primary, &mut |bytes| out.extend(bytes))?;
    Ok(out)
}

pub(crate) fn value_secure(cells: &[Cell<'_>]) -> Result<SecureVec, Overflow> {
    let mut out = SecureVec::with_capacity(encoded_size(cells))?;
    encode_with(cells, &mut |bytes| out.extend(bytes))?;
    Ok(out)
}

pub(crate) fn tag_of(key: &[u8]) -> Option<u8> {
    key.first().copied()
}

#[cfg(test)]
#[path = "tests/cells.rs"]
mod tests;
