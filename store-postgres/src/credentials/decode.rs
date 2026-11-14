// SPDX-License-Identifier: Apache-2.0
use super::Bytes;
use zeroize::Zeroizing;
pub(super) fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub(super) fn decode(s: &str) -> Bytes {
    let b = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                busbar_contract::secure::append(&mut out, &[h << 4 | l]);
                i += 3;
                continue;
            }
        }
        busbar_contract::secure::append(&mut out, &[b[i]]);
        i += 1;
    }
    out
}
