// SPDX-License-Identifier: Apache-2.0
use super::Bytes;
use percent_encoding::percent_decode_str;
use zeroize::Zeroizing;

/// Every `%` in `s` is followed by two hex digits (the strict spelling libpq and the URL rules
/// accept).
pub(crate) fn well_formed(s: &str) -> bool {
    let b = s.as_bytes();
    !b.iter().enumerate().any(|(i, &c)| {
        c == b'%'
            && !(b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
    })
}

/// Lenient percent-decoding into a wiping buffer: a malformed escape stays literal.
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
