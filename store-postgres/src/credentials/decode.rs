// SPDX-License-Identifier: Apache-2.0
use super::Bytes;
use crate::secure::SecureVec;
use percent_encoding::percent_decode_str;

// Returns true if every `%` in `s` is followed by two ASCII hex digits.
pub(crate) fn well_formed(s: &str) -> bool {
    let b = s.as_bytes();
    !b.iter().enumerate().any(|(i, &c)| {
        c == b'%'
            && !(b.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit))
    })
}

// Lenient percent-decoding into a wiping buffer; decoded length never exceeds `s.len()`.
pub(super) fn decode(s: &str) -> Bytes {
    let mut out = SecureVec::with_capacity(s.len()).expect("credential ingestion allocation");
    for b in percent_decode_str(s) {
        out.extend_from_slice(&[b]);
    }
    out
}
