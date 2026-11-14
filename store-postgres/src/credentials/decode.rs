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
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    // Decoding never lengthens: every byte goes through the SDK's one wiping growth path
    // (LINT-RULES LR-117) into the one exact allocation.
    for b in percent_decode_str(s) {
        busbar_contract::secure::push(&mut out, b);
    }
    out
}
