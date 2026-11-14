// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The lenient percent decoder's table (DEPENDENCY-LADDER S19): a `%` not followed by two hex
//! digits stays literal and the scan resumes at the next byte; `+` is never a space.

use super::decode::decode;

#[test]
fn lenient_percent_decoding_keeps_malformed_escapes_literal() {
    for (input, want) in [
        ("", &b""[..]),
        ("plain", b"plain"),
        ("%41%42", b"AB"),
        ("%2f%2F", b"//"),
        ("a+b", b"a+b"),
        ("%", b"%"),
        ("%4", b"%4"),
        ("abc%", b"abc%"),
        ("%zz%41", b"%zzA"),
        ("%%41", b"%A"),
        ("%4%41", b"%4A"),
        ("%e2%82%ac", "\u{20ac}".as_bytes()),
        ("%FF%00", b"\xff\x00"),
    ] {
        assert_eq!(&decode(input)[..], want, "{input:?}");
    }
}
