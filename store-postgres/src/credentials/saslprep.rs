// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SASLprep with guarded owned buffers: stringprep's `saslprep_into` (the `zeroize` feature)
//! wipes every intermediate buffer and writes the result with one exact-size allocation.

use busbar_contract::secure::SecureString;

/// `None` preserves the original bytes, as PostgreSQL requires on preparation failure.
pub(super) fn password(bytes: &[u8]) -> Option<SecureString> {
    let text = std::str::from_utf8(bytes).ok()?;
    // The fork's out-parameter is its own wiping wrapper (its type comes from the signature): the
    // result is written at its final size, so it moves into custody without a copy and the
    // emptied wrapper wipes nothing more on drop.
    let mut out = Default::default();
    stringprep::saslprep_into(text, &mut out).ok()?;
    Some(SecureString::from(std::mem::take(&mut *out)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guarded_normalization_preserves_order_blocking_hangul_and_exclusions() {
        for (input, expected) in [
            ("I\u{00ad}X", "IX"),
            ("\u{2168}", "IX"),
            ("\u{00aa}", "a"),
            ("\u{1100}\u{1161}\u{11a8}", "\u{ac01}"),
            ("\u{ac01}", "\u{ac01}"),
            ("\u{0315}\u{0300}", "\u{0300}\u{0315}"),
            ("A\u{0305}\u{0300}", "A\u{0305}\u{0300}"),
            ("A\u{0315}\u{0300}", "\u{00c0}\u{0315}"),
            ("A\u{030a}\u{0301}", "\u{01fa}"),
            ("A\u{0301}\u{0327}", "\u{00c1}\u{0327}"),
            ("\u{0344}", "\u{0308}\u{0301}"),
        ] {
            let prepared = password(input.as_bytes()).expect("valid SASLprep");
            assert_eq!(prepared.as_str(), expected);
            fn guarded<T: zeroize::ZeroizeOnDrop>(_: &T) {}
            guarded(&prepared);
        }
    }

    #[test]
    fn guarded_growth_preserves_long_combining_sequences() {
        let input = format!("A{}\u{0300}", "\u{0315}".repeat(64));
        let expected = format!("\u{00c0}{}", "\u{0315}".repeat(64));
        assert_eq!(password(input.as_bytes()).unwrap().as_str(), expected);
        let expansion = "\u{2168}".repeat(64);
        assert_eq!(
            password(expansion.as_bytes()).unwrap().as_str(),
            "IX".repeat(64)
        );
    }

    #[test]
    fn saslprep_keeps_the_unicode_3_2_profile() {
        for (input, expected) in [
            ("\u{2f868}", "\u{2136a}"),
            ("\u{2f874}", "\u{5f33}"),
            ("\u{2f91f}", "\u{43ab}"),
            ("\u{2f95f}", "\u{7aae}"),
            ("\u{2f9bf}", "\u{4d57}"),
            ("\u{f951}", "\u{964b}"),
            ("\u{0627}\u{2132}\u{0628}", "\u{0627}\u{2132}\u{0628}"),
            ("\u{0627}\u{2800}\u{0628}", "\u{0627}\u{2800}\u{0628}"),
        ] {
            assert_eq!(password(input.as_bytes()).unwrap().as_str(), expected);
        }
        for input in ["\u{0627}\u{17b4}\u{0628}", "\u{0627}\u{1885}\u{0628}"] {
            assert!(password(input.as_bytes()).is_none());
        }
    }

    #[test]
    fn invalid_preparation_returns_the_raw_fallback_signal() {
        for input in [
            "",
            "\u{00ad}",
            "\u{0007}",
            "\u{0627}1",
            "a\u{0627}b",
            "\u{0221}",
            "\u{1d2c}",
            "\u{e000}",
        ] {
            assert!(password(input.as_bytes()).is_none());
        }
        assert!(password(&[0xff]).is_none());
        assert_eq!(
            password("\u{0627}\u{0628}".as_bytes()).unwrap().as_str(),
            "\u{0627}\u{0628}"
        );
    }
}
