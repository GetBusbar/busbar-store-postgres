// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SASLprep (RFC 4013) over the published `stringprep` tables and `unicode-normalization`'s
//! character functions, with every intermediate in wiping custody: the code points live in a
//! [`SecureVec`] (growth copies and wipes, truncation wipes the cut, drop wipes the rest) and the
//! result is written straight into a [`SecureString`].
//!
//! The profile is the one PostgreSQL's `pg_saslprep` (src/common/saslprep.c) applies when it builds a
//! role's SCRAM verifier, so the proof is computed over the bytes the verifier was: normalization is
//! current-Unicode NFKC (the five CJK compatibility ideographs corrected after 3.2 decompose as they
//! do now), unassigned code points (RFC 3454 table A.1) are refused only in the normalized output, and
//! the bidirectional check uses RFC 3454's own tables (the code points whose category changed from L
//! after 3.2 keep their 3.2 category). An empty result is refused.

use busbar_plugin_sdk::secure::Overflow;
use stringprep::tables;
use unicode_normalization::char::{canonical_combining_class, compose, decompose_compatible};

use crate::secure::{SecureString, SecureVec};

/// `None` preserves the original bytes, as PostgreSQL requires on preparation failure.
pub(super) fn password(bytes: &[u8]) -> Option<SecureString> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut chars = Chars::with_capacity(text.len())?;
    for c in text.chars() {
        // 2.1 Mapping
        let c = if tables::non_ascii_space_character(c) {
            ' '
        } else {
            c
        };
        if tables::commonly_mapped_to_nothing(c) {
            continue;
        }
        // 2.2 Normalization (KC): compatibility decomposition first. An unassigned code point is
        // judged after normalization (2.5), as PostgreSQL judges it: one NFKC maps to an assigned
        // character (U+1D2C to `A`) is prepared, not refused.
        let mut held = Ok(());
        decompose_compatible(c, |d| {
            if held.is_ok() {
                held = chars.push(d);
            }
        });
        held.ok()?;
    }
    if chars.is_empty() {
        return None;
    }

    // Canonical ordering.
    canonical_order(&mut chars)?;

    // Canonical composition, in place.
    let mut starter = None;
    let mut last_class = 0;
    let mut written = 0;
    for read in 0..chars.len() {
        let c = chars.get(read);
        let class = canonical_combining_class(c);
        if let Some(at) = starter {
            if last_class == 0 || last_class < class {
                if let Some(composed) = compose(chars.get(at), c) {
                    chars.set(at, composed);
                    continue;
                }
            }
        }
        chars.set(written, c);
        if class == 0 {
            starter = Some(written);
        }
        last_class = class;
        written += 1;
    }
    chars.truncate(written);

    // 2.3 Prohibited Output
    if chars.iter().any(prohibited) {
        return None;
    }
    // 2.4 Bidirectional Characters
    if chars.iter().any(tables::bidi_r_or_al)
        && (chars.iter().any(unicode_3_2_bidi_l)
            || !tables::bidi_r_or_al(chars.get(0))
            || !tables::bidi_r_or_al(chars.get(chars.len() - 1)))
    {
        return None;
    }
    // 2.5 Unassigned Code Points
    if chars.iter().any(tables::unassigned_code_point) {
        return None;
    }

    let len = chars
        .iter()
        .try_fold(0_usize, |n, c| n.checked_add(c.len_utf8()))?;
    let mut out = SecureString::with_capacity(len);
    for c in chars.iter() {
        out.push(c);
    }
    Some(out)
}

/// Short non-starter runs stay in place with bounded work; longer out-of-order runs switch to a
/// linear-time stable counting sort over the 256 Unicode canonical combining classes.
const SMALL_COMBINING_RUN: usize = 16;

/// Stable Unicode canonical ordering over each contiguous run of non-starters (`ccc > 0`), with
/// every intermediate held in wiping custody.
fn canonical_order(chars: &mut Chars) -> Option<()> {
    let len = chars.len();
    let mut i = 0;
    while i < len {
        let first_class = canonical_combining_class(chars.get(i));
        if first_class == 0 {
            i += 1;
            continue;
        }
        let start = i;
        let mut prev_class = first_class;
        let mut ordered = true;
        i += 1;
        while i < len {
            let class = canonical_combining_class(chars.get(i));
            if class == 0 {
                break;
            }
            if class < prev_class {
                ordered = false;
            }
            prev_class = class;
            i += 1;
        }
        if ordered {
            continue;
        }
        let end = i;
        let run_len = end - start;
        if run_len <= SMALL_COMBINING_RUN {
            for k in (start + 1)..end {
                let class = canonical_combining_class(chars.get(k));
                let mut j = k;
                while j > start && canonical_combining_class(chars.get(j - 1)) > class {
                    chars.swap(j - 1, j);
                    j -= 1;
                }
            }
        } else {
            let mut counts = Counts::new()?;
            for idx in start..end {
                let class = canonical_combining_class(chars.get(idx));
                counts.set(class, counts.get(class) + 1);
            }
            let mut offset = 0_usize;
            for class in 0..=u8::MAX {
                let count = counts.get(class);
                counts.set(class, offset);
                offset += count;
            }
            let mut scratch = Chars::zeroed(run_len)?;
            for idx in start..end {
                let c = chars.get(idx);
                let class = canonical_combining_class(c);
                let dst = counts.get(class);
                counts.set(class, dst + 1);
                scratch.set(dst, c);
            }
            for offset in 0..run_len {
                chars.set(start + offset, scratch.get(offset));
            }
        }
    }
    Some(())
}

/// 256 combining-class counters and prefix offsets in wiping custody.
struct Counts(SecureVec);

impl Counts {
    const BUCKETS: usize = 256;
    const WIDTH: usize = std::mem::size_of::<usize>();

    fn new() -> Option<Self> {
        let mut buf = SecureVec::with_capacity(Self::BUCKETS * Self::WIDTH).ok()?;
        let zero = 0_usize.to_le_bytes();
        for _ in 0..Self::BUCKETS {
            buf.extend(&zero).ok()?;
        }
        Some(Self(buf))
    }

    fn get(&self, class: u8) -> usize {
        let at = usize::from(class) * Self::WIDTH;
        let mut raw = [0; Self::WIDTH];
        raw.copy_from_slice(&self.0[at..at + Self::WIDTH]);
        usize::from_le_bytes(raw)
    }

    fn set(&mut self, class: u8, value: usize) {
        let at = usize::from(class) * Self::WIDTH;
        self.0[at..at + Self::WIDTH].copy_from_slice(&value.to_le_bytes());
    }
}

/// Code points as 4-byte little-endian scalars in byte custody.
struct Chars(SecureVec);

impl Chars {
    const WIDTH: usize = 4;

    /// Room for `n` code points up front; a compatibility expansion past it grows by copy-and-wipe.
    fn with_capacity(n: usize) -> Option<Self> {
        let bytes = n.checked_mul(Self::WIDTH)?;
        SecureVec::with_capacity(bytes).ok().map(Self)
    }

    /// `n` zeroed scalar slots up front, in wiping custody.
    fn zeroed(n: usize) -> Option<Self> {
        let mut chars = Self::with_capacity(n)?;
        for _ in 0..n {
            chars.push('\0').ok()?;
        }
        Some(chars)
    }

    fn len(&self) -> usize {
        self.0.len() / Self::WIDTH
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn push(&mut self, c: char) -> Result<(), Overflow> {
        self.0.extend(&u32::from(c).to_le_bytes())
    }

    fn get(&self, i: usize) -> char {
        let at = i * Self::WIDTH;
        let mut scalar = [0; Self::WIDTH];
        scalar.copy_from_slice(&self.0[at..at + Self::WIDTH]);
        // Only `push` and `set` write here, and both write a `char`. Were a scalar ever invalid, it
        // reads as U+FFFF, a noncharacter the prohibited-output check (C.4) refuses: fail closed.
        char::from_u32(u32::from_le_bytes(scalar)).unwrap_or('\u{ffff}')
    }

    fn set(&mut self, i: usize, c: char) {
        let at = i * Self::WIDTH;
        self.0[at..at + Self::WIDTH].copy_from_slice(&u32::from(c).to_le_bytes());
    }

    fn swap(&mut self, i: usize, j: usize) {
        let (a, b) = (self.get(i), self.get(j));
        self.set(i, b);
        self.set(j, a);
    }

    /// Keep the first `n` code points; the cut tail is wiped.
    fn truncate(&mut self, n: usize) {
        self.0.truncate(n * Self::WIDTH);
    }

    fn iter(&self) -> impl Iterator<Item = char> + '_ {
        (0..self.len()).map(|i| self.get(i))
    }
}

fn prohibited(c: char) -> bool {
    tables::non_ascii_space_character(c) // C.1.2
        || tables::ascii_control_character(c) // C.2.1
        || tables::non_ascii_control_character(c) // C.2.2
        || tables::private_use(c) // C.3
        || tables::non_character_code_point(c) // C.4
        || tables::surrogate_code(c) // C.5
        || tables::inappropriate_for_plain_text(c) // C.6
        || tables::inappropriate_for_canonical_representation(c) // C.7
        || tables::change_display_properties_or_deprecated(c) // C.8
        || tables::tagging_character(c) // C.9
}

/// Bidirectional category L (RFC 3454 table D.2) as of Unicode 3.2, for the code points whose
/// category has changed since.
fn unicode_3_2_bidi_l(c: char) -> bool {
    match c {
        '\u{0cbf}'
        | '\u{0cc6}'
        | '\u{1734}'
        | '\u{2132}'
        | '\u{2800}'..='\u{28ff}'
        | '\u{302e}'..='\u{302f}' => false,
        '\u{17b4}'..='\u{17b5}'
        | '\u{1885}'..='\u{1886}'
        | '\u{1d6c1}'
        | '\u{1d6db}'
        | '\u{1d6fb}'
        | '\u{1d715}'
        | '\u{1d735}'
        | '\u{1d74f}'
        | '\u{1d76f}'
        | '\u{1d789}'
        | '\u{1d7a9}'
        | '\u{1d7c3}' => true,
        _ => tables::bidi_l(c),
    }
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

        // U+33C2 ("a.m.") is 3 UTF-8 bytes and NFKC-decomposes into 4 scalars, so repeating it
        // exceeds the initial `Chars::with_capacity(text.len())` scalar budget (256 > 192) and
        // exercises `SecureVec` copy-and-wipe growth.
        let expansion = "\u{33c2}".repeat(64);
        let expected_expansion = "a.m.".repeat(64);
        assert!(
            expected_expansion.chars().count() > expansion.len(),
            "expansion fixture must exceed initial scalar capacity"
        );
        let mut chars = Chars::with_capacity(expansion.len()).expect("initial allocation");
        let initial_cap = chars.0.capacity();
        for c in expansion.chars() {
            decompose_compatible(c, |d| chars.push(d).expect("growth"));
        }
        assert!(
            chars.0.capacity() > initial_cap,
            "Chars buffer must grow past initial capacity"
        );
        assert_eq!(
            password(expansion.as_bytes()).unwrap().as_str(),
            expected_expansion
        );
    }

    #[test]
    fn canonical_ordering_is_stable_and_linear_on_long_combining_runs() {
        // Mixed combining marks spanning multiple classes with repeated distinct marks inside the
        // same class: class 202 (0328, 0327), class 220 (0317, 0316), class 230 (0302, 0300, 0301),
        // class 232 (0315, 031a). Relative order within each class must be preserved.
        let unit = "\u{0315}\u{031a}\u{0302}\u{0300}\u{0317}\u{0328}\u{0301}\u{0316}\u{0327}";
        let reps = 200;
        let input = format!("X{}", unit.repeat(reps));
        let expected = format!(
            "X{}{}{}{}",
            "\u{0328}\u{0327}".repeat(reps),
            "\u{0317}\u{0316}".repeat(reps),
            "\u{0302}\u{0300}\u{0301}".repeat(reps),
            "\u{0315}\u{031a}".repeat(reps),
        );
        assert_eq!(password(input.as_bytes()).unwrap().as_str(), expected);

        // Leading non-starter run (no starter at index 0) exceeding SMALL_COMBINING_RUN.
        let leading = format!("{}\u{0300}", "\u{0315}".repeat(32));
        let expected_leading = format!("\u{0300}{}", "\u{0315}".repeat(32));
        assert_eq!(
            password(leading.as_bytes()).unwrap().as_str(),
            expected_leading
        );

        // Long reverse-ordered combining run followed by canonical composition onto the starter.
        let pathological = format!("A{}\u{0300}", "\u{0315}".repeat(4096));
        let expected_pathological = format!("\u{00c0}{}", "\u{0315}".repeat(4096));
        assert_eq!(
            password(pathological.as_bytes()).unwrap().as_str(),
            expected_pathological
        );
    }

    /// PostgreSQL's `pg_saslprep` (the verifier `ALTER ROLE ... PASSWORD` stores): current-Unicode
    /// NFKC, so the CJK compatibility ideographs corrected after 3.2 decompose as they do now, and a
    /// code point unassigned in 3.2 that NFKC maps to an assigned one is prepared, not sent raw. The
    /// bidirectional check keeps RFC 3454's tables, as PostgreSQL's does.
    #[test]
    fn saslprep_matches_postgres_pg_saslprep() {
        for (input, expected) in [
            ("\u{2f868}", "\u{36fc}"),
            ("\u{2f874}", "\u{5f53}"),
            ("\u{2f91f}", "\u{243ab}"),
            ("\u{2f95f}", "\u{7aee}"),
            ("\u{2f9bf}", "\u{45d7}"),
            ("\u{1d2c}", "A"),
            ("pw\u{1d2c}", "pwA"),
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

    #[test]
    fn c12_non_ascii_spaces_prohibited_tables_bidi_and_capture_fallback() {
        for (input, expected) in [
            ("\u{00a0}", " "),
            ("a\u{1680}b\u{2003}c\u{3000}d", "a b c d"),
        ] {
            assert_eq!(password(input.as_bytes()).unwrap().as_str(), expected);
        }
        for prohibited_input in [
            "\u{0085}",         // C.2.2 non-ASCII control (NEL)
            "\u{2028}",         // C.2.2 non-ASCII control (line separator)
            "\u{fdd0}",         // C.4 non-character
            "\u{ffff}",         // C.4 non-character
            "\u{fffd}",         // C.6 inappropriate for plain text
            "\u{2ff0}",         // C.7 inappropriate for canonical representation
            "\u{200e}",         // C.8 change display properties
            "\u{e0001}",        // C.9 tagging character
            "\u{0627}\u{0300}", // trailing combining mark fails D.1 end-char check
        ] {
            assert!(
                password(prohibited_input.as_bytes()).is_none(),
                "{prohibited_input:?}"
            );
        }
        // C.5 UTF-8 encoded surrogate bytes fail UTF-8 decoding and fall back cleanly.
        assert!(password(&[0xed, 0xa0, 0x80]).is_none());

        let prepared = super::super::Password::capture(SecureVec::from("\u{2168}".as_bytes()));
        assert_eq!(prepared.original.as_slice(), "\u{2168}".as_bytes());
        assert_eq!(prepared.prepared.as_slice(), b"IX");

        let spaced = super::super::Password::capture(SecureVec::from("a\u{00a0}b".as_bytes()));
        assert_eq!(spaced.prepared.as_slice(), b"a b");

        let fallback = super::super::Password::capture(SecureVec::from("\u{0007}".as_bytes()));
        assert_eq!(fallback.prepared.as_slice(), fallback.original.as_slice());

        let non_utf8 = super::super::Password::capture(SecureVec::from(&[0xff_u8][..]));
        assert_eq!(non_utf8.prepared.as_slice(), &[0xff]);
    }
}
