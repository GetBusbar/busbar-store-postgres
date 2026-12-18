// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The settings bag: `{"url": "<libpq connection string>"}`. Core hands the store the resolved text (the
//! `url` position is a `D_REF_PATH`, so a secret reference stands there and the store sees its value); the
//! store parses it once, at `open` and `check`. A busbar 1.5.5 bag carries no other key the store read, so any
//! other key is dropped, reported, and the canonical bag is stated back (round 31, the bag rule).

use crate::secure::{SecureString, SecureVec};
use crate::ConnectionSettings;
use busbar_plugin_sdk::json as jsonf;
use serde::Deserialize;
use std::collections::BTreeMap;

pub(crate) mod dsn;

const BAD: &str = "invalid postgres plugin config";

/// A parsed bag.
pub(crate) struct Parsed {
    pub(crate) store: ConnectionSettings,
    /// The keys the bag carried that no 1.6.0 store reads: each reported once, then gone.
    pub(crate) dropped: Vec<String>,
    /// The canonical bag, when the bag held anything but `url`; `None` = it was canonical already.
    pub(crate) canonical: Option<SecureVec>,
}

pub(crate) fn parse(bag: &[u8]) -> Result<Parsed, String> {
    use crate::credentials::CredUrl;
    let bag = if bag.trim_ascii().is_empty() {
        &b"{}"[..]
    } else {
        bag
    };
    // The borrowed reader applies no depth guard, so a bag nested past the limit is refused before it is read.
    if jsonf::exceeds_max_depth(bag, jsonf::MAX_JSON_DEPTH) {
        return Err(format!("{BAD}: settings: the bag is not valid JSON"));
    }
    // Replacing a duplicate URL or returning an error drops its wiping owner.
    // The reader borrows every string token from `bag`; only a key with escapes is decoded, into `scratch`.
    let mut scratch = SecureVec::zeroed(bag.len());
    let map: BTreeMap<String, BagValue> = jsonf::from_slice_borrowed(bag, &mut scratch[..])
        .map_err(|_| {
            if !bag.trim_ascii_start().starts_with(b"{") && is_json_value(bag) {
                format!("{BAD}: settings: expected an object")
            } else {
                format!("{BAD}: settings: the bag is not valid JSON")
            }
        })?;
    let url = match map.get("url") {
        None | Some(BagValue::Null) => None,
        Some(BagValue::Text(text)) => Some(text.as_str()),
        Some(BagValue::Other) => {
            return Err(format!("{BAD}: url: invalid type, expected a string"));
        }
    };
    let (url, credentials) = url
        .map(|text| {
            CredUrl::parse_postgres(dsn_text(text))
                .map(|creds| (text, creds))
                .map_err(|_| format!("{BAD}: url: invalid credential DSN"))
        })
        .transpose()?
        .filter(|(_, creds)| !creds.public().trim().is_empty() || creds.password().is_some())
        .ok_or_else(|| format!("{BAD}: `url` is required (a libpq connection string)"))?;
    let dropped: Vec<String> = map.keys().filter(|key| *key != "url").cloned().collect();
    let canonical = if dropped.is_empty() {
        None
    } else {
        let mut out = SecureVec::new();
        // Borrow the original spelling (including whitespace); never clone a JSON value.
        out.extend_from_slice(br#"{"url":"#);
        write_json_string(&mut out, url);
        out.extend_from_slice(b"}");
        Some(out)
    };
    let store =
        ConnectionSettings::captured(credentials).map_err(|e| format!("{BAD}: url: {e}"))?;
    Ok(Parsed {
        store,
        dropped,
        canonical,
    })
}

/// The url text as parsed: a URI trimmed, a keyword DSN only at its start, since its trailing
/// whitespace may be escaped (`dbname=team\ `) and unescaped whitespace is skipped anyway.
fn dsn_text(text: &str) -> &str {
    let text = text.trim_start();
    if text.starts_with("postgres://") || text.starts_with("postgresql://") {
        text.trim_end()
    } else {
        text
    }
}

/// Whether `bag` is one valid JSON value of any kind (read, never decoded).
fn is_json_value(bag: &[u8]) -> bool {
    if jsonf::exceeds_max_depth(bag, jsonf::MAX_JSON_DEPTH) {
        return false;
    }
    let mut scratch = SecureVec::zeroed(bag.len());
    jsonf::from_slice_borrowed::<BagValue>(bag, &mut scratch[..]).is_ok()
}

// Non-string values need only be validated and classified, never retained.
enum BagValue {
    Null,
    Text(SecureString),
    Other,
}

impl<'de> Deserialize<'de> for BagValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let raw = jsonf::BorrowedRaw::<'de>::deserialize(deserializer)?.as_json();
        if let Some(body) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            return secure_json_string(body)
                .map(BagValue::Text)
                .ok_or_else(|| D::Error::custom("invalid JSON string"));
        }
        if raw == "null" {
            return Ok(BagValue::Null);
        }
        // Nested content was validated by the borrowed reader (never decoded).
        Ok(BagValue::Other)
    }
}

/// Append `text` as a JSON string, escaped as serde_json wrote it (`"` `\` and the control characters, nothing
/// else), straight into the wiping owner: a general writer would stage the DSN in a plain buffer.
fn write_json_string(out: &mut SecureVec, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.extend_from_slice(b"\"");
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            c if u32::from(c) < 0x20 => {
                let n = usize::from(c as u8);
                out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[n >> 4], HEX[n & 15]]);
            }
            c => out.extend_from_slice(c.encode_utf8(&mut [0u8; 4]).as_bytes()),
        }
    }
    out.extend_from_slice(b"\"");
}

/// The raw token is borrowed and validated. Decode into the wiping owner directly so a general reader's
/// escape scratch never contains a decoded DSN. The token's UTF-8, quoting and escape
/// syntax have been validated; surrogate pairs still require validation as Unicode scalar values.
fn secure_json_string(mut raw: &str) -> Option<SecureString> {
    let mut out = SecureString::with_capacity(raw.len());
    while let Some((literal, escape)) = raw.split_once('\\') {
        out.push_str(literal);
        let (kind, rest) = escape.split_at_checked(1)?;
        raw = rest;
        let ch = match kind.as_bytes()[0] {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let high = hex_unit(&mut raw)?;
                if (0xd800..0xdc00).contains(&high) {
                    raw = raw.strip_prefix("\\u")?;
                    let low = hex_unit(&mut raw)?;
                    if !(0xdc00..0xe000).contains(&low) {
                        return None;
                    }
                    char::from_u32(0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00))?
                } else {
                    char::from_u32(high)?
                }
            }
            _ => return None,
        };
        out.push(ch);
    }
    out.push_str(raw);
    Some(out)
}

fn hex_unit(raw: &mut &str) -> Option<u32> {
    let (hex, rest) = raw.split_at_checked(4)?;
    *raw = rest;
    u32::from_str_radix(hex, 16).ok()
}

#[cfg(test)]
mod custody_tests {
    use super::parse;
    use crate::secure::SecureVec;

    #[test]
    fn canonical_custody_preserves_original_url_and_duplicate_last_wins() {
        let parsed = parse(br#"{"url":"host=old user=u password=first","z":1,"url":"  host=db user=u password='last'  ","a":false,"z":2}"#).unwrap();
        assert_eq!(parsed.dropped, ["a", "z"]);
        // This assertion also compiles against the former ordinary Vec owner.
        let canonical = parsed.canonical.unwrap();
        assert_eq!(
            std::any::type_name_of_val(&canonical),
            std::any::type_name::<SecureVec>()
        );
        assert_eq!(
            canonical.as_slice(),
            br#"{"url":"  host=db user=u password='last'  "}"#
        );
        assert!(parse(canonical.as_slice()).unwrap().canonical.is_none());
    }

    #[test]
    fn duplicate_url_type_is_decided_by_last_value_and_errors_are_fixed() {
        assert!(parse(br#"{"url":false,"url":"host=db user=u password=benign"}"#).is_ok());
        let error = parse(br#"{"url":"host=db user=u password=benign","url":false}"#)
            .err()
            .unwrap();
        assert_eq!(
            error,
            "invalid postgres plugin config: url: invalid type, expected a string"
        );
        assert!(parse(br#"{"url":"host=db user=u password=benign","x":"#).is_err());
    }

    /// A keyword url's escaped trailing space is part of its last value, as libpq reads it; a URI
    /// and leading whitespace are still trimmed.
    #[test]
    fn an_escaped_trailing_space_in_a_keyword_url_is_kept() {
        let parsed =
            parse(br#"{"url":"  host=db user=u password=benign dbname=team\\ "}"#).unwrap();
        assert_eq!(
            parsed.store.shared().config.dbname.as_deref(),
            Some("team ")
        );
        let parsed = parse(br#"{"url":" postgres://u:benign@db/team "}"#).unwrap();
        assert_eq!(parsed.store.shared().config.dbname.as_deref(), Some("team"));
    }
}

#[cfg(test)]
mod depth_tests {
    use super::parse;
    use busbar_plugin_sdk::json as jsonf;

    fn nested(depth: usize) -> Vec<u8> {
        let mut bag = br#"{"url":"host=db user=u password=benign","x":"#.to_vec();
        bag.extend(std::iter::repeat_n(b'[', depth));
        bag.extend(std::iter::repeat_n(b']', depth));
        bag.push(b'}');
        bag
    }

    #[test]
    fn a_bag_nested_past_the_depth_limit_is_refused_before_the_borrowed_reader() {
        let error = parse(&nested(jsonf::MAX_JSON_DEPTH + 8)).err().unwrap();
        assert_eq!(
            error,
            "invalid postgres plugin config: settings: the bag is not valid JSON"
        );
    }

    #[test]
    fn a_bag_nested_within_the_depth_limit_is_still_read() {
        assert!(parse(&nested(4)).is_ok());
    }
}
