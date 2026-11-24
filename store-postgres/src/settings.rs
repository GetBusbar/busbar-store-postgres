// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The settings bag: `{"url": "<libpq connection string>"}`. Core hands the store the resolved text (the
//! `url` position is a `D_REF_PATH`, so a secret reference stands there and the store sees its value); the
//! store parses it once, at `open` and `check`. A busbar 1.5.5 bag carries no other key the store read, so any
//! other key is dropped, reported, and the canonical bag is stated back (round 31, the bag rule).

use crate::secure::{SecureString, SecureVec};
use crate::ConnectionSettings;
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
    // Replacing a duplicate URL or returning an error drops its wiping owner.
    let map: BTreeMap<String, BagValue> = serde_json::from_slice(bag).map_err(|error| {
        if error.is_data() && !bag.trim_ascii_start().starts_with(b"{") {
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
    let credentials = url
        .map(|text| {
            CredUrl::parse_postgres(text.trim())
                .map_err(|_| format!("{BAD}: url: invalid credential DSN"))
        })
        .transpose()?
        .filter(|url| !url.public().trim().is_empty() || url.password().is_some())
        .ok_or_else(|| format!("{BAD}: `url` is required (a libpq connection string)"))?;
    let dropped: Vec<String> = map.keys().filter(|key| *key != "url").cloned().collect();
    let canonical = if dropped.is_empty() {
        None
    } else {
        let mut out = SecureVec::new();
        // Borrow the original spelling (including whitespace); never clone a JSON value.
        let kept = BTreeMap::from([("url", url)]);
        serde_json::to_writer(&mut out, &kept)
            .map_err(|_| format!("{BAD}: settings: the canonical bag could not be written"))?;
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

// Non-string values need only be validated and classified, never retained.
enum BagValue {
    Null,
    Text(SecureString),
    Other,
}

impl<'de> Deserialize<'de> for BagValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let raw = <&serde_json::value::RawValue>::deserialize(deserializer)?.get();
        if let Some(body) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            return secure_json_string(body)
                .map(BagValue::Text)
                .ok_or_else(|| D::Error::custom("invalid JSON string"));
        }
        if raw == "null" {
            return Ok(BagValue::Null);
        }
        // Validate nested strings and numbers with the same rules as the previous settings parser.
        serde_json::from_str::<serde_json::Value>(raw).map_err(D::Error::custom)?;
        Ok(BagValue::Other)
    }
}

/// RawValue borrows the validated token. Decode into the wiping owner directly so serde_json's
/// ordinary escape scratch never contains a decoded DSN. The token's UTF-8, quoting and escape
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
}
