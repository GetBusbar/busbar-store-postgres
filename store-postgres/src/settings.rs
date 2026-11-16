// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! The settings bag: `{"url": "<libpq connection string>"}`. Core hands the store the resolved text (the
//! `url` position is a `D_REF_PATH`, so a secret reference stands there and the store sees its value); the
//! store parses it once, at `open` and `check`. A busbar 1.5.5 bag carries no other key the store read, so any
//! other key is dropped, reported, and the canonical bag is stated back (round 31, the bag rule).

use crate::ConnectionSettings;

pub(crate) mod dsn;

const BAD: &str = "invalid postgres plugin config";

/// A parsed bag.
pub(crate) struct Parsed {
    pub(crate) store: ConnectionSettings,
    /// The keys the bag carried that no 1.6.0 store reads: each reported once, then gone.
    pub(crate) dropped: Vec<String>,
    /// The canonical bag, when the bag held anything but `url`; `None` = it was canonical already.
    pub(crate) canonical: Option<Vec<u8>>,
}

pub(crate) fn parse(bag: &[u8]) -> Result<Parsed, String> {
    use crate::credentials::CredUrl;
    let bag = if bag.trim_ascii().is_empty() {
        &b"{}"[..]
    } else {
        bag
    };
    let value: serde_json::Value = serde_json::from_slice(bag)
        .map_err(|_| format!("{BAD}: settings: the bag is not valid JSON"))?;
    let serde_json::Value::Object(map) = value else {
        return Err(format!("{BAD}: settings: expected an object"));
    };
    let url = match map.get("url") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(text)) => Some(text.as_str()),
        Some(_) => {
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
        let mut kept = serde_json::Map::new();
        if let Some(text) = map.get("url") {
            kept.insert("url".to_owned(), text.clone());
        }
        Some(
            serde_json::to_vec(&serde_json::Value::Object(kept))
                .map_err(|_| format!("{BAD}: settings: the canonical bag could not be written"))?,
        )
    };
    let store =
        ConnectionSettings::captured(credentials).map_err(|e| format!("{BAD}: url: {e}"))?;
    Ok(Parsed {
        store,
        dropped,
        canonical,
    })
}
