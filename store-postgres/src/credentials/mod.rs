// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DSN credential capture, auth policy, SASLprep, and SCRAM/MD5/cleartext framing.
//! Passwords are kept in wiping buffers and preprocessed only at ingestion.

use crate::secure::{SecureString, SecureVec};
use base64::Engine as _;

mod capture;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod decode;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod policy;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod saslprep;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod wire;
pub(crate) use decode::well_formed;
pub(crate) use policy::{PgAuth, RequireAuth};
pub(crate) use wire::{pg_scram_nonce, ScramLink};

type Bytes = SecureVec;

// Holds both original and SASLprep-prepared bytes in wiping storage.
#[derive(Clone)]
pub(crate) struct Password {
    original: Bytes,
    prepared: Bytes,
    contains_nul: bool,
    floor: RequireAuth,
}

impl Password {
    fn capture(bytes: Bytes) -> Self {
        let contains_nul = bytes.contains(&0);
        let prepared = saslprep::password(&bytes)
            .map(SecureString::into_bytes)
            .unwrap_or_else(|| bytes.clone());
        Self {
            original: bytes,
            prepared,
            contains_nul,
            floor: RequireAuth::DEFAULT,
        }
    }

    pub(crate) fn floor(&self) -> RequireAuth {
        self.floor
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.original.len()
    }
}

// Parsed DSN with password stripped from `public` and retained in wiping storage with echo aliases.
#[derive(Clone)]
pub(crate) struct CredUrl {
    public: String,
    password: Option<Password>,
    echoes: Vec<Bytes>,
    floor: RequireAuth,
}

impl CredUrl {
    pub(crate) fn parse_postgres(text: &str) -> Result<Self, &'static str> {
        capture::postgres(text)
    }
    pub(crate) fn public(&self) -> &str {
        &self.public
    }
    pub(crate) fn password(&self) -> Option<&Password> {
        self.password.as_ref()
    }
    pub(crate) fn floor(&self) -> RequireAuth {
        self.floor
    }
    // Replaces raw, percent-encoded, and base64 password spellings with `<redacted>`.
    pub(crate) fn redact_echo(&self, text: &str) -> String {
        let mut spellings: Vec<Bytes> = Vec::new();
        for secret in self
            .password
            .iter()
            .flat_map(|password| [&password.original, &password.prepared])
            .chain(self.echoes.iter())
        {
            if secret.is_empty() {
                continue;
            }
            spellings.push(secret.clone());
            let mut percent = SecureString::new();
            use std::fmt::Write as _;
            write!(
                &mut percent,
                "{}",
                percent_encoding::percent_encode(secret, percent_encoding::NON_ALPHANUMERIC)
            )
            .expect("secure text formatting");
            spellings.push(percent.into_bytes());
            let mut encoded =
                SecureVec::zeroed(base64::encoded_len(secret.len(), true).expect("base64 length"));
            let len = base64::engine::general_purpose::STANDARD
                .encode_slice(&secret[..], &mut encoded[..])
                .expect("base64 output sized exactly");
            encoded.truncate(len);
            spellings.push(encoded);
        }
        // Longest first, then lexicographically so equal-length duplicate aliases collapse on dedup.
        spellings.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| a.as_slice().cmp(b.as_slice()))
        });
        spellings.dedup_by(|a, b| a.as_slice() == b.as_slice());
        if spellings.is_empty() {
            let mut cap = text.len().min(MAX_REDACT_BYTES);
            while !text.is_char_boundary(cap) {
                cap -= 1;
            }
            return text[..cap].to_owned();
        }
        redact_covered(text, &spellings)
    }
}

const REDACTED: &str = "<redacted>";

// Bounds memory growth when a short secret repeats across a large message.
const MAX_REDACT_BYTES: usize = 64 * 1024;

// Marks all spelling spans in a wiping mask so emitted `<redacted>` markers are never re-scanned.
fn redact_covered(text: &str, spellings: &[Bytes]) -> String {
    let mut covered = SecureVec::zeroed(text.len());
    for spelling in spellings {
        let Ok(needle) = std::str::from_utf8(spelling) else {
            continue;
        };
        let Some(first) = needle.chars().next() else {
            continue;
        };
        // Advance one character per match so self-overlapping occurrences are all covered.
        let (mut from, mut filled) = (0, 0);
        while let Some(at) = text[from..].find(needle) {
            let start = from + at;
            let end = start + needle.len();
            covered[start.max(filled)..end].fill(1);
            filled = end;
            from = start + first.len_utf8();
        }
    }
    let mut out = SecureString::with_capacity(text.len().min(MAX_REDACT_BYTES));
    let mut at = 0;
    while at < text.len() && out.len() < MAX_REDACT_BYTES {
        if covered[at] != 0 {
            while at < covered.len() && covered[at] != 0 {
                at += 1;
            }
            if MAX_REDACT_BYTES - out.len() < REDACTED.len() {
                break;
            }
            out.push_str(REDACTED);
        } else {
            let start = at;
            while at < covered.len() && covered[at] == 0 {
                at += 1;
            }
            let room = MAX_REDACT_BYTES - out.len();
            let slice = &text[start..at];
            if slice.len() <= room {
                out.push_str(slice);
            } else {
                let mut cap = room;
                while !slice.is_char_boundary(cap) {
                    cap -= 1;
                }
                out.push_str(&slice[..cap]);
                break;
            }
        }
    }
    out.into_string()
}

fn captured(public: String, found: Option<Bytes>, echoes: Vec<Bytes>) -> CredUrl {
    CredUrl {
        public,
        password: found.map(Password::capture),
        echoes,
        floor: RequireAuth::DEFAULT,
    }
}

#[cfg(test)]
mod capture_tests;
#[cfg(test)]
mod decode_tests;

impl PartialEq for Password {
    fn eq(&self, other: &Self) -> bool {
        busbar_plugin_sdk::host::ct_eq(&self.original, &other.original)
            && busbar_plugin_sdk::host::ct_eq(&self.prepared, &other.prepared)
            && self.contains_nul == other.contains_nul
            && self.floor == other.floor
    }
}
impl Eq for Password {}

impl PartialEq for CredUrl {
    fn eq(&self, other: &Self) -> bool {
        self.public == other.public
            && self.password == other.password
            && self.floor == other.floor
            && self.echoes.len() == other.echoes.len()
            && self
                .echoes
                .iter()
                .zip(&other.echoes)
                .all(|(a, b)| busbar_plugin_sdk::host::ct_eq(a, b))
    }
}
impl Eq for CredUrl {}
