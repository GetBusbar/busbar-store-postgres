// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PostgreSQL owns DSN interpretation, permitted authentication methods and SCRAM framing.
//! Password preprocessing occurs only during initial ingestion, before capture into SDK custody.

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

/// The password as the operator spelled it and as SASLprep prepared it, both wiped on drop.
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

/// The connection string with its password taken out: the public text, the password and the spellings
/// a server might echo it back in.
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
    /// `text` with every spelling of the password (raw, percent-encoded, base64) replaced by
    /// `<redacted>`: what a peer echoes of it never reaches a log or a refusal.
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
        // Longest first, then lexicographically so equal-length duplicate aliases sort adjacent
        // and collapse under deduplication.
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

/// Marker substituted for each covered run of secret spellings.
const REDACTED: &str = "<redacted>";

/// Maximum bytes emitted by [`CredUrl::redact_echo`] / [`redact_covered`], bounding memory growth
/// when a short secret repeats across a large message.
const MAX_REDACT_BYTES: usize = 64 * 1024;

/// Match every UTF-8 spelling against the original `text` using linear standard string search,
/// keep the coverage mask and intermediate output in wiping custody, and emit one [`REDACTED`]
/// marker for each contiguous covered run without re-scanning emitted markers.
fn redact_covered(text: &str, spellings: &[Bytes]) -> String {
    let mut covered = SecureVec::zeroed(text.len());
    for spelling in spellings {
        let Ok(needle) = std::str::from_utf8(spelling) else {
            continue;
        };
        if needle.is_empty() {
            continue;
        }
        for (start, matched) in text.match_indices(needle) {
            covered[start..start + matched.len()].fill(1);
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
