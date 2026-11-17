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
pub(crate) use wire::pg_scram_nonce;

type Bytes = SecureVec;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PasswordAt {
    Userinfo,
    Query(&'static str),
    Keyword,
}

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
    pub(crate) fn parsed(&self) -> Result<&str, &'static str> {
        Ok(self.public())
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
        let mut spellings: Vec<Vec<u8>> = Vec::new();
        for secret in self
            .password
            .iter()
            .map(|password| &password.original)
            .chain(self.echoes.iter())
        {
            if secret.is_empty() {
                continue;
            }
            spellings.push(secret.to_vec());
            spellings.push(
                percent_encoding::percent_encode(secret, percent_encoding::NON_ALPHANUMERIC)
                    .to_string()
                    .into_bytes(),
            );
            spellings.push(
                base64::engine::general_purpose::STANDARD
                    .encode(&secret[..])
                    .into_bytes(),
            );
        }
        // Longest first, so a spelling that contains another is replaced whole.
        spellings.sort_by_key(|s| std::cmp::Reverse(s.len()));
        spellings.dedup();
        let mut out = text.as_bytes().to_vec();
        for spelling in &spellings {
            out = replace_all(&out, spelling, b"<redacted>");
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

/// Every occurrence of `needle` in `haystack` replaced by `with`.
fn replace_all(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut at = 0;
    while at < haystack.len() {
        if haystack[at..].starts_with(needle) {
            out.extend_from_slice(with);
            at += needle.len();
        } else {
            out.push(haystack[at]);
            at += 1;
        }
    }
    out
}

fn captured(public: String, found: Option<(Bytes, PasswordAt)>, echoes: Vec<Bytes>) -> CredUrl {
    CredUrl {
        public,
        password: found.map(|(bytes, _)| Password::capture(bytes)),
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
        crate::secure::constant_time_eq(&self.original, &other.original)
            && crate::secure::constant_time_eq(&self.prepared, &other.prepared)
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
                .all(|(a, b)| crate::secure::constant_time_eq(a, b))
    }
}
impl Eq for CredUrl {}
