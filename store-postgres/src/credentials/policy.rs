// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Permitted PostgreSQL authentication methods (`require_auth`).
//! Defaults to SCRAM-SHA-256 and unauthenticated servers; weaker methods require explicit opt-in.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgAuth {
    Password,
    Md5,
    ScramSha256,
    Gss,
    Sspi,
    None,
}

impl PgAuth {
    const ALL: [Self; 6] = [
        Self::Password,
        Self::Md5,
        Self::ScramSha256,
        Self::Gss,
        Self::Sspi,
        Self::None,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Md5 => "md5",
            Self::ScramSha256 => "scram-sha-256",
            Self::Gss => "gss",
            Self::Sspi => "sspi",
            Self::None => "none",
        }
    }

    const fn bit(self) -> u8 {
        1 << self as u8
    }

    fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequireAuth(u8);

impl RequireAuth {
    pub const DEFAULT: Self = Self(PgAuth::ScramSha256.bit() | PgAuth::None.bit());

    // Parses libpq 16 `require_auth`: comma-separated methods, or all-negated (`!`) exclusions.
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        const MIXED: &str = "require_auth mixes negated (`!`) and plain methods";
        let mut negated = None;
        let mut bits = 0_u8;
        for item in value.split(',') {
            let (neg, name) = match item.strip_prefix('!') {
                Some(n) => (true, n),
                None => (false, item),
            };
            if *negated.get_or_insert(neg) != neg {
                return Err(MIXED);
            }
            let m = PgAuth::named(name).ok_or(
                "require_auth names an unknown method (password, md5, scram-sha-256, gss, sspi \
                 or none)",
            )?;
            if bits & m.bit() != 0 {
                return Err("require_auth names a method twice");
            }
            bits |= m.bit();
        }
        let all = PgAuth::ALL.iter().fold(0, |a, m| a | m.bit());
        Ok(Self(if negated == Some(true) {
            all & !bits
        } else {
            bits
        }))
    }

    #[must_use]
    pub const fn allows(self, method: PgAuth) -> bool {
        self.0 & method.bit() != 0
    }
}
