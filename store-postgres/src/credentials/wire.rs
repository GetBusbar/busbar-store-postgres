// SPDX-License-Identifier: Apache-2.0
use super::*;
use base64::Engine as _;
use busbar_plugin_abi::host::{CryptoErr, Hash, Host, HostExt};
use zeroize::Zeroizing;

/// Why a credential message was not made: a fixed text, never a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refused(pub(crate) &'static str);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// The host's crypto said no (the module failed or refuses the algorithm): the exchange stops.
fn crypto(_: CryptoErr) -> Refused {
    Refused("the host's crypto module could not complete the exchange")
}

/// RULING S4: a Postgres server asked for the password in clear.
pub(crate) const PG_CLEARTEXT_REFUSED: Refused = Refused(
    "the server asked for the password in clear (AuthenticationCleartextPassword), which the \
     operator's connection string does not allow: busbar sends only SCRAM-SHA-256 unless \
     `require_auth` allows the weaker method (add `require_auth=password`, or use SCRAM on the \
     server)",
);

/// RULING S4: a Postgres server asked for MD5.
pub(crate) const PG_MD5_REFUSED: Refused = Refused(
    "the server asked for MD5 password authentication, which the operator's connection string \
     does not allow: busbar sends only SCRAM-SHA-256 unless `require_auth` allows the weaker \
     method (add `require_auth=md5`, or set the role's password with SCRAM on the server)",
);

/// The operator's `require_auth` leaves SCRAM-SHA-256 out (libpq's rule).
pub(crate) const PG_SCRAM_REFUSED: Refused = Refused(
    "the server asked for SCRAM-SHA-256, which the operator's `require_auth` does not name",
);

/// A PostgreSQL SCRAM nonce: 24 printable ASCII bytes (comma excluded), held inline.
#[derive(Clone, Copy)]
pub(crate) struct ScramNonce([u8; 24]);

impl std::ops::Deref for ScramNonce {
    type Target = str;
    fn deref(&self) -> &str {
        // Every byte is printable ASCII (see `pg_scram_nonce`), so the text is always UTF-8.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

/// A fresh 24-character PostgreSQL SCRAM nonce (printable ASCII excluding comma), from the host's
/// random source.
pub(crate) fn pg_scram_nonce(h: &Host) -> Result<ScramNonce, Refused> {
    let mut nonce = [0u8; 24];
    let mut len = 0;
    while len < 24 {
        // 48 draws almost always yield the 24 accepted bytes in one call.
        let random = h
            .random::<48>()
            .map_err(|_| Refused("no randomness for the SCRAM nonce"))?;
        for b in random {
            if b >= 186 {
                continue;
            }
            let c = 0x21 + b % 93;
            nonce[len] = if c == b',' { b'~' } else { c };
            len += 1;
            if len == 24 {
                break;
            }
        }
    }
    Ok(ScramNonce(nonce))
}

/// What a SCRAM exchange left to check: the server's signature, held until the server-final.
pub(crate) struct ScramLink(Zeroizing<Vec<u8>>);

impl ScramLink {
    /// Whether `server_final` (`v=<base64>`) proves the server knew the password.
    pub(crate) fn verify(self, server_final: &str) -> bool {
        let mut attrs = server_final.split(',');
        let Some(v) = attrs.next().and_then(|a| a.strip_prefix("v=")) else {
            return false;
        };
        let mut seen = [false; 128];
        seen[b'v' as usize] = true;
        for attr in attrs {
            let b = attr.as_bytes();
            if b.len() < 3
                || !b[0].is_ascii_alphabetic()
                || b[1] != b'='
                || matches!(b[0], b'e' | b'm')
                || seen[b[0] as usize]
                || !b[2..]
                    .iter()
                    .all(|b| matches!(b, b'!'..=b'+' | b'-'..=b'~'))
            {
                return false;
            }
            seen[b[0] as usize] = true;
        }
        let Ok(got) = base64::engine::general_purpose::STANDARD.decode(v) else {
            return false;
        };
        crate::secure::constant_time_eq(&self.0, &got)
    }
}

/// A frontend `p` message around `body`, wiped on drop.
fn message(body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() + 5));
    out.push(b'p');
    out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn hex_lower(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() * 2));
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)]);
        out.push(DIGITS[usize::from(b & 15)]);
    }
    out
}

impl Password {
    fn allows(&self, method: PgAuth, refused: Refused) -> Result<(), Refused> {
        if self.floor.allows(method) {
            Ok(())
        } else {
            Err(refused)
        }
    }

    pub(crate) fn pg_password_message(&self) -> Result<Zeroizing<Vec<u8>>, Refused> {
        self.allows(PgAuth::Password, PG_CLEARTEXT_REFUSED)?;
        if self.contains_nul {
            return Err(Refused("NUL byte in PostgreSQL cleartext password"));
        }
        let mut body = Zeroizing::new(Vec::with_capacity(self.original.len() + 1));
        body.extend_from_slice(&self.original);
        body.push(0);
        Ok(message(&body))
    }

    pub(crate) fn pg_md5_message(
        &self,
        h: &Host,
        user: &str,
        salt: [u8; 4],
    ) -> Result<Zeroizing<Vec<u8>>, Refused> {
        self.allows(PgAuth::Md5, PG_MD5_REFUSED)?;
        let mut first = Zeroizing::new(Vec::with_capacity(self.original.len() + user.len()));
        first.extend_from_slice(&self.original);
        first.extend_from_slice(user.as_bytes());
        let inner = h.digest(Hash::Md5, &first).map_err(crypto)?;
        let inner = hex_lower(inner.as_slice());
        let mut second = Zeroizing::new(Vec::with_capacity(inner.len() + 4));
        second.extend_from_slice(&inner);
        second.extend_from_slice(&salt);
        let outer = h.digest(Hash::Md5, &second).map_err(crypto)?;
        let outer = hex_lower(outer.as_slice());
        let mut body = Zeroizing::new(Vec::with_capacity(3 + outer.len() + 1));
        body.extend_from_slice(b"md5");
        body.extend_from_slice(&outer);
        body.push(0);
        Ok(message(&body))
    }

    pub(crate) fn pg_scram_sha256_postgres(
        &self,
        h: &Host,
        client_first_bare: &str,
        server_first: &str,
        channel_binding: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, ScramLink), Refused> {
        self.scram(h, client_first_bare, server_first, channel_binding)
    }

    fn scram(
        &self,
        h: &Host,
        client_first_bare: &str,
        server_first: &str,
        channel_binding: &[u8],
    ) -> Result<(Zeroizing<Vec<u8>>, ScramLink), Refused> {
        self.allows(PgAuth::ScramSha256, PG_SCRAM_REFUSED)?;
        const BAD: Refused = Refused("the SCRAM server-first message is malformed");
        fn attr<'m>(msg: &'m str, k: &str) -> Option<&'m str> {
            msg.split(',').find_map(|a| a.strip_prefix(k))
        }
        let cnonce = attr(client_first_bare, "r=")
            .ok_or(Refused("the SCRAM client-first message has no nonce"))?;
        let nonce = attr(server_first, "r=").ok_or(BAD)?;
        if !nonce.starts_with(cnonce) || nonce.len() <= cnonce.len() {
            return Err(Refused(
                "the SCRAM server nonce does not extend the client nonce",
            ));
        }
        let salt = base64::engine::general_purpose::STANDARD
            .decode(attr(server_first, "s=").ok_or(BAD)?)
            .map_err(|_| BAD)?;
        let iteration_text = attr(server_first, "i=").ok_or(BAD)?;
        if !matches!(iteration_text.as_bytes().first(), Some(b'1'..=b'9'))
            || !iteration_text.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BAD);
        }
        let iterations: u32 = iteration_text.parse().map_err(|_| BAD)?;
        if !(1..=100_000).contains(&iterations) {
            return Err(Refused("the SCRAM iteration count is outside 1..=100000"));
        }
        let salted = h
            .pbkdf2_sha256(&self.prepared, &salt, iterations)
            .map_err(crypto)?;
        let client_key = h
            .hmac(Hash::Sha256, salted.as_slice(), b"Client Key")
            .map_err(crypto)?;
        let stored_key = h
            .digest(Hash::Sha256, client_key.as_slice())
            .map_err(crypto)?;
        let server_key = h
            .hmac(Hash::Sha256, salted.as_slice(), b"Server Key")
            .map_err(crypto)?;
        let binding = base64::engine::general_purpose::STANDARD.encode(channel_binding);
        // `client-first-bare,server-first,c=<binding>,r=<nonce>`.
        let mut auth_message = Zeroizing::new(Vec::with_capacity(
            client_first_bare.len() + server_first.len() + binding.len() + nonce.len() + 8,
        ));
        auth_message.extend_from_slice(client_first_bare.as_bytes());
        auth_message.push(b',');
        auth_message.extend_from_slice(server_first.as_bytes());
        auth_message.extend_from_slice(b",c=");
        auth_message.extend_from_slice(binding.as_bytes());
        auth_message.extend_from_slice(b",r=");
        auth_message.extend_from_slice(nonce.as_bytes());
        let client_sig = h
            .hmac(Hash::Sha256, stored_key.as_slice(), &auth_message)
            .map_err(crypto)?;
        let mut proof = Zeroizing::new([0u8; 32]);
        let (key, sig) = (client_key.as_slice(), client_sig.as_slice());
        if key.len() != 32 || sig.len() != 32 {
            return Err(Refused("the SCRAM keys are not 32 bytes"));
        }
        for i in 0..32 {
            proof[i] = key[i] ^ sig[i];
        }
        let proof = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&proof[..]));
        let server_sig = h
            .hmac(Hash::Sha256, server_key.as_slice(), &auth_message)
            .map_err(crypto)?;
        let mut body = Zeroizing::new(Vec::with_capacity(
            binding.len() + nonce.len() + proof.len() + 8,
        ));
        body.extend_from_slice(b"c=");
        body.extend_from_slice(binding.as_bytes());
        body.extend_from_slice(b",r=");
        body.extend_from_slice(nonce.as_bytes());
        body.extend_from_slice(b",p=");
        body.extend_from_slice(proof.as_bytes());
        Ok((
            message(&body),
            ScramLink(Zeroizing::new(server_sig.as_slice().to_vec())),
        ))
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
