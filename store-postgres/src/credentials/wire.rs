// SPDX-License-Identifier: Apache-2.0
use super::*;
use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
use busbar_plugin_sdk::typed::Ctx;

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
pub(crate) fn pg_scram_nonce(cx: Ctx<'_>) -> Result<ScramNonce, Refused> {
    let h = cx.services();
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

/// What a SCRAM exchange left to check: the server's signature, held until the server-final. The caller owns the
/// link before the exchange and the host writes the signature into it in place (`HostExt::hmac_into`,
/// DIGEST-INTO), so no `Digest` is returned or moved by value.
pub(crate) struct ScramLink {
    server_sig: Digest,
}

impl ScramLink {
    /// A link with no signature yet, for [`Password::pg_scram_sha256_postgres`] to fill.
    pub(crate) const fn empty() -> ScramLink {
        ScramLink {
            server_sig: Digest::empty(),
        }
    }

    /// Whether `server_final` (`v=<base64>`) proves the server knew the password.
    pub(crate) fn verify(&self, server_final: &str) -> bool {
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
        if v.len() != 44 {
            return false;
        }
        let Ok(got) = base64::engine::general_purpose::STANDARD.decode(v) else {
            return false;
        };
        self.server_sig.ct_eq(&got)
    }
}

/// `parts` joined into one exact-size wiping owner: sized once, filled in place, never grown.
fn concat(parts: &[&[u8]]) -> SecureVec {
    let mut out = SecureVec::zeroed(parts.iter().map(|p| p.len()).sum());
    let mut at = 0;
    for part in parts {
        out[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    out
}

/// A frontend `p` message around `body`, wiped on drop.
fn message(body: &[u8]) -> Result<SecureVec, Refused> {
    let total = body
        .len()
        .checked_add(4)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or(Refused("credential message exceeds PostgreSQL frame limit"))?;
    Ok(concat(&[b"p", &total.to_be_bytes(), body]))
}

fn hex_lower(bytes: &[u8]) -> SecureVec {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = SecureVec::zeroed(bytes.len() * 2);
    for (pair, b) in out.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        *pair = [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]];
    }
    out
}

/// The SCRAM client proof (`ClientKey XOR ClientSignature`) as its base64 text. The XOR lands in a
/// 32-byte owner and the text in a 44-byte one (32 bytes always encode to 44), so no plain `String`
/// or `Vec` ever holds either.
fn scram_proof(key: &[u8], sig: &[u8]) -> Result<SecureVec, Refused> {
    if key.len() != 32 || sig.len() != 32 {
        return Err(Refused("the SCRAM keys are not 32 bytes"));
    }
    let mut xor = SecureVec::zeroed(32);
    for ((p, k), s) in xor.iter_mut().zip(key).zip(sig) {
        *p = k ^ s;
    }
    let mut text = SecureVec::zeroed(44);
    match base64::engine::general_purpose::STANDARD.encode_slice(&xor[..], &mut text[..]) {
        Ok(44) => Ok(text),
        _ => Err(Refused("the SCRAM proof did not encode to 44 bytes")),
    }
}

impl Password {
    fn allows(&self, method: PgAuth, refused: Refused) -> Result<(), Refused> {
        if self.floor.allows(method) {
            Ok(())
        } else {
            Err(refused)
        }
    }

    pub(crate) fn pg_password_message(&self) -> Result<SecureVec, Refused> {
        self.allows(PgAuth::Password, PG_CLEARTEXT_REFUSED)?;
        if self.contains_nul {
            return Err(Refused("NUL byte in PostgreSQL cleartext password"));
        }
        let body = concat(&[&self.original, &[0]]);
        message(&body)
    }

    pub(crate) fn pg_md5_message(
        &self,
        cx: Ctx<'_>,
        user: &str,
        salt: [u8; 4],
    ) -> Result<SecureVec, Refused> {
        let h = cx.services();
        self.allows(PgAuth::Md5, PG_MD5_REFUSED)?;
        let first = concat(&[&self.original, user.as_bytes()]);
        let mut digest = Digest::empty();
        h.digest_into(Hash::Md5, &first, &mut digest)
            .map_err(crypto)?;
        let inner = hex_lower(digest.as_slice());
        let second = concat(&[&inner, &salt]);
        h.digest_into(Hash::Md5, &second, &mut digest)
            .map_err(crypto)?;
        let outer = hex_lower(digest.as_slice());
        let body = concat(&[b"md5", &outer, &[0]]);
        message(&body)
    }

    pub(crate) fn pg_scram_sha256_postgres(
        &self,
        cx: Ctx<'_>,
        client_first_bare: &str,
        server_first: &str,
        channel_binding: &[u8],
        link: &mut ScramLink,
    ) -> Result<SecureVec, Refused> {
        self.scram(cx, client_first_bare, server_first, channel_binding, link)
    }

    /// The client-final message; the server signature is written into `link` in place.
    fn scram(
        &self,
        cx: Ctx<'_>,
        client_first_bare: &str,
        server_first: &str,
        channel_binding: &[u8],
        link: &mut ScramLink,
    ) -> Result<SecureVec, Refused> {
        let h = cx.services();
        self.allows(PgAuth::ScramSha256, PG_SCRAM_REFUSED)?;
        const BAD: Refused = Refused("the SCRAM server-first message is malformed");
        let cnonce = client_first_bare
            .split(',')
            .find_map(|a| a.strip_prefix("r="))
            .ok_or(Refused("the SCRAM client-first message has no nonce"))?;
        let mut seen = [false; 128];
        let mut nonce = None;
        let mut salt_b64 = None;
        let mut iteration_text = None;
        for part in server_first.split(',') {
            let b = part.as_bytes();
            if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b'=' {
                return Err(BAD);
            }
            if b[0] == b'm' || seen[b[0] as usize] {
                return Err(BAD);
            }
            seen[b[0] as usize] = true;
            let value = &part[2..];
            match b[0] {
                b'r' => nonce = Some(value),
                b's' => salt_b64 = Some(value),
                b'i' => iteration_text = Some(value),
                _ => {}
            }
        }
        let nonce = nonce.ok_or(BAD)?;
        extends_client_nonce(cnonce, nonce)?;
        let salt = base64::engine::general_purpose::STANDARD
            .decode(salt_b64.ok_or(BAD)?)
            .map_err(|_| BAD)?;
        let iteration_text = iteration_text.ok_or(BAD)?;
        if !matches!(iteration_text.as_bytes().first(), Some(b'1'..=b'9'))
            || !iteration_text.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(BAD);
        }
        let iterations: u32 = iteration_text.parse().map_err(|_| BAD)?;
        if !(1..=100_000).contains(&iterations) {
            return Err(Refused("the SCRAM iteration count is outside 1..=100000"));
        }
        let mut salted = Digest::empty();
        h.pbkdf2_sha256_into(&self.prepared, &salt, iterations, &mut salted)
            .map_err(crypto)?;
        let mut client_key = Digest::empty();
        h.hmac_into(
            Hash::Sha256,
            salted.as_slice(),
            b"Client Key",
            &mut client_key,
        )
        .map_err(crypto)?;
        let mut stored_key = Digest::empty();
        h.digest_into(Hash::Sha256, client_key.as_slice(), &mut stored_key)
            .map_err(crypto)?;
        let mut server_key = Digest::empty();
        h.hmac_into(
            Hash::Sha256,
            salted.as_slice(),
            b"Server Key",
            &mut server_key,
        )
        .map_err(crypto)?;
        let binding = base64::engine::general_purpose::STANDARD.encode(channel_binding);
        // `client-first-bare,server-first,c=<binding>,r=<nonce>`.
        let auth_message = concat(&[
            client_first_bare.as_bytes(),
            b",",
            server_first.as_bytes(),
            b",c=",
            binding.as_bytes(),
            b",r=",
            nonce.as_bytes(),
        ]);
        let mut client_sig = Digest::empty();
        h.hmac_into(
            Hash::Sha256,
            stored_key.as_slice(),
            &auth_message,
            &mut client_sig,
        )
        .map_err(crypto)?;
        let proof = scram_proof(client_key.as_slice(), client_sig.as_slice())?;
        h.hmac_into(
            Hash::Sha256,
            server_key.as_slice(),
            &auth_message,
            &mut link.server_sig,
        )
        .map_err(crypto)?;
        let body = concat(&[
            b"c=",
            binding.as_bytes(),
            b",r=",
            nonce.as_bytes(),
            b",p=",
            &proof,
        ]);
        message(&body)
    }
}

/// RFC 5802: the server's nonce is the client's with a non-empty part of its own appended, so a proof
/// is never computed over an unrelated or replayed nonce.
fn extends_client_nonce(cnonce: &str, nonce: &str) -> Result<(), Refused> {
    if !nonce.starts_with(cnonce) || nonce.len() <= cnonce.len() {
        return Err(Refused(
            "the SCRAM server nonce does not extend the client nonce",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
