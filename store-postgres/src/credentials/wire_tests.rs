// SPDX-License-Identifier: Apache-2.0
// DES-store-zeroizing-residual r3 §5.2 T1 and T4(c) (store-postgres #9): the credential messages and
// the SCRAM proof are held by the SDK's wiping owners, never a plain `String`/`Vec` or a
// `zeroize::Zeroizing` wrapper.
use super::*;
use busbar_plugin_sdk::host::Digest;

/// The SCRAM-SHA-256 client-final step: its message, and the server signature written into the caller's link in
/// place (DIGEST-INTO: no `Digest` is returned or moved by value).
type ScramMessage =
    fn(&Password, Ctx<'_>, &str, &str, &[u8], &mut ScramLink) -> Result<SecureVec, Refused>;

/// The SCRAM link's server signature: the host's `Digest`, held in place.
fn server_signature(link: &ScramLink) -> &Digest {
    &link.server_sig
}

/// T1 type pins: every credential message is a `SecureVec`, and the SCRAM link holds the host's
/// `Digest` (compared with its constant-time `ct_eq`).
#[test]
fn credential_messages_and_the_scram_link_are_sdk_owners() {
    let _: fn(&Password) -> Result<SecureVec, Refused> = Password::pg_password_message;
    let _: fn(&Password, Ctx<'_>, &str, [u8; 4]) -> Result<SecureVec, Refused> =
        Password::pg_md5_message;
    let _: ScramMessage = Password::pg_scram_sha256_postgres;
    let _: fn() -> ScramLink = ScramLink::empty;
    let _: fn(&ScramLink) -> &Digest = server_signature;
}
