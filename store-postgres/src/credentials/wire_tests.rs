// SPDX-License-Identifier: Apache-2.0
// DES-store-zeroizing-residual r3 §5.2 T1 and T4(c) (store-postgres #9): the credential messages and
// the SCRAM proof are held by the SDK's wiping owners, never a plain `String`/`Vec` or a
// `zeroize::Zeroizing` wrapper.
use super::*;
use busbar_plugin_sdk::host::Digest;
use busbar_plugin_sdk::secure::wipe_counts;

/// The SCRAM-SHA-256 client-final step: its message, and the server signature written into the caller's link in
/// place (DIGEST-INTO: no `Digest` is returned or moved by value).
type ScramMessage =
    fn(&Password, &Host, &str, &str, &[u8], &mut ScramLink) -> Result<SecureVec, Refused>;

/// The SCRAM link's server signature: the host's `Digest`, held in place.
fn server_signature(link: &ScramLink) -> &Digest {
    &link.server_sig
}

/// T1 type pins: every credential message is a `SecureVec`, and the SCRAM link holds the host's
/// `Digest` (compared with its constant-time `ct_eq`).
#[test]
fn credential_messages_and_the_scram_link_are_sdk_owners() {
    let _: fn(&Password) -> Result<SecureVec, Refused> = Password::pg_password_message;
    let _: fn(&Password, &Host, &str, [u8; 4]) -> Result<SecureVec, Refused> =
        Password::pg_md5_message;
    let _: ScramMessage = Password::pg_scram_sha256_postgres;
    let _: fn() -> ScramLink = ScramLink::empty;
    let _: fn(&ScramLink) -> &Digest = server_signature;
}

/// T4(c): the client proof (the XOR of ClientKey and ClientSignature) and its base64 text live only
/// in two exact-size `SecureVec`s: the XOR owner (32 bytes) and the text (44 bytes, which 32 bytes
/// always encode to). Exactly two drop wipes and no growth wipe, so no other owner held either.
#[test]
fn the_scram_proof_and_its_base64_wipe_in_two_exact_owners() {
    let key = [0x5au8; 32];
    let sig: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
    let (grown, dropped) = wipe_counts();
    let proof = scram_proof(&key, &sig).expect("32-byte inputs");
    assert_eq!(proof.len(), 44);
    assert_eq!(proof.capacity(), 44);
    let expected: Vec<u8> = key.iter().zip(&sig).map(|(k, s)| k ^ s).collect();
    let text = base64::engine::general_purpose::STANDARD.encode(&expected);
    assert_eq!(proof.as_slice(), text.as_bytes());
    drop(proof);
    let (grown_after, dropped_after) = wipe_counts();
    assert_eq!(
        grown_after - grown,
        0,
        "no growth wipe: both owners are exact"
    );
    assert_eq!(
        dropped_after - dropped,
        2,
        "the XOR owner and the base64 owner"
    );
    assert_eq!(
        scram_proof(&key[..31], &sig).err(),
        Some(Refused("the SCRAM keys are not 32 bytes"))
    );
}
