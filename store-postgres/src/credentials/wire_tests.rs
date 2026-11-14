// SPDX-License-Identifier: Apache-2.0
use super::*;
use busbar_plugin_sdk::host::Digest;

type ScramMessage =
    fn(&Password, Ctx<'_>, &str, &str, &[u8], &mut ScramLink) -> Result<SecureVec, Refused>;

fn server_signature(link: &ScramLink) -> &Digest {
    &link.server_sig
}

#[test]
fn credential_messages_and_the_scram_link_are_sdk_owners() {
    let _: fn(&Password) -> Result<SecureVec, Refused> = Password::pg_password_message;
    let _: fn(&Password, Ctx<'_>, &str, [u8; 4]) -> Result<SecureVec, Refused> =
        Password::pg_md5_message;
    let _: ScramMessage = Password::pg_scram_sha256_postgres;
    let _: fn() -> ScramLink = ScramLink::empty;
    let _: fn(&ScramLink) -> &Digest = server_signature;
}

#[test]
fn a_server_nonce_must_extend_the_client_nonce() {
    let refused = Err(Refused(
        "the SCRAM server nonce does not extend the client nonce",
    ));
    assert_eq!(extends_client_nonce("cnonce", "cnoncesrv"), Ok(()));
    assert_eq!(
        extends_client_nonce("cnonce", "cnonce"),
        refused,
        "adds nothing"
    );
    assert_eq!(
        extends_client_nonce("cnonce", "othersrv"),
        refused,
        "unrelated"
    );
    assert_eq!(
        extends_client_nonce("cnonce", "cnonc"),
        refused,
        "a prefix of it"
    );
    assert_eq!(extends_client_nonce("cnonce", ""), refused);
}
