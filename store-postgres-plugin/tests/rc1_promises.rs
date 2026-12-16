// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The rc1 promise suite's Postgres store promises (busbar 1.6.0 CHANGELOG, owner ruling S4 and PG-TEXT), against the
//! store's linked image driven through its real `open` entry, as core drives it: every NEED step the open makes is
//! answered by an in-process Postgres server (the frontend/backend protocol v3, scripted per case) behind core's
//! connection Needs (OPEN, WRITE, READ, CLOSE). Each case reads every message the store sent and the open's answer.
//!
//! - PROM-d79c6f1e66f665d1: the default permits SCRAM-SHA-256 or a server requiring no password; weaker methods require
//!   an explicit URL selection.
//! - PROM-d38df7a321288ad8 (gate and migration clauses): with no `require_auth` the store answers only SCRAM-SHA-256 or
//!   a server that asks for no password; cleartext and MD5 get nothing; `require_auth=md5` / `password` / a list opens.
//! - PROM-69d1a5c0d1581fe3 and PROM-202c1f3b029b1fe9 (the Postgres clause, server errors in the open's data step): the
//!   open's answer names the server's SQLSTATE and message.

use busbar_plugin_sdk::ffi::host::{OpenAnswer, OutLease, Resumed};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::driver::{decode_need, Need};
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::watch::{ENTRY_OPEN, ENTRY_RESUME};
use busbar_plugin_sdk::need::need_status;
use busbar_plugin_sdk::records::{tag, Records};
use busbar_plugin_sdk::store as kind;
use busbar_plugin_sdk::types::Status;

/// The answer block every crossing writes into (16 MiB, the reply cap).
const MAX_OUT: usize = 16 << 20;

/// The instance slot every crossing runs as (the entry guard's owner, so host `random` and `crypto` serve it).
const SLOT: u32 = 1;

/// The test role's password, as the URL spells it.
const PASSWORD: &str = "rc1-Zq9-secret";

/// A deterministic host (as the wire golden's): a fixed clock, a counter for randomness, a stable mix for every
/// digest, MAC and key derivation, each answered at its algorithm's own output length (MD5 16 bytes).
mod det {
    use std::cell::Cell;

    use busbar_plugin_sdk::ffi::{Ctx, HostFns};
    use busbar_plugin_sdk::host::{alg, Host};
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};

    const NOW_NS: u64 = 1_767_225_600_000_000_000;

    std::thread_local! {
        static DRAWS: Cell<u64> = const { Cell::new(0) };
    }

    pub fn reset() {
        DRAWS.set(0);
    }

    /// Every digest, MAC and key derivation this host answers: a stable mix of the algorithm, key and data.
    pub fn mix(alg: u32, key: &[u8], data: &[u8], out: &mut [u8]) {
        for (lane, chunk) in out.chunks_mut(8).enumerate() {
            let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ lane as u64;
            for byte in alg
                .to_le_bytes()
                .iter()
                .chain(key)
                .chain(&[0xff])
                .chain(data)
            {
                hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
            chunk.copy_from_slice(&hash.to_le_bytes()[..chunk.len()]);
        }
    }

    fn out_len(number: u32) -> usize {
        match number {
            alg::MD5 => 16,
            alg::SHA1 | alg::HMAC_SHA1 => 20,
            alg::SHA384 | alg::HMAC_SHA384 => 48,
            alg::SHA512 | alg::HMAC_SHA512 => 64,
            _ => 32,
        }
    }

    pub struct Det;

    impl HostCrypto for Det {
        fn crypto(r: &Req<'_>) -> CryptoOut {
            CryptoOut::written(out_len(r.alg), |out| {
                mix(r.alg, r.key, r.data, out);
                Ok(())
            })
        }
        fn random(out: &mut [u8]) -> Result<(), u32> {
            let draw = DRAWS.get() + 1;
            DRAWS.set(draw);
            mix(0, &draw.to_le_bytes(), b"random", out);
            Ok(())
        }
        fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
            let mut out = [0; 32];
            mix(alg::HMAC_SHA256, key, &parts.concat(), &mut out);
            Ok(out)
        }
        fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(1)
        }
    }

    extern "C" fn now(_: Ctx<'_>) -> u64 {
        NOW_NS
    }

    const BASE: Host = host::<Det>();

    pub static HOST: Host = Host::new(
        0,
        HostFns {
            now: Some(now),
            mono: Some(now),
            random: BASE.fns().random,
            crypto: BASE.fns().crypto,
            log: BASE.fns().log,
            log_level: BASE.fns().log_level,
            grow: BASE.fns().grow,
            deployment: BASE.fns().deployment,
            service: BASE.fns().service,
        },
    );
}

/// How the scripted server asks the store to authenticate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Auth {
    /// `trust`: AuthenticationOk at once.
    Trust,
    /// AuthenticationCleartextPassword.
    Cleartext,
    /// AuthenticationMD5Password.
    Md5,
    /// AuthenticationSASL offering SCRAM-SHA-256.
    Scram,
    /// SCRAM-SHA-256 that admits the role: SASLFinal with the server signature a server knowing [`PASSWORD`]
    /// sends, then AuthenticationOk.
    ScramProven,
    /// SCRAM-SHA-256 from an endpoint that does not know [`PASSWORD`]: SASLFinal with a well-formed 44-character
    /// `v=` one bit off the right signature, then AuthenticationOk.
    ScramForged,
}

impl Auth {
    fn is_scram(self) -> bool {
        matches!(self, Auth::Scram | Auth::ScramProven | Auth::ScramForged)
    }
}

/// One Postgres server behind core's connection Needs. It answers the startup with its `Auth` request, a password
/// message with a 28P01 refusal (SCRAM: the first with its server-first, the second with the refusal, or with
/// SASLFinal for `ScramProven` and `ScramForged`), and every statement after authentication with a 42501 error and
/// ReadyForQuery. It keeps every message the store sent.
struct Server {
    auth: Auth,
    /// SCRAM: `client-first-bare,server-first`, the head of the AuthMessage the server signs.
    scram_head: String,
    inbox: Vec<u8>,
    started: bool,
    /// Every typed message the store sent after its startup message: (type byte, body).
    sent: Vec<(u8, Vec<u8>)>,
    /// Every byte the store wrote, startup included.
    written: Vec<u8>,
    /// Server bytes not yet read by the store.
    pending: Vec<u8>,
}

/// The server's message for a statement after authentication.
const DATA_STEP_ERROR: (&str, &str) = (
    "42501",
    "permission denied for schema busbar_persistence_v4",
);

fn message(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    let len = u32::try_from(body.len() + 4).expect("a small message");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
}

fn auth_request(out: &mut Vec<u8>, code: i32, extra: &[u8]) {
    let mut body = code.to_be_bytes().to_vec();
    body.extend_from_slice(extra);
    message(out, b'R', &body);
}

fn error_response(out: &mut Vec<u8>, severity: &str, code: &str, text: &str) {
    let mut body = Vec::new();
    for (field, value) in [
        (b'S', severity),
        (b'V', severity),
        (b'C', code),
        (b'M', text),
    ] {
        body.push(field);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    message(out, b'E', &body);
}

fn ready_for_query(out: &mut Vec<u8>) {
    message(out, b'Z', b"I");
}

/// Standard base64 with padding (RFC 4648 §4).
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The SCRAM-SHA-256 ServerSignature a server that knows [`PASSWORD`] computes over `auth_message`, under the
/// deterministic host's crypto: SaltedPassword from the scripted server-first's salt (`s=QUJD`, the bytes `ABC`),
/// ServerKey = HMAC(SaltedPassword, "Server Key"), ServerSignature = HMAC(ServerKey, AuthMessage) (RFC 5802 §3).
fn server_signature(auth_message: &[u8]) -> [u8; 32] {
    use busbar_plugin_sdk::host::alg;

    let mut salted = [0; 32];
    det::mix(
        alg::PBKDF2_HMAC_SHA256,
        PASSWORD.as_bytes(),
        b"ABC",
        &mut salted,
    );
    let mut server_key = [0; 32];
    det::mix(alg::HMAC_SHA256, &salted, b"Server Key", &mut server_key);
    let mut signature = [0; 32];
    det::mix(alg::HMAC_SHA256, &server_key, auth_message, &mut signature);
    signature
}

impl Server {
    fn new(auth: Auth) -> Self {
        Server {
            auth,
            scram_head: String::new(),
            inbox: Vec::new(),
            started: false,
            sent: Vec::new(),
            written: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// The bodies of the password messages (`p`: password, MD5, SASL initial and SASL response) the store sent.
    fn password_messages(&self) -> Vec<&[u8]> {
        self.sent
            .iter()
            .filter(|(tag, _)| *tag == b'p')
            .map(|(_, body)| body.as_slice())
            .collect()
    }

    fn sent_a(&self, tag: u8) -> bool {
        self.sent.iter().any(|(t, _)| *t == tag)
    }

    fn on_write(&mut self, bytes: &[u8]) {
        self.written.extend_from_slice(bytes);
        self.inbox.extend_from_slice(bytes);
        loop {
            if !self.started {
                let Some(head) = self.inbox.first_chunk::<4>() else {
                    return;
                };
                let len = u32::from_be_bytes(*head) as usize;
                if self.inbox.len() < len {
                    return;
                }
                self.inbox.drain(..len);
                self.started = true;
                self.on_startup();
            } else {
                if self.inbox.len() < 5 {
                    return;
                }
                let tag = self.inbox[0];
                let len = u32::from_be_bytes([
                    self.inbox[1],
                    self.inbox[2],
                    self.inbox[3],
                    self.inbox[4],
                ]) as usize;
                if self.inbox.len() < 1 + len {
                    return;
                }
                let body = self.inbox[5..1 + len].to_vec();
                self.inbox.drain(..1 + len);
                self.on_message(tag, body);
            }
        }
    }

    fn on_startup(&mut self) {
        let out = &mut self.pending;
        match self.auth {
            Auth::Trust => {
                auth_request(out, 0, &[]);
                ready_for_query(out);
            }
            Auth::Cleartext => auth_request(out, 3, &[]),
            Auth::Md5 => auth_request(out, 5, &[0x01, 0x02, 0x03, 0x04]),
            Auth::Scram | Auth::ScramProven | Auth::ScramForged => {
                auth_request(out, 10, b"SCRAM-SHA-256\0\0");
            }
        }
    }

    fn on_message(&mut self, tag: u8, body: Vec<u8>) {
        let first_sasl = tag == b'p' && self.auth.is_scram() && !self.sent_a(b'p');
        self.sent.push((tag, body));
        let out = &mut self.pending;
        match tag {
            b'p' if first_sasl => {
                // SASLInitialResponse: the mechanism, NUL, the i32 length, then `n,,n=,r=<client nonce>`.
                let body = &self.sent[self.sent.len() - 1].1;
                let data = body
                    .iter()
                    .position(|b| *b == 0)
                    .and_then(|nul| body.get(nul + 5..))
                    .unwrap_or_default();
                let text = String::from_utf8_lossy(data);
                let nonce = text.split_once("r=").map(|(_, n)| n).unwrap_or_default();
                let server_first = format!("r={nonce}rc1srv,s=QUJD,i=4096");
                auth_request(out, 11, server_first.as_bytes());
                let bare = text.strip_prefix("n,,").unwrap_or_default();
                self.scram_head = format!("{bare},{server_first}");
            }
            b'p' if matches!(self.auth, Auth::ScramProven | Auth::ScramForged) => {
                // SASLResponse: `c=biws,r=<nonce>,p=<proof>`; the AuthMessage ends with it, less its proof.
                let body = String::from_utf8_lossy(&self.sent[self.sent.len() - 1].1).into_owned();
                let without_proof = body
                    .split_once(",p=")
                    .map(|(head, _)| head)
                    .unwrap_or_default();
                let auth_message = format!("{},{without_proof}", self.scram_head);
                let mut signature = server_signature(auth_message.as_bytes());
                if self.auth == Auth::ScramForged {
                    signature[0] ^= 1;
                }
                let server_final = format!("v={}", base64(&signature));
                auth_request(out, 12, server_final.as_bytes());
                auth_request(out, 0, &[]);
                ready_for_query(out);
            }
            b'p' => error_response(
                out,
                "FATAL",
                "28P01",
                "password authentication failed for user \"u\"",
            ),
            b'S' | b'Q' => {
                error_response(out, "ERROR", DATA_STEP_ERROR.0, DATA_STEP_ERROR.1);
                ready_for_query(out);
            }
            _ => {}
        }
    }

    /// Core's results for one NEED answer: one NEED_RES per NEED record, in order (every field native-endian, each
    /// record padded to 8). OPEN: a fresh connection (id 1, pooled id 7); WRITE: taken whole; READ: what the server
    /// has written, else EOF; CLOSE: done.
    fn answer(&mut self, need: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for rec in Records::new(need).map(|rec| rec.expect("a framed NEED answer")) {
            if rec.tag != tag::NEED {
                continue;
            }
            let op = u32::from_ne_bytes(*rec.body.first_chunk::<4>().expect("a NeedRec op"));
            match decode_need(rec.body).expect("a well-formed NEED") {
                Need::Open(_) => need_res(&mut out, op, 1, 0, &[], &7_u64.to_le_bytes()),
                Need::Write { bytes, .. } => {
                    self.on_write(bytes);
                    need_res(&mut out, op, bytes.len() as u64, 0, &[], &[]);
                }
                Need::Read { max, .. } => {
                    if self.pending.is_empty() {
                        need_res(&mut out, op, 0, 1, &[], &[]);
                    } else {
                        let n = self.pending.len().min(max as usize);
                        let chunk: Vec<u8> = self.pending.drain(..n).collect();
                        need_res(&mut out, op, n as u64, 0, &chunk, &[]);
                    }
                }
                Need::Close { .. } => need_res(&mut out, op, 0, 0, &[], &[]),
                _ => panic!("the store asked for a NEED this server does not serve (op {op})"),
            }
        }
        out
    }
}

/// One OK NEED_RES record: head (tag, reserved, body length), NeedResRec (op, status, a, b, lens, reserved), data0,
/// data1, zero padding to 8.
fn need_res(out: &mut Vec<u8>, op: u32, a: u64, b: u64, data0: &[u8], data1: &[u8]) {
    let len = u32::try_from(40 + data0.len() + data1.len()).expect("a small result");
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&op.to_ne_bytes());
    out.extend_from_slice(&need_status::OK.to_ne_bytes());
    out.extend_from_slice(&a.to_ne_bytes());
    out.extend_from_slice(&b.to_ne_bytes());
    out.extend_from_slice(&u32::try_from(data0.len()).expect("small").to_ne_bytes());
    out.extend_from_slice(&u32::try_from(data1.len()).expect("small").to_ne_bytes());
    out.extend_from_slice(&0_u64.to_ne_bytes());
    out.extend_from_slice(data0);
    out.extend_from_slice(data1);
    out.resize(out.len().next_multiple_of(8), 0);
}

/// One crossing as core's entry guard runs it: its status and answer bytes.
fn cross(entry_index: u8, f: impl FnOnce(&mut OutLease) -> Status) -> (Status, Vec<u8>) {
    let mut block = vec![0; MAX_OUT];
    entry::guard_fixed(SLOT, entry_index, &mut block, |lease| {
        let status = f(lease);
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("the entry guard ran")
}

/// The store's `open` with `url`, every NEED step answered by `server`: the open's final status and answer.
fn open(url: &str, server: &mut Server) -> (Status, Vec<u8>) {
    det::reset();
    let settings = format!(r#"{{"url":"{url}"}}"#).into_bytes();
    let h: &'static Host = &det::HOST;
    let image = Admitted::linked(&busbar_store_postgres::PLUGIN).expect("a linked image");
    let mut chain = None;
    let (mut status, mut answer) = cross(ENTRY_OPEN, |lease| {
        match image.open::<kind::Marker>(h, settings, 0, lease) {
            OpenAnswer::Done(status, _) => status,
            OpenAnswer::Chain(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for _ in 0..256 {
        let Some(c) = chain.as_mut() else { break };
        let results = server.answer(&answer);
        let mut done = false;
        (status, answer) = cross(ENTRY_RESUME, |lease| match c.resume(results, lease) {
            Resumed::Need => Status::NEED,
            Resumed::Done(status, _) => {
                done = true;
                status
            }
        });
        if done {
            chain = None;
        }
    }
    assert!(chain.is_none(), "the open finished");
    (status, answer)
}

fn url(require_auth: Option<&str>) -> String {
    let base = format!("postgres://u:{PASSWORD}@db.internal/busbar?sslmode=disable");
    match require_auth {
        Some(methods) => format!("{base}&require_auth={methods}"),
        None => base,
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// PROM-d79c6f1e66f665d1 and PROM-d38df7a321288ad8: with no `require_auth`, a server that asks for SCRAM-SHA-256 is
/// answered: the store sends the SASL initial response naming SCRAM-SHA-256 with its client-first message, then its
/// client-final message with the proof (the server then refuses the role; nothing here depends on that).
#[test]
fn promise_pg_default_auth_scram_sha_256_is_answered() {
    let mut server = Server::new(Auth::Scram);
    let (status, _) = open(&url(None), &mut server);
    let sent = server.password_messages();
    assert_eq!(
        sent.len(),
        2,
        "the SASL initial response and the SASL response"
    );
    assert!(
        sent[0].starts_with(b"SCRAM-SHA-256\0") && contains(sent[0], b"n,,n=,r="),
        "the initial response names SCRAM-SHA-256 and carries client-first"
    );
    assert!(
        sent[1].starts_with(b"c=biws,r=") && contains(sent[1], b",p="),
        "the client-final message with its proof"
    );
    assert!(
        !contains(&server.written, PASSWORD.as_bytes()),
        "SCRAM never sends the password"
    );
    assert_ne!(status.0, Status::OK.0, "the server refused the role");
}

/// PROM-d79c6f1e66f665d1 and PROM-d38df7a321288ad8: with no `require_auth`, a server that requires no password
/// (AuthenticationOk at once) is admitted: the store sends no password message and goes on to run the open's data
/// step on the connection (its first statement's Parse).
#[test]
fn promise_pg_default_auth_a_server_requiring_no_password_is_admitted() {
    let mut server = Server::new(Auth::Trust);
    let (status, _) = open(&url(None), &mut server);
    assert!(server.password_messages().is_empty(), "no password message");
    assert!(
        server.sent_a(b'P'),
        "past authentication: the data step's first statement was sent"
    );
    assert_eq!(
        status.0,
        Status::FAILED.0,
        "the scripted data step error ends the open"
    );
}

/// PROM-d79c6f1e66f665d1 and PROM-d38df7a321288ad8: with no `require_auth`, a server that asks for the password in
/// clear or for MD5 gets nothing: no password message of any kind is sent, the password never crosses, no statement
/// runs, and the open does not succeed.
#[test]
fn promise_pg_default_auth_cleartext_and_md5_get_nothing() {
    for auth in [Auth::Cleartext, Auth::Md5] {
        let mut server = Server::new(auth);
        let (status, _) = open(&url(None), &mut server);
        assert!(
            server.sent.is_empty(),
            "{auth:?}: nothing after the startup message: {:?}",
            server.sent
        );
        assert!(
            !contains(&server.written, PASSWORD.as_bytes()),
            "{auth:?}: the password never crosses"
        );
        assert_ne!(
            status.0,
            Status::OK.0,
            "{auth:?}: the open does not succeed"
        );
    }
}

/// PROM-d79c6f1e66f665d1 and PROM-d38df7a321288ad8 (migration): MD5 is answered only when the URL selects it with
/// libpq's `require_auth`, alone or in a list: the store sends the MD5 password message (`md5` and 32 hex digits).
#[test]
fn promise_pg_explicit_require_auth_md5_is_answered_when_the_url_selects_it() {
    for methods in ["md5", "md5,scram-sha-256"] {
        let mut server = Server::new(Auth::Md5);
        let _ = open(&url(Some(methods)), &mut server);
        let sent = server.password_messages();
        assert_eq!(
            sent.len(),
            1,
            "require_auth={methods}: one MD5 password message"
        );
        let body = sent[0];
        assert!(
            body.len() == 36
                && body.starts_with(b"md5")
                && body[3..35].iter().all(|b| b.is_ascii_hexdigit())
                && body[35] == 0,
            "require_auth={methods}: `md5` and 32 hex digits: {body:?}"
        );
        assert!(
            !contains(&server.written, PASSWORD.as_bytes()),
            "require_auth={methods}: MD5 never sends the password itself"
        );
    }
}

/// PROM-d79c6f1e66f665d1 and PROM-d38df7a321288ad8 (migration): the password in clear is sent only when the URL selects
/// it with `require_auth=password`: the store answers the cleartext request with the password and its NUL.
#[test]
fn promise_pg_explicit_require_auth_cleartext_is_answered_when_the_url_selects_it() {
    let mut server = Server::new(Auth::Cleartext);
    let _ = open(&url(Some("password")), &mut server);
    let mut expected = PASSWORD.as_bytes().to_vec();
    expected.push(0);
    assert_eq!(server.password_messages(), [expected.as_slice()]);
}

/// PROM-69d1a5c0d1581fe3 and PROM-202c1f3b029b1fe9 (Postgres clause, data step arm): a server error while the open
/// runs its data step is reported with the server's SQLSTATE and message, not as a bare "db error".
#[test]
fn promise_pg_open_failure_a_server_error_names_its_sqlstate_and_message() {
    let mut server = Server::new(Auth::Trust);
    let (status, answer) = open(&url(None), &mut server);
    assert_eq!(status.0, Status::FAILED.0, "the open failed");
    let named = format!("{}: {}", DATA_STEP_ERROR.0, DATA_STEP_ERROR.1);
    assert!(
        contains(&answer, named.as_bytes()),
        "the answer names the SQLSTATE and message: {}",
        String::from_utf8_lossy(&answer)
    );
    assert!(!contains(&answer, b"db error"), "not a bare db error");
}

/// SCRAM mutual authentication (RFC 5802 §3, the store's `ScramLink::verify`): a server whose SASLFinal carries the
/// right ServerSignature is admitted, and the open goes on to run its data step on the connection (the scripted
/// 42501 then ends it). This is the control for the forged case below: the same exchange, one bit apart.
#[test]
fn scram_a_server_proving_the_password_is_admitted() {
    let mut server = Server::new(Auth::ScramProven);
    let (status, answer) = open(&url(None), &mut server);
    assert_eq!(
        server.password_messages().len(),
        2,
        "SASL initial and final"
    );
    assert!(
        server.sent_a(b'P'),
        "past authentication: the data step's first statement was sent"
    );
    assert_eq!(status.0, Status::FAILED.0, "the scripted data step error");
    assert!(
        contains(&answer, DATA_STEP_ERROR.0.as_bytes()),
        "the open ended at the data step: {}",
        String::from_utf8_lossy(&answer)
    );
}

/// SCRAM mutual authentication: an endpoint that does not know the password sends a well-formed 44-character `v=`
/// that is not the ServerSignature, then AuthenticationOk. The store refuses it ("SCRAM verification error"): the
/// open fails before any statement runs, so an impersonating server is never treated as authenticated.
#[test]
fn scram_a_forged_server_signature_is_refused_before_any_statement() {
    let mut server = Server::new(Auth::ScramForged);
    let (status, answer) = open(&url(None), &mut server);
    assert_eq!(
        server.password_messages().len(),
        2,
        "SASL initial and final"
    );
    assert!(
        !server.sent_a(b'P') && !server.sent_a(b'Q'),
        "no statement after a forged server signature: {:?}",
        server.sent
    );
    assert_eq!(status.0, Status::FAILED.0, "the open failed");
    assert!(
        !contains(&answer, DATA_STEP_ERROR.0.as_bytes()),
        "the open never reached the data step: {}",
        String::from_utf8_lossy(&answer)
    );
}
