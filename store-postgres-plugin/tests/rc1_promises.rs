// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Auth policy, SCRAM mutual auth, startup naming, and server error tests driven through `open`
//! over an in-process PostgreSQL wire protocol v3 server.

use busbar_plugin_sdk::ffi::host::{OpenAnswer, Resumed};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::driver::{decode_need, Need};
use busbar_plugin_sdk::host_side::watch::{ENTRY_OPEN, ENTRY_RESUME};
use busbar_plugin_sdk::records::{tag, Records};
use busbar_plugin_sdk::store as kind;
use busbar_plugin_sdk::types::Status;
use common::{cross, need_res};

mod common;
#[path = "common/det.rs"]
mod det;

const PASSWORD: &str = "rc1-Zq9-secret";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Auth {
    Trust,
    Cleartext,
    Md5,
    Scram,
    ScramProven,
    ScramForged,
    // Says the client is authenticated without proving it knows the password.
    ScramNoFinal,
    Again(i32),
}

impl Auth {
    fn is_scram(self) -> bool {
        matches!(
            self,
            Auth::Scram | Auth::ScramProven | Auth::ScramForged | Auth::ScramNoFinal
        )
    }
}

const MD5_SALT: [u8; 4] = [0x01, 0x02, 0x03, 0x04];

// The password message a server accepts: `md5` and the hex of md5(hex(md5(password + user)) + salt).
fn md5_password_message(user: &str) -> Vec<u8> {
    use busbar_plugin_sdk::host::alg;

    let hex_md5 = |data: &[u8]| {
        let mut out = [0; 16];
        det::mix(alg::MD5, &[], data, &mut out);
        out.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let stored = hex_md5(format!("{PASSWORD}{user}").as_bytes());
    let answer = hex_md5(&[stored.as_bytes(), &MD5_SALT].concat());
    format!("md5{answer}\0").into_bytes()
}

struct Server {
    auth: Auth,
    scram_head: String,
    inbox: Vec<u8>,
    started: bool,
    sent: Vec<(u8, Vec<u8>)>,
    written: Vec<u8>,
    pending: Vec<u8>,
}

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

fn second_challenge(out: &mut Vec<u8>, auth: Auth) {
    match auth {
        Auth::Again(5) => auth_request(out, 5, &[0x01, 0x02, 0x03, 0x04]),
        Auth::Again(10) => auth_request(out, 10, b"SCRAM-SHA-256\0\0"),
        Auth::Again(code) => auth_request(out, code, &[]),
        _ => {}
    }
}

fn ready_for_query(out: &mut Vec<u8>) {
    message(out, b'Z', b"I");
}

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

// RFC 5802 §3 ServerSignature using the deterministic host crypto and salt `QUJD` (`ABC`).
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
            Auth::Cleartext | Auth::Again(_) => auth_request(out, 3, &[]),
            Auth::Md5 => auth_request(out, 5, &MD5_SALT),
            Auth::Scram | Auth::ScramProven | Auth::ScramForged | Auth::ScramNoFinal => {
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
            b'p' if self.auth == Auth::ScramNoFinal => {
                auth_request(out, 0, &[]);
                ready_for_query(out);
            }
            b'p' if matches!(self.auth, Auth::Again(_)) => second_challenge(out, self.auth),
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
        Status::REFUSED.0,
        "the scripted data step error ends the open"
    );
}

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

#[test]
fn promise_pg_explicit_require_auth_md5_is_answered_when_the_url_selects_it() {
    for methods in ["md5", "md5,scram-sha-256"] {
        let mut server = Server::new(Auth::Md5);
        let _ = open(&url(Some(methods)), &mut server);
        assert_eq!(
            server.password_messages(),
            [md5_password_message("u").as_slice()],
            "require_auth={methods}: the one answer this server accepts"
        );
        assert!(
            !contains(&server.written, PASSWORD.as_bytes()),
            "require_auth={methods}: MD5 never sends the password itself"
        );
    }
}

#[test]
fn promise_pg_explicit_require_auth_cleartext_is_answered_when_the_url_selects_it() {
    let mut server = Server::new(Auth::Cleartext);
    let _ = open(&url(Some("password")), &mut server);
    let mut expected = PASSWORD.as_bytes().to_vec();
    expected.push(0);
    assert_eq!(server.password_messages(), [expected.as_slice()]);
}

#[test]
fn promise_pg_open_failure_a_server_error_names_its_sqlstate_and_message() {
    let mut server = Server::new(Auth::Trust);
    let (status, answer) = open(&url(None), &mut server);
    assert_eq!(status.0, Status::REFUSED.0, "the grant was denied");
    let failure = Records::new(&answer)
        .map(|r| r.expect("framed answer"))
        .find(|r| r.tag == tag::FAIL)
        .expect("FAIL");
    let (failure, _) = failure
        .pod_tail::<busbar_plugin_sdk::records::FailRec>()
        .expect("FailRec");
    assert_eq!(failure.code, busbar_plugin_sdk::fail::refused::R_DENIED);
    let named = format!("{}: {}", DATA_STEP_ERROR.0, DATA_STEP_ERROR.1);
    assert!(
        contains(&answer, named.as_bytes()),
        "the answer names the SQLSTATE and message: {}",
        String::from_utf8_lossy(&answer)
    );
    assert!(!contains(&answer, b"db error"), "not a bare db error");
}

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
    assert_eq!(status.0, Status::REFUSED.0, "the scripted data step error");
    assert!(
        contains(&answer, DATA_STEP_ERROR.0.as_bytes()),
        "the open ended at the data step: {}",
        String::from_utf8_lossy(&answer)
    );
}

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

#[test]
fn scram_a_server_that_skips_its_own_proof_is_refused_before_any_statement() {
    let mut server = Server::new(Auth::ScramNoFinal);
    let (status, answer) = open(&url(None), &mut server);
    assert_eq!(
        server.password_messages().len(),
        2,
        "SASL initial and final"
    );
    assert!(
        !server.sent_a(b'P') && !server.sent_a(b'Q'),
        "no statement to a server that never proved the password: {:?}",
        server.sent
    );
    assert_eq!(status.0, Status::FAILED.0, "the open failed");
    assert!(
        !contains(&answer, DATA_STEP_ERROR.0.as_bytes()),
        "the open never reached the data step: {}",
        String::from_utf8_lossy(&answer)
    );
}

#[test]
fn require_auth_refuses_a_server_that_asks_for_no_password_when_the_url_demands_one() {
    let mut server = Server::new(Auth::Trust);
    let (status, _) = open(&url(Some("scram-sha-256")), &mut server);
    assert!(
        server.sent.is_empty(),
        "nothing after the startup message: {:?}",
        server.sent
    );
    assert_ne!(status.0, Status::OK.0, "the open does not succeed");
}

#[test]
fn require_auth_md5_refuses_a_server_that_asks_for_scram() {
    let mut server = Server::new(Auth::Scram);
    let (status, _) = open(&url(Some("md5")), &mut server);
    assert!(
        server.sent.is_empty(),
        "nothing after the startup message: {:?}",
        server.sent
    );
    assert!(!contains(&server.written, PASSWORD.as_bytes()));
    assert_ne!(status.0, Status::OK.0, "the open does not succeed");
}

#[test]
fn a_second_authentication_challenge_is_refused() {
    for code in [3, 5, 10] {
        let mut server = Server::new(Auth::Again(code));
        let (status, _) = open(&url(Some("password,md5,scram-sha-256")), &mut server);
        assert_eq!(
            server.password_messages().len(),
            1,
            "challenge {code}: the first challenge's password message only"
        );
        assert!(
            !server.sent_a(b'P') && !server.sent_a(b'Q'),
            "challenge {code}: no statement: {:?}",
            server.sent
        );
        assert_ne!(status.0, Status::OK.0, "challenge {code}: the open fails");
    }
}

#[test]
fn every_connection_names_itself_busbar_1_6_first() {
    let mut server = Server::new(Auth::Trust);
    let _ = open(&url(None), &mut server);
    assert!(
        contains(&server.written, b"application_name\0busbar-1.6\0"),
        "the default name"
    );
    let mut server = Server::new(Auth::Trust);
    let _ = open(
        &format!("{}&application_name=fleet-a", url(None)),
        &mut server,
    );
    assert!(
        contains(&server.written, b"application_name\0busbar-1.6:fleet-a\0"),
        "the url's name after the prefix"
    );
}
