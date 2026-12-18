// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLG-WEB-postgres (forge.example plugins, Postgres): "Shared, durable, multi-node." Live against the CI PostgreSQL
//! service (`BUSBAR_TEST_POSTGRES_URL`, which the `ci-postgres` job exports): each node is its own instance of the
//! store's linked image, opened and called through its real entries (`open`, `info`, `read`, `commit`) as core drives
//! them, every NEED step the store makes (OPEN, WRITE, READ, CLOSE) answered over a real TCP connection to that one
//! server. The host's crypto (SCRAM-SHA-256 sign-in and the commit fingerprint) is SHA-256, HMAC-SHA-256 and
//! PBKDF2-HMAC-SHA256 written out below and checked against their published vectors: the crypto seam keeps every
//! hash crate out of this repository's lock (`crypto_seam.rs`).
//!
//! Two nodes open the same database and the same dataset; each reads what the other committed. A node that read a
//! shared counter and then lost the race to the other node's write loses its conditional update
//! (CONDITION_CONFLICT) and both nodes read the winner's value. Once both nodes are gone, a node opened later on the
//! same database opens the same dataset and reads every record.
//!
//! The url gets `sslmode=disable`: the service the job starts serves plain TCP on loopback (TLS against the same
//! service is the conformance leg's, testing/conformance/cases.toml). With the url unset the case skips locally and
//! fails when `CI` is set.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use busbar_plugin_sdk::ffi::host::{ChainBufs, Instance, OpenAnswer, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::driver::{decode_need, Need};
use busbar_plugin_sdk::host_side::watch::{ENTRY_OPEN, ENTRY_RESUME};
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer as _};
use busbar_plugin_sdk::store as kind;
use busbar_plugin_sdk::types::Status;
use common::{cross, need_res};

mod common;

/// The most NEED steps one entry may take before the case calls it stuck.
const MAX_STEPS: usize = 100_000;

/// SHA-256, HMAC-SHA-256 and PBKDF2-HMAC-SHA256 (FIPS 180-4, RFC 2104, RFC 8018), for the live host below.
mod digest {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    /// SHA-256 of `parts`, in order.
    pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
        let mut msg = parts.concat();
        let bits = (msg.len() as u64).wrapping_mul(8);
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bits.to_be_bytes());
        let mut h: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        for block in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (word, bytes) in w.iter_mut().zip(block.as_chunks::<4>().0) {
                *word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for (k, word) in K.iter().zip(w.iter()) {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(*k)
                    .wrapping_add(*word);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (slot, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *slot = slot.wrapping_add(v);
            }
        }
        let mut out = [0u8; 32];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// HMAC-SHA-256 with `key` over `parts`, in order.
    pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            block[..32].copy_from_slice(&sha256(&[key]));
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let ipad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
        let mut inner_parts: Vec<&[u8]> = vec![&ipad];
        inner_parts.extend_from_slice(parts);
        let inner = sha256(&inner_parts);
        sha256(&[&opad, &inner])
    }

    /// PBKDF2-HMAC-SHA256's first 32-byte block (the length SCRAM-SHA-256 derives).
    pub(super) fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
        let mut u = hmac(password, &[salt, &1u32.to_be_bytes()]);
        let mut out = u;
        for _ in 1..iterations {
            u = hmac(password, &[&u]);
            for (o, x) in out.iter_mut().zip(u) {
                *o ^= x;
            }
        }
        out
    }
}

/// The live host: the wall clock, a monotonic clock, random bytes, and the digests above for every digest, MAC and
/// key derivation the store asks for (any other algorithm is UNAVAILABLE).
mod live {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use busbar_plugin_sdk::ffi::{Ctx, HostFns};
    use busbar_plugin_sdk::host::{alg, Host};
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};

    use super::digest;

    /// `crypto_status::UNAVAILABLE`: the backend has no such algorithm.
    const UNAVAILABLE: u32 = 3;

    static DRAWS: AtomicU64 = AtomicU64::new(0);
    static START: OnceLock<Instant> = OnceLock::new();
    /// Derived SCRAM keys by (password, salt, iterations): every op's connection signs in again.
    static DERIVED: Mutex<Vec<Derived>> = Mutex::new(Vec::new());

    /// One derived key: (password, salt, iterations) and the key.
    type Derived = ((Vec<u8>, Vec<u8>, u64), [u8; 32]);

    fn wall_ns() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    pub(super) fn mono_ns() -> u64 {
        let start = START.get_or_init(Instant::now);
        u64::try_from(start.elapsed().as_nanos())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    fn pbkdf2(r: &Req<'_>) -> Result<[u8; 32], u32> {
        let iterations = u32::try_from(r.param).map_err(|_| UNAVAILABLE)?;
        let id = (r.key.to_vec(), r.data.to_vec(), r.param);
        let mut kept = DERIVED.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, key)) = kept.iter().find(|(k, _)| *k == id) {
            return Ok(*key);
        }
        let key = digest::pbkdf2(r.key, r.data, iterations);
        kept.push((id, key));
        Ok(key)
    }

    pub struct Live;

    impl HostCrypto for Live {
        fn crypto(r: &Req<'_>) -> CryptoOut {
            let answer = match r.alg {
                alg::SHA256 => Ok(digest::sha256(&[r.data])),
                alg::HMAC_SHA256 => Ok(digest::hmac(r.key, &[r.data])),
                alg::PBKDF2_HMAC_SHA256 => pbkdf2(r),
                _ => Err(UNAVAILABLE),
            };
            CryptoOut::written(32, |out| {
                out.copy_from_slice(&answer?);
                Ok(())
            })
        }
        fn random(out: &mut [u8]) -> Result<(), u32> {
            for chunk in out.chunks_mut(8) {
                let draw = DRAWS.fetch_add(1, Ordering::Relaxed);
                let mut z = wall_ns() ^ draw.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^= z >> 31;
                chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
            }
            Ok(())
        }
        fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
            Ok(digest::hmac(key, parts))
        }
        fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
            Err(UNAVAILABLE)
        }
    }

    extern "C" fn now(_: Ctx<'_>) -> u64 {
        wall_ns()
    }

    extern "C" fn mono(_: Ctx<'_>) -> u64 {
        mono_ns()
    }

    const BASE: Host = host::<Live>();

    pub static HOST: Host = Host::new(
        0,
        HostFns {
            now: Some(now),
            mono: Some(mono),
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

/// Core's connection NEEDs over real TCP: OPEN dials the destination the store names (a fresh connection, never a
/// pooled one: each gets its own pooled-connection id), WRITE writes it whole, READ answers at least one byte the
/// server sent (or EOF), CLOSE drops the connection.
#[derive(Default)]
struct Net {
    conns: HashMap<u64, TcpStream>,
    next: u64,
}

impl Net {
    fn conn(&mut self, id: u64) -> &mut TcpStream {
        self.conns
            .get_mut(&id)
            .unwrap_or_else(|| panic!("the store used connection {id}, which is not open"))
    }

    /// Core's results for one NEED answer: one NEED_RES per NEED record, in order.
    fn answer(&mut self, need: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for rec in Records::new(need).map(|rec| rec.expect("a framed NEED answer")) {
            if rec.tag != tag::NEED {
                continue;
            }
            let op = u32::from_ne_bytes(*rec.body.first_chunk::<4>().expect("a NeedRec op"));
            match decode_need(rec.body).expect("a well-formed NEED") {
                Need::Open(open) => {
                    let stream = TcpStream::connect(open.dest).unwrap_or_else(|e| {
                        panic!("the CI postgres service at {} answers: {e}", open.dest)
                    });
                    stream
                        .set_read_timeout(Some(Duration::from_secs(120)))
                        .expect("a read timeout");
                    stream.set_nodelay(true).expect("no delay");
                    self.next += 1;
                    let id = self.next;
                    self.conns.insert(id, stream);
                    need_res(&mut out, op, id, 0, &[], &id.to_le_bytes());
                }
                Need::Write { conn, bytes } => {
                    self.conn(conn.0)
                        .write_all(bytes)
                        .unwrap_or_else(|e| panic!("write to the service: {e}"));
                    need_res(&mut out, op, bytes.len() as u64, 0, &[], &[]);
                }
                Need::Read { conn, max } => {
                    let mut buf = vec![0; usize::try_from(max).unwrap_or(65_536).max(1)];
                    let n = self
                        .conn(conn.0)
                        .read(&mut buf)
                        .unwrap_or_else(|e| panic!("read from the service: {e}"));
                    if n == 0 {
                        need_res(&mut out, op, 0, 1, &[], &[]);
                    } else {
                        need_res(&mut out, op, n as u64, 0, &buf[..n], &[]);
                    }
                }
                Need::Close { conn, .. } => {
                    self.conns.remove(&conn.0);
                    need_res(&mut out, op, 0, 0, &[], &[]);
                }
                _ => panic!("the store asked for a NEED this host does not serve (op {op})"),
            }
        }
        out
    }
}

/// A method's entry index (its slot), as core's guard records it.
fn method(slot: usize) -> u8 {
    u8::try_from(slot).expect("a method slot below 56")
}

fn text(answer: &[u8]) -> String {
    String::from_utf8_lossy(answer).into_owned()
}

/// One node: its own store instance and the facts its `info` answered.
struct Node {
    inst: Instance<kind::Marker>,
    info: kind::InfoRec,
}

/// A node starts: the store's `open` with `settings`, every NEED step served over `net`, then `info`.
fn node(settings: &[u8], net: &mut Net) -> Node {
    let h: &'static Host = &live::HOST;
    let image = Admitted::linked(&busbar_store_postgres::PLUGIN).expect("a linked image");
    let mut chain = None;
    let mut inst = None;
    let (mut status, mut answer) = cross(ENTRY_OPEN, |lease| {
        match image.open::<kind::Marker>(h, settings.to_vec(), 0, lease) {
            OpenAnswer::Done(status, opened) => {
                inst = opened;
                status
            }
            OpenAnswer::Chain(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for _ in 0..MAX_STEPS {
        let Some(c) = chain.as_mut() else { break };
        let results = net.answer(&answer);
        let mut done = false;
        (status, answer) = cross(ENTRY_RESUME, |lease| match c.resume(results, lease) {
            Resumed::Need => Status::NEED,
            Resumed::Done(status, opened) => {
                done = true;
                inst = opened;
                status
            }
        });
        if done {
            chain = None;
        }
    }
    assert!(chain.is_none(), "the open finished");
    assert_eq!(
        status.0,
        Status::OK.0,
        "the node opens on the CI postgres service: {}",
        text(&answer)
    );
    let inst = inst.expect("an OK open names its instance");
    let (status, answer) = cross(method(kind::slot::info), |lease| {
        kind::pack::info(live::mono_ns(), |call| {
            inst.call(kind::slot::info, call, lease)
        })
    });
    assert_eq!(status.0, Status::OK.0, "info answers: {}", text(&answer));
    let record = Records::new(&answer)
        .next_rec()
        .expect("one INFO record")
        .expect("a framed INFO record");
    assert_eq!(record.tag, kind::tag::INFO);
    let info = record.pod::<kind::InfoRec>().expect("an InfoRec");
    Node { inst, info }
}

#[derive(Clone, Copy)]
enum Op {
    Read,
    Commit,
}

impl Node {
    /// One async method of this node on `request`, every NEED step served over `net`: its final answer.
    fn call(&self, net: &mut Net, op: Op, request: &[u8]) -> Vec<u8> {
        let slot = match op {
            Op::Read => kind::slot::read,
            Op::Commit => kind::slot::commit,
        };
        let mut chain = None;
        let (mut status, mut answer) = cross(method(slot), |lease| {
            let mut bufs = ChainBufs::new();
            let at = bufs.push(request.to_vec());
            let mono = live::mono_ns();
            let started = self.inst.start(
                slot,
                bufs,
                |b, crossing| match op {
                    Op::Read => kind::pack::read(mono, b.get(at), crossing),
                    Op::Commit => kind::pack::commit(mono, b.get(at), crossing),
                },
                lease,
            );
            match started {
                Started::Done(status) => status,
                Started::Need(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for _ in 0..MAX_STEPS {
            let Some(c) = chain.as_mut() else { break };
            let results = net.answer(&answer);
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
        assert!(chain.is_none(), "the call finished");
        assert_eq!(
            status.0,
            Status::OK.0,
            "the call answers: {}",
            text(&answer)
        );
        answer
    }

    /// The value this node reads at (`namespace`, `key`), or `None`.
    fn read(&self, net: &mut Net, namespace: [u8; 16], key: &[u8]) -> Option<Vec<u8>> {
        self.read_many(net, &[(namespace, key)])
            .pop()
            .expect("one VALUE")
    }

    fn read_many(&self, net: &mut Net, addresses: &[([u8; 16], &[u8])]) -> Vec<Option<Vec<u8>>> {
        let mut request = Reply::new();
        request
            .put_pod(
                kind::tag::READ_HEAD,
                &kind::ReadHead {
                    dataset: self.info.dataset,
                    guard: UNGUARDED,
                },
            )
            .expect("a read head");
        for &(namespace, key) in addresses {
            request
                .put_pod_tail(kind::tag::ADDRESS, &kind::AddressRec { namespace }, key)
                .expect("an address");
        }
        let answer = self.call(net, Op::Read, request.as_bytes());
        let mut records = Records::new(&answer);
        let record = records.next_rec().expect("READ_DONE").expect("framed");
        assert_eq!(record.tag, kind::tag::READ_DONE);
        let done = record.pod::<kind::ReadDone>().expect("a ReadDone");
        assert_eq!(done.code, kind::READ_VALUES, "the read answers values");
        let values: Vec<_> = records
            .map(|record| {
                let record = record.expect("framed");
                assert_eq!(record.tag, kind::tag::VALUE);
                let (value, bytes) = record.pod_tail::<kind::ValueRec>().expect("a ValueRec");
                (value.found == 1).then(|| bytes.to_vec())
            })
            .collect();
        assert_eq!(values.len(), addresses.len());
        values
    }

    /// This node commits `cand`: the COMMITTED code.
    fn commit(&self, net: &mut Net, cand: &Cand) -> u32 {
        let request = cand.encode(self.info.dataset);
        let answer = self.call(net, Op::Commit, request.as_bytes());
        let record = Records::new(&answer)
            .next_rec()
            .expect("one COMMITTED record")
            .expect("framed");
        assert_eq!(record.tag, kind::tag::COMMITTED);
        record.pod::<kind::Committed>().expect("a Committed").code
    }
}

const UNGUARDED: kind::TimeGuard = kind::TimeGuard {
    flags: 0,
    _r: 0,
    not_before: 0,
    before: 0,
};

/// One expected-value predicate on `(namespace, key, expected_value_or_absent)`.
type Predicate = ([u8; 16], Vec<u8>, Option<Vec<u8>>);

/// One cluster write case: `(namespace, key, value, write_on_node_a)`.
type ClusterRecord<'a> = ([u8; 16], &'a [u8], &'a [u8], bool);

/// A commit candidate: one writer's `seq`-th on slot 0, with its predicates (an expected value, or absent) and puts.
struct Cand {
    writer: [u8; 16],
    seq: u64,
    predicates: Vec<Predicate>,
    puts: Vec<([u8; 16], Vec<u8>, Vec<u8>)>,
}

impl Cand {
    fn new(writer: [u8; 16], seq: u64) -> Self {
        Cand {
            writer,
            seq,
            predicates: Vec::new(),
            puts: Vec::new(),
        }
    }

    fn put(mut self, namespace: [u8; 16], key: &[u8], value: &[u8]) -> Self {
        self.puts.push((namespace, key.to_vec(), value.to_vec()));
        self
    }

    fn when(mut self, namespace: [u8; 16], key: &[u8], expected: Option<&[u8]>) -> Self {
        self.predicates
            .push((namespace, key.to_vec(), expected.map(<[u8]>::to_vec)));
        self
    }

    /// CAND_HEAD, PREDICATE*, MUTATION*, RESULT.
    fn encode(&self, dataset: [u8; 16]) -> Reply {
        let mut operation = [0u8; 16];
        operation[..8].copy_from_slice(&self.seq.to_be_bytes());
        let mut r = Reply::new();
        r.put_pod(
            kind::tag::CAND_HEAD,
            &kind::CandHead {
                id: kind::AttemptId {
                    dataset,
                    writer: self.writer,
                    operation,
                    writer_epoch: 1,
                    execution_epoch: 1,
                },
                codec: kind::CODEC_VERSION,
                slot: 0,
                seq: self.seq,
                guard: UNGUARDED,
            },
        )
        .expect("a candidate head");
        for (namespace, key, expected) in &self.predicates {
            let head = kind::PredicateRec {
                namespace: *namespace,
                tag: if expected.is_some() {
                    kind::PREDICATE_EXACT
                } else {
                    kind::PREDICATE_ABSENT
                },
                key_len: u32::try_from(key.len()).expect("a short key"),
            };
            let tail = [key.as_slice(), expected.as_deref().unwrap_or_default()].concat();
            r.put_pod_tail(kind::tag::PREDICATE, &head, &tail)
                .expect("a predicate");
        }
        for (namespace, key, value) in &self.puts {
            let head = kind::MutationRec {
                namespace: *namespace,
                tag: kind::MUTATION_PUT,
                key_len: u32::try_from(key.len()).expect("a short key"),
                exact_length: 0,
            };
            r.put_pod_tail(
                kind::tag::MUTATION,
                &head,
                &[key.as_slice(), value].concat(),
            )
            .expect("a mutation");
        }
        r.put(kind::tag::RESULT, b"result").expect("a result");
        r
    }
}

/// The loopback service only speaks plaintext. Never override an explicit transport choice.
fn cluster_url(url: &str) -> Result<String, &'static str> {
    use busbar_plugin_sdk::codec::percent_decode;

    let mut disabled = false;
    if let Some((_, query)) = url.split_once('?') {
        for pair in query.split('&').filter(|s| !s.is_empty()) {
            let (key, value) = pair.split_once('=').ok_or("invalid cluster URL option")?;
            if percent_decode(key.as_bytes(), false).as_deref() == Some(b"sslmode") {
                if disabled {
                    return Err("BUSBAR_TEST_POSTGRES_URL specifies sslmode more than once");
                }
                if percent_decode(value.as_bytes(), false).as_deref() != Some(b"disable") {
                    return Err("the plaintext cluster test requires sslmode=disable");
                }
                disabled = true;
            }
        }
    }
    if disabled {
        return Ok(url.to_owned());
    }
    let separator = if !url.contains('?') {
        "?"
    } else if url.ends_with(['?', '&']) {
        ""
    } else {
        "&"
    };
    Ok(format!("{url}{separator}sslmode=disable"))
}

#[test]
fn cluster_url_respects_existing_transport_options() {
    for (input, expected) in [
        ("", "?sslmode=disable"),
        ("?user=u", "?user=u&sslmode=disable"),
        ("?sslmode=disable&user=u", "?sslmode=disable&user=u"),
        ("?ssl%6dode=dis%61ble", "?ssl%6dode=dis%61ble"),
    ] {
        assert_eq!(
            cluster_url(&format!("postgres://db/d{input}")).unwrap(),
            format!("postgres://db/d{expected}")
        );
    }
    assert!(cluster_url("postgres://db/d?sslmode=require").is_err());
    assert!(cluster_url("postgres://db/d?sslmode=disable&sslmode=disable").is_err());
}

/// The CI service's URL, or `None` locally (CI must provide it: the case never skips there).
fn server() -> Option<String> {
    match std::env::var("BUSBAR_TEST_POSTGRES_URL") {
        Ok(url) if !url.trim().is_empty() => Some(url),
        _ => {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI must provide BUSBAR_TEST_POSTGRES_URL (the ci-postgres service) for the multi-node witness"
            );
            eprintln!("multi-node witness skipped: BUSBAR_TEST_POSTGRES_URL is unset");
            None
        }
    }
}

/// A namespace no earlier run wrote: `label` and this run's nonce.
fn namespace(label: &[u8; 8], nonce: u64) -> [u8; 16] {
    let mut ns = [0u8; 16];
    ns[..8].copy_from_slice(label);
    ns[8..].copy_from_slice(&nonce.to_be_bytes());
    ns
}

fn writer(mark: u8, nonce: u64) -> [u8; 16] {
    let mut w = [mark; 16];
    w[8..].copy_from_slice(&nonce.to_be_bytes());
    w
}

fn same_facts(a: &kind::InfoRec, b: &kind::InfoRec) -> bool {
    (
        a.dataset,
        a.atomic_domain,
        a.clock_authority,
        a.physical_version,
        a.durability,
    ) == (
        b.dataset,
        b.atomic_domain,
        b.clock_authority,
        b.physical_version,
        b.durability,
    )
}

/// The host's digests are the published ones: SHA-256 (FIPS 180-2 "abc"), HMAC-SHA-256 (RFC 4231 case 2) and
/// PBKDF2-HMAC-SHA256 (P = "password", S = "salt", c = 1 and 2, the widely published vectors; openssl kdf agrees).
#[test]
fn the_live_hosts_digests_are_the_published_vectors() {
    let hex = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(digest::sha256(&[b"abc"])),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(digest::sha256(&[b"a", b"bc"])),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "parts digest as one message"
    );
    assert_eq!(
        hex(digest::sha256(&[
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        ])),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        hex(digest::hmac(b"Jefe", &[b"what do ya want for nothing?"])),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        hex(digest::pbkdf2(b"password", b"salt", 1)),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    assert_eq!(
        hex(digest::pbkdf2(b"password", b"salt", 2)),
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );
}

/// PLG-WEB-postgres: "Shared, durable, multi-node." Two nodes on one Postgres database share one dataset and each
/// reads what the other committed; a stale node loses its conditional update to the other node's write; a node opened
/// after both closed reads every record.
#[test]
fn promise_postgres_store_is_shared_durable_and_multi_node() {
    let Some(url) = server() else { return };
    let url = cluster_url(url.trim()).expect("invalid BUSBAR_TEST_POSTGRES_URL");
    let settings = format!(r#"{{"url":"{url}"}}"#).into_bytes();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
        ^ u64::from(std::process::id()).rotate_left(40);
    let keys = namespace(b"rc1.keys", nonce);
    let usage = namespace(b"rc1.uses", nonce);
    let audit = namespace(b"rc1.audt", nonce);
    let (writer_a, writer_b) = (writer(0xa1, nonce), writer(0xb2, nonce));
    let started = Instant::now();
    let mut net = Net::default();

    // Two nodes: two store instances, each with its own connections, opened on one database.
    let a = node(&settings, &mut net);
    let b = node(&settings, &mut net);
    assert!(
        same_facts(&a.info, &b.info),
        "two nodes on one database open one dataset"
    );
    assert_eq!(
        a.info.durability,
        kind::DUR_LOCAL,
        "the store states its commits durable on the server's storage"
    );

    // Each node reads what the other committed.
    let records: [ClusterRecord<'_>; 3] = [
        (keys, b"vk_rc1_cluster", b"a virtual key record", true),
        (
            usage,
            b"usage/vk_rc1_cluster/2026-12",
            b"a usage record",
            false,
        ),
        (audit, b"audit/0001", b"an audit record", true),
    ];
    let (mut seq_a, mut seq_b) = (0, 0);
    for (ns, key, value, on_a) in records {
        assert_eq!(a.read(&mut net, ns, key), None, "nothing there yet");
        assert_eq!(b.read(&mut net, ns, key), None, "nothing there yet");
        let code = if on_a {
            seq_a += 1;
            a.commit(&mut net, &Cand::new(writer_a, seq_a).put(ns, key, value))
        } else {
            seq_b += 1;
            b.commit(&mut net, &Cand::new(writer_b, seq_b).put(ns, key, value))
        };
        assert_eq!(code, kind::COMMIT_APPLIED, "the commit applied");
        assert_eq!(
            b.read(&mut net, ns, key).as_deref(),
            Some(value),
            "node b reads it"
        );
        assert_eq!(
            a.read(&mut net, ns, key).as_deref(),
            Some(value),
            "node a reads it"
        );
    }

    // Cross a lookup group boundary with duplicates, a missing key and multiple namespaces.
    let mut addresses = vec![(keys, records[0].1); 127];
    addresses.extend([
        (usage, b"missing".as_slice()),
        (audit, records[2].1),
        (keys, records[0].1),
    ]);
    let values = b.read_many(&mut net, &addresses);
    assert!(values[..127]
        .iter()
        .all(|v| v.as_deref() == Some(records[0].2)));
    assert_eq!(values[127], None);
    assert_eq!(values[128].as_deref(), Some(records[2].2));
    assert_eq!(values[129], values[0]);

    // A stale node loses its conditional update. Node a seeds a shared counter at 7; both nodes read 7.
    let counter: &[u8] = b"usage/vk_rc1_cluster/counter";
    let (seven, eight, nine): (&[u8], &[u8], &[u8]) = (b"7", b"8", b"9");
    seq_a += 1;
    assert_eq!(
        a.commit(
            &mut net,
            &Cand::new(writer_a, seq_a)
                .when(usage, counter, None)
                .put(usage, counter, seven)
        ),
        kind::COMMIT_APPLIED,
        "node a seeds the counter"
    );
    assert_eq!(a.read(&mut net, usage, counter).as_deref(), Some(seven));
    assert_eq!(b.read(&mut net, usage, counter).as_deref(), Some(seven));
    // Node b moves it from 7 to 8.
    seq_b += 1;
    assert_eq!(
        b.commit(
            &mut net,
            &Cand::new(writer_b, seq_b)
                .when(usage, counter, Some(seven))
                .put(usage, counter, eight)
        ),
        kind::COMMIT_APPLIED,
        "node b's update on 7 applies"
    );
    // Node a, still holding 7, tries 7 to 9: it lost the race to node b's write.
    seq_a += 1;
    assert_eq!(
        a.commit(
            &mut net,
            &Cand::new(writer_a, seq_a)
                .when(usage, counter, Some(seven))
                .put(usage, counter, nine)
        ),
        kind::COMMIT_CONDITION_CONFLICT,
        "the stale node's conditional update loses"
    );
    assert_eq!(
        a.read(&mut net, usage, counter).as_deref(),
        Some(eight),
        "node a reads the winner's value"
    );
    assert_eq!(
        b.read(&mut net, usage, counter).as_deref(),
        Some(eight),
        "node b reads the winner's value"
    );

    // Durable: both nodes go away; a node that starts after them (a restart, or a new member) opens the same dataset
    // on the same database and reads every record.
    let facts = a.info;
    drop(a);
    drop(b);
    let c = node(&settings, &mut net);
    assert!(
        same_facts(&c.info, &facts),
        "a later node opens the same dataset"
    );
    for (ns, key, value, _) in records {
        assert_eq!(
            c.read(&mut net, ns, key).as_deref(),
            Some(value),
            "a later node reads every record"
        );
    }
    assert_eq!(
        c.read(&mut net, usage, counter).as_deref(),
        Some(eight),
        "a later node reads the counter the winning node wrote"
    );
    drop(c);
    eprintln!(
        "multi-node witness: {} connections over {:?}",
        net.next,
        started.elapsed()
    );
}
