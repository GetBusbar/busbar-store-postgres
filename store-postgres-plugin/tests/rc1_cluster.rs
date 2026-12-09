// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Live multi-node durability and 1.5.5 migration tests against `BUSBAR_TEST_POSTGRES_URL` over real TCP.
//! Skips locally when unset; fails when `CI` is set.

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

const MAX_STEPS: usize = 100_000;

// In-tree SHA-256/HMAC-SHA-256/PBKDF2 (FIPS 180-4, RFC 2104, RFC 8018) so the lock stays hash-crate-free.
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

mod live {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use busbar_plugin_sdk::ffi::{Ctx, HostFns};
    use busbar_plugin_sdk::host::{alg, Host};
    use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};

    use super::digest;

    const UNAVAILABLE: u32 = 3;

    static DRAWS: AtomicU64 = AtomicU64::new(0);
    static START: OnceLock<Instant> = OnceLock::new();
    // Cache PBKDF2 across reconnects since every op opens a fresh connection.
    static DERIVED: Mutex<Vec<Derived>> = Mutex::new(Vec::new());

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

fn method(slot: usize) -> u8 {
    u8::try_from(slot).expect("a method slot below 56")
}

fn text(answer: &[u8]) -> String {
    String::from_utf8_lossy(answer).into_owned()
}

struct Node {
    inst: Instance<kind::Marker>,
    info: kind::InfoRec,
}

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

type Predicate = ([u8; 16], Vec<u8>, Option<Vec<u8>>);

type ClusterRecord<'a> = ([u8; 16], &'a [u8], &'a [u8], bool);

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

// Loopback CI Postgres only speaks plaintext; refuse to override explicit transport options.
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

// FIPS 180-2, RFC 4231 case 2, and PBKDF2-HMAC-SHA256 standard vectors.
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

// A simple-query client that seeds and inspects the databases the store under test opens.
struct Admin {
    stream: TcpStream,
}

impl Admin {
    fn connect(url: &str) -> Self {
        const FIRST_BARE: &str = "n=,r=busbar-test-admin";
        let (head, _) = url.split_once('?').expect("cluster_url states sslmode");
        let (_, rest) = head.split_once("://").expect("a database URL");
        let (userinfo, place) = rest.rsplit_once('@').expect("a user in the URL");
        let (address, db) = place.split_once('/').expect("a database in the URL");
        let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        let stream = TcpStream::connect(address).expect("the CI postgres service answers");
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .expect("a read timeout");
        let mut admin = Self { stream };
        let mut startup = 196_608_u32.to_be_bytes().to_vec();
        for part in ["user", user, "database", db, ""] {
            startup.extend_from_slice(part.as_bytes());
            startup.push(0);
        }
        admin.write(&startup);
        loop {
            let (tag, body) = admin.message();
            match (tag, body.first_chunk::<4>().map(|c| u32::from_be_bytes(*c))) {
                (b'R', Some(0 | 12)) => {}
                (b'R', Some(3)) => admin.send(b'p', &[password.as_bytes(), b"\0"].concat()),
                (b'R', Some(10)) => {
                    let first = format!("n,,{FIRST_BARE}");
                    let len = u32::try_from(first.len()).expect("small").to_be_bytes();
                    let parts: [&[u8]; 3] = [b"SCRAM-SHA-256\0", &len, first.as_bytes()];
                    admin.send(b'p', &parts.concat());
                }
                (b'R', Some(11)) => {
                    let last = scram_final(password, FIRST_BARE, &text(&body[4..]));
                    admin.send(b'p', last.as_bytes());
                }
                (b'R' | b'E', _) => panic!("the service refused the login: {}", text(&body)),
                (b'Z', _) => return admin,
                _ => {}
            }
        }
    }

    fn write(&mut self, body: &[u8]) {
        let len = u32::try_from(body.len() + 4).expect("a small message");
        self.stream
            .write_all(&[&len.to_be_bytes()[..], body].concat())
            .expect("write to the service");
    }

    fn send(&mut self, tag: u8, body: &[u8]) {
        self.stream.write_all(&[tag]).expect("write to the service");
        self.write(body);
    }

    fn message(&mut self) -> (u8, Vec<u8>) {
        let mut head = [0; 5];
        self.stream.read_exact(&mut head).expect("a message head");
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
        let mut body = vec![0; len as usize - 4];
        self.stream.read_exact(&mut body).expect("a message body");
        (head[0], body)
    }

    // Each row as its columns' text joined by `|`, or the server's error.
    fn query(&mut self, sql: &str) -> Result<Vec<String>, String> {
        self.send(b'Q', &[sql.as_bytes(), b"\0"].concat());
        let mut rows = Vec::new();
        let mut failed = None;
        loop {
            match self.message() {
                (b'D', body) => rows.push(text_row(&body)),
                (b'E', body) => failed = Some(text(&body)),
                (b'Z', _) => return failed.map_or(Ok(rows), Err),
                _ => {}
            }
        }
    }

    fn rows(&mut self, sql: &str) -> Vec<String> {
        self.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"))
    }

    fn close(mut self) {
        self.send(b'X', &[]);
    }
}

// RFC 5802 client-final message.
fn scram_final(password: &str, first_bare: &str, server_first: &str) -> String {
    use busbar_plugin_sdk::codec::{base64_decode, base64_encode};

    let field = |name: &str| {
        let mut parts = server_first.split(',');
        parts
            .find_map(|part| part.strip_prefix(name))
            .expect("a SCRAM attribute")
    };
    let salt = base64_decode(field("s=").as_bytes()).expect("a base64 salt");
    let iterations = field("i=").parse().expect("an iteration count");
    let salted = digest::pbkdf2(password.as_bytes(), &salt, iterations);
    let client_key = digest::hmac(&salted, &[b"Client Key"]);
    let without_proof = format!("c=biws,r={}", field("r="));
    let signed = format!("{first_bare},{server_first},{without_proof}");
    let signature = digest::hmac(&digest::sha256(&[&client_key]), &[signed.as_bytes()]);
    let proof: Vec<u8> = client_key
        .iter()
        .zip(signature)
        .map(|(k, s)| k ^ s)
        .collect();
    format!("{without_proof},p={}", base64_encode(&proof))
}

fn text_row(body: &[u8]) -> String {
    let mut columns = Vec::new();
    let mut left = &body[2..];
    while let Some((len, rest)) = left.split_first_chunk::<4>() {
        // NULL is length -1.
        let len = usize::try_from(i32::from_be_bytes(*len)).unwrap_or(0);
        columns.push(text(&rest[..len]));
        left = &rest[len..];
    }
    columns.join("|")
}

#[test]
fn a_1_5_5_store_migrates_whole_and_a_second_open_writes_nothing() {
    const ROWS: u32 = 501;
    const TABLES: [&str; 9] = [
        "audit_log",
        "busbar_schema",
        "credentials",
        "denylist",
        "keys",
        "store_revision",
        "usage_ledger",
        "usage_metering",
        "usage_windows",
    ];
    const STAMP: &str = "SELECT md5(string_agg(concat(ctid, xmin, xmax), ',' ORDER BY ctid)) FROM";

    let Some(url) = server() else { return };
    let url = cluster_url(url.trim()).expect("invalid BUSBAR_TEST_POSTGRES_URL");
    let db = format!("busbar155_{}", std::process::id());
    let own = {
        let (head, query) = url.split_once('?').expect("cluster_url states sslmode");
        let (base, _) = head.rsplit_once('/').expect("a database in the URL");
        format!("{base}/{db}?{query}")
    };
    let mut service = Admin::connect(&url);
    service.rows(&format!("CREATE DATABASE {db}"));
    let mut seed = Admin::connect(&own);
    seed.rows(include_str!("fixtures/schema-1.5.5.sql"));
    seed.rows(include_str!("fixtures/seed-1.5.5.sql"));
    // The data step refuses a database another session still uses.
    seed.close();

    let settings = format!(r#"{{"url":"{own}"}}"#).into_bytes();
    let mut net = Net::default();
    let migrated = node(&settings, &mut net).info;

    let mut admin = Admin::connect(&own);
    let copied = [
        (kind::R0_SUMMARY, 1),
        (kind::R0_CREDENTIAL, ROWS),
        (kind::R0_REVISION, 1),
        (kind::R0_DENY, ROWS),
        (kind::R0_AUDIT, ROWS),
        (kind::R0_ROW, 4 * ROWS),
        (kind::R0_HEAD, 4),
    ];
    let mut copied = copied.map(|(tag, rows)| (tag, format!("{tag}|{rows}")));
    copied.sort();
    assert_eq!(
        admin.rows(
            "SELECT get_byte(key, 0), count(*) FROM busbar_persistence_v4.records \
             GROUP BY 1 ORDER BY 1"
        ),
        copied.map(|(_, row)| row),
        "every source row, by record tag"
    );
    assert_eq!(
        admin.rows(
            "SELECT count(*) FROM busbar_persistence_v4.records WHERE octet_length(value) > 5000000"
        ),
        ["1"],
        "the wide row is copied whole"
    );
    // Verify migrated cell contents (not just counts) so column swaps cannot pass unnoticed.
    let audit_hex = admin.rows(&format!(
        "SELECT encode(value, 'hex') FROM busbar_persistence_v4.records \
         WHERE get_byte(key, 0) = {} AND position(convert_to('h0', 'UTF8') IN value) > 0 \
         AND position(convert_to('h1', 'UTF8') IN value) > position(convert_to('h0', 'UTF8') IN value)",
        kind::R0_AUDIT
    ));
    assert_eq!(
        audit_hex.len(),
        1,
        "audit_log row 1 must carry prev_hash='h0' before hash='h1'"
    );
    let cred_hex = admin.rows(&format!(
        "SELECT encode(value, 'hex') FROM busbar_persistence_v4.records \
         WHERE get_byte(key, 0) = {} AND position(convert_to('cr_1', 'UTF8') IN key) > 0 \
         AND position(convert_to('vk_1', 'UTF8') IN value) > 0 \
         AND position(convert_to('AK1', 'UTF8') IN value) > position(convert_to('vk_1', 'UTF8') IN value) \
         AND position(convert_to('digest', 'UTF8') IN value) > position(convert_to('AK1', 'UTF8') IN value)",
        kind::R0_CREDENTIAL
    ));
    assert!(
        !cred_hex.is_empty(),
        "credential row cr_1 must preserve column ordering in migrated cells"
    );

    let mut kept = TABLES.map(|t| format!("busbar155_{t}")).to_vec();
    for (table, name) in TABLES.iter().zip(&kept) {
        let rows = match *table {
            "busbar_schema" | "store_revision" => 1,
            _ => ROWS,
        };
        assert_eq!(
            admin.rows(&format!("SELECT count(*) FROM {name}")),
            [rows.to_string()],
            "{name} is kept for rollback"
        );
    }
    kept.push("busbar_schema".to_owned());
    assert_eq!(
        admin.rows(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' \
             ORDER BY tablename COLLATE \"C\""
        ),
        kept
    );
    let refused = admin.query("INSERT INTO busbar_schema (version) VALUES (6)");
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("busbar_migrated_to_1_6")),
        "1.5.5 cannot open what 1.6 migrated: {refused:?}"
    );

    let mut stamps = || {
        ["records", "metadata", "slots"]
            .map(|t| admin.rows(&format!("{STAMP} busbar_persistence_v4.{t}")))
    };
    let before = stamps();
    let again = node(&settings, &mut net).info;
    assert!(same_facts(&again, &migrated), "the same dataset");
    assert_eq!(stamps(), before, "a second open writes nothing");

    admin.close();
    service.rows(&format!("DROP DATABASE {db} WITH (FORCE)"));
    service.close();
}
