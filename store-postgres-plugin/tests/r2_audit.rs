// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Round 2 audit regression tests driven through the real linked Postgres store image over an
//! in-process Postgres v3 wire server behind core's connection Needs:
//! 1. READ enforces its 16 MiB byte budget while streaming pipelined rows rather than after
//!    buffering every batch, stopping further batches and leaving the connection settled.
//! 2. 1.5.5 migration refuses an oversized `denylist.reason` row that cannot fit a one-row scan
//!    page with continuation space and rolls back without writing IMPORT rows or publishing a
//!    native marker.

use std::collections::HashMap;

use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::ffi::host::{ChainBufs, Instance, OpenAnswer, OutLease, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::driver::{decode_need, Need};
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::watch::{ENTRY_OPEN, ENTRY_RESUME};
use busbar_plugin_sdk::need::need_status;
use busbar_plugin_sdk::records::{tag, FailRec, Records, Reply, Writer};
use busbar_plugin_sdk::store as kind;
use busbar_plugin_sdk::types::Status;

const MAX_OUT: usize = 16 << 20;
const SLOT: u32 = 1;
const MAX_STEPS: usize = 16_384;

const DATASET: [u8; 16] = [1; 16];
const ATOMIC_DOMAIN: [u8; 16] = [2; 16];
const AUTHORITY: [u8; 16] = [3; 16];
const NS: [u8; 16] = [9; 16];
const NOW_SECS: i64 = 1_767_225_600;

const OID_BOOL: i32 = 16;
const OID_BYTEA: i32 = 17;
const OID_INT8: i32 = 20;
const OID_INT4: i32 = 23;
const OID_TEXT: i32 = 25;
const OID_BYTEA_ARRAY: i32 = 1001;

const RELATIONS: [(&str, &str); 9] = [
    (
        "audit_log",
        "seq ts action resource outcome principal prev_hash hash",
    ),
    ("busbar_schema", "version"),
    (
        "credentials",
        "id key_id kind slot public_id secret secret_form created_at updated_at expires_at revoked_at revoke_reason revision",
    ),
    ("denylist", "sub reason created_at"),
    (
        "keys",
        "id generation_hash name allowed_pools enabled created_at key_group labels expires_at deleted_at revision",
    ),
    ("store_revision", "only_row revision"),
    (
        "usage_ledger",
        "bucket_id window_start model tokens_input tokens_output tokens_cache_read tokens_cache_write",
    ),
    (
        "usage_metering",
        "key_id bucket model provider tokens_input tokens_output tokens_cache_read tokens_cache_write requests billable_requests key_group_at_use pricing_version",
    ),
    (
        "usage_windows",
        "bucket_id window_start requests billable_requests",
    ),
];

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

    fn mix(alg: u32, key: &[u8], data: &[u8], out: &mut [u8]) {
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

fn facts_bytes() -> [u8; 64] {
    let mut b = [0u8; 64];
    b[..8].copy_from_slice(&[b'B', b'S', b'P', b'4', 1, 0, 0, 0]);
    b[8..24].copy_from_slice(&DATASET);
    b[24..40].copy_from_slice(&ATOMIC_DOMAIN);
    b[40..56].copy_from_slice(&AUTHORITY);
    b[56..60].copy_from_slice(&4u32.to_le_bytes());
    b[60] = 1;
    b
}

fn pg_msg(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    let len = u32::try_from(body.len() + 4).expect("message fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
}

fn error_response(out: &mut Vec<u8>, code: &str, text: &str) {
    let mut body = Vec::new();
    for (field, val) in [(b'S', "ERROR"), (b'V', "ERROR"), (b'C', code), (b'M', text)] {
        body.push(field);
        body.extend_from_slice(val.as_bytes());
        body.push(0);
    }
    body.push(0);
    pg_msg(out, b'E', &body);
}

fn param_desc(out: &mut Vec<u8>, oids: &[i32]) {
    let mut body = Vec::new();
    body.extend_from_slice(&(oids.len() as i16).to_be_bytes());
    for oid in oids {
        body.extend_from_slice(&oid.to_be_bytes());
    }
    pg_msg(out, b't', &body);
}

fn row_desc(out: &mut Vec<u8>, cols: &[(&str, i32)]) {
    let mut body = Vec::new();
    body.extend_from_slice(&(cols.len() as i16).to_be_bytes());
    for (name, oid) in cols {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(&0i32.to_be_bytes());
        body.extend_from_slice(&0i16.to_be_bytes());
        body.extend_from_slice(&oid.to_be_bytes());
        body.extend_from_slice(&(-1i16).to_be_bytes());
        body.extend_from_slice(&(-1i32).to_be_bytes());
        body.extend_from_slice(&1i16.to_be_bytes());
    }
    pg_msg(out, b'T', &body);
}

fn data_row(out: &mut Vec<u8>, fields: &[Option<&[u8]>]) {
    let mut body = Vec::new();
    body.extend_from_slice(&(fields.len() as i16).to_be_bytes());
    for f in fields {
        match f {
            None => body.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(bytes) => {
                body.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
                body.extend_from_slice(bytes);
            }
        }
    }
    pg_msg(out, b'D', &body);
}

fn cmd_complete(out: &mut Vec<u8>, tag: &str) {
    let mut body = tag.as_bytes().to_vec();
    body.push(0);
    pg_msg(out, b'C', &body);
}

fn ready(out: &mut Vec<u8>, in_tx: bool) {
    pg_msg(out, b'Z', &[if in_tx { b'T' } else { b'I' }]);
}

fn need_res(out: &mut Vec<u8>, op: u32, a: u64, b: u64, data0: &[u8], data1: &[u8]) {
    let len = u32::try_from(40 + data0.len() + data1.len()).expect("small result");
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&op.to_ne_bytes());
    out.extend_from_slice(&need_status::OK.to_ne_bytes());
    out.extend_from_slice(&a.to_ne_bytes());
    out.extend_from_slice(&b.to_ne_bytes());
    out.extend_from_slice(&u32::try_from(data0.len()).unwrap().to_ne_bytes());
    out.extend_from_slice(&u32::try_from(data1.len()).unwrap().to_ne_bytes());
    out.extend_from_slice(&0_u64.to_ne_bytes());
    out.extend_from_slice(data0);
    out.extend_from_slice(data1);
    out.resize(out.len().next_multiple_of(8), 0);
}

type SqlDesc = (Vec<i32>, Option<Vec<(&'static str, i32)>>);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Native,
    MigrateOversizedDenylist,
}

struct MockPg {
    mode: Mode,
    next_conn: u64,
    inbox: Vec<u8>,
    pending: Vec<u8>,
    started: bool,
    in_tx: bool,
    prepared: HashMap<String, String>,
    bound_stmt: String,
    read_keys: Vec<Vec<u8>>,
    value_size: usize,
    get_executes: usize,
    denylist_reason: String,
    saw_rollback: bool,
    saw_commit: bool,
    saw_record_insert: bool,
    saw_alter: bool,
    last_close_reusable: Option<bool>,
}

impl MockPg {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            next_conn: 0,
            inbox: Vec::new(),
            pending: Vec::new(),
            started: false,
            in_tx: false,
            prepared: HashMap::new(),
            bound_stmt: String::new(),
            read_keys: Vec::new(),
            value_size: 1 << 20,
            get_executes: 0,
            denylist_reason: String::new(),
            saw_rollback: false,
            saw_commit: false,
            saw_record_insert: false,
            saw_alter: false,
            last_close_reusable: None,
        }
    }

    fn reset_op_counters(&mut self) {
        self.get_executes = 0;
        self.saw_rollback = false;
        self.saw_commit = false;
        self.saw_record_insert = false;
        self.saw_alter = false;
        self.last_close_reusable = None;
    }

    fn on_write(&mut self, bytes: &[u8]) {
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
                pg_msg(&mut self.pending, b'R', &0i32.to_be_bytes());
                ready(&mut self.pending, false);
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
                self.on_message(tag, &body);
            }
        }
    }

    fn cstr(bytes: &[u8]) -> (&str, &[u8]) {
        let nul = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        let s = std::str::from_utf8(&bytes[..nul]).unwrap();
        let rest = bytes.get(nul + 1..).unwrap_or(&[]);
        (s, rest)
    }

    fn describe_sql(sql: &str) -> SqlDesc {
        if sql.contains("SELECT facts, source_schema") {
            (
                vec![],
                Some(vec![
                    ("facts", OID_BYTEA),
                    ("source_schema", OID_TEXT),
                    ("current_schema", OID_TEXT),
                    ("current_database", OID_TEXT),
                ]),
            )
        } else if sql.contains("SELECT current_schema()::text, current_database()::text") {
            (
                vec![],
                Some(vec![
                    ("current_schema", OID_TEXT),
                    ("current_database", OID_TEXT),
                ]),
            )
        } else if sql.contains("SELECT n.nspname::text, c.relname::text") {
            (
                vec![OID_TEXT],
                Some(vec![("nspname", OID_TEXT), ("relname", OID_TEXT)]),
            )
        } else if sql.contains("SELECT max(version)") {
            (vec![], Some(vec![("max", OID_INT8)]))
        } else if sql.contains("c.relname::text || '.' || a.attname::text") {
            (vec![OID_TEXT], Some(vec![("col", OID_TEXT)]))
        } else if sql.contains("pg_stat_activity") {
            (
                vec![],
                Some(vec![
                    ("pid", OID_INT4),
                    ("usename", OID_TEXT),
                    ("application_name", OID_TEXT),
                    ("host", OID_TEXT),
                    ("backend_start", OID_TEXT),
                ]),
            )
        } else if sql.contains("secret_form = 'recoverable'") {
            (vec![], Some(vec![("count", OID_INT8)]))
        } else if sql.contains("coalesce(k.position, 0)::int8") {
            (
                vec![OID_TEXT, OID_TEXT],
                Some(vec![
                    ("attname", OID_TEXT),
                    ("typname", OID_TEXT),
                    ("position", OID_INT8),
                ]),
            )
        } else if sql.contains("uuid_send(gen_random_uuid())") {
            (
                vec![],
                Some(vec![("a", OID_BYTEA), ("b", OID_BYTEA), ("c", OID_BYTEA)]),
            )
        } else if sql.starts_with("INSERT INTO busbar_persistence_v4.metadata") {
            (vec![OID_BYTEA, OID_TEXT], None)
        } else if sql.starts_with("INSERT INTO busbar_persistence_v4.records") {
            (
                vec![OID_BYTEA_ARRAY, OID_BYTEA, OID_BYTEA_ARRAY, OID_BYTEA_ARRAY],
                None,
            )
        } else if sql.contains("FROM \"public\".\"credentials\"") {
            (
                vec![],
                Some(vec![
                    ("id", OID_TEXT),
                    ("key_id", OID_TEXT),
                    ("kind", OID_TEXT),
                    ("slot", OID_INT8),
                    ("public_id", OID_TEXT),
                    ("secret", OID_TEXT),
                    ("secret_form", OID_TEXT),
                    ("created_at", OID_INT8),
                    ("updated_at", OID_INT8),
                    ("expires_at", OID_INT8),
                    ("revoked_at", OID_INT8),
                    ("revoke_reason", OID_TEXT),
                    ("revision", OID_INT8),
                    ("pk", OID_TEXT),
                ]),
            )
        } else if sql.contains("FROM \"public\".\"store_revision\"") {
            (vec![], Some(vec![("revision", OID_INT8), ("pk", OID_INT8)]))
        } else if sql.contains("FROM \"public\".\"denylist\"") {
            (
                vec![],
                Some(vec![
                    ("sub", OID_TEXT),
                    ("reason", OID_TEXT),
                    ("created_at", OID_INT8),
                    ("pk", OID_TEXT),
                ]),
            )
        } else if sql.contains("current_setting('fsync')") {
            (vec![], Some(vec![("durable", OID_BOOL)]))
        } else if sql.contains("pg_advisory_xact_lock_shared") {
            (vec![OID_INT8], Some(vec![("lock", OID_TEXT)]))
        } else if sql.contains("SELECT singleton,facts FROM busbar_persistence_v4.metadata") {
            (
                vec![],
                Some(vec![("singleton", OID_BOOL), ("facts", OID_BYTEA)]),
            )
        } else if sql.contains("clock_timestamp()") {
            (vec![], Some(vec![("now", OID_INT8)]))
        } else if sql.contains("SELECT namespace,key,value FROM busbar_persistence_v4.records") {
            (
                vec![OID_BYTEA],
                Some(vec![
                    ("namespace", OID_BYTEA),
                    ("key", OID_BYTEA),
                    ("value", OID_BYTEA),
                ]),
            )
        } else if sql
            .contains("SELECT c.relname::text,a.attname::text,t.typname::text,a.attnotnull")
        {
            (
                vec![],
                Some(vec![
                    ("relname", OID_TEXT),
                    ("attname", OID_TEXT),
                    ("typname", OID_TEXT),
                    ("attnotnull", OID_BOOL),
                ]),
            )
        } else if sql.contains("pg_get_constraintdef") {
            (vec![], Some(vec![("relname", OID_TEXT), ("def", OID_TEXT)]))
        } else if sql.contains("relpersistence='p'")
            || sql.contains("records_by_key")
            || sql.contains("pg_attrdef")
        {
            (vec![], Some(vec![("ok", OID_BOOL)]))
        } else {
            panic!("unhandled SQL in mock server: {sql}");
        }
    }

    fn execute_sql(&mut self, sql: &str) {
        let out = &mut self.pending;
        if sql.contains("SELECT facts, source_schema") {
            match self.mode {
                Mode::Native => {
                    let f = facts_bytes();
                    data_row(
                        out,
                        &[Some(&f), Some(b"public"), Some(b"public"), Some(b"busbar")],
                    );
                    cmd_complete(out, "SELECT 1");
                }
                Mode::MigrateOversizedDenylist => {
                    error_response(
                        out,
                        "42P01",
                        "relation \"busbar_persistence_v4.metadata\" does not exist",
                    );
                }
            }
        } else if sql.contains("SELECT current_schema()::text, current_database()::text") {
            data_row(out, &[Some(b"public"), Some(b"busbar")]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("SELECT n.nspname::text, c.relname::text") {
            for (rel, _) in RELATIONS {
                data_row(out, &[Some(b"public"), Some(rel.as_bytes())]);
            }
            cmd_complete(out, "SELECT 9");
        } else if sql.contains("SELECT max(version)") {
            data_row(out, &[Some(&6i64.to_be_bytes())]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("c.relname::text || '.' || a.attname::text") {
            let mut n = 0usize;
            for (rel, cols) in RELATIONS {
                for col in cols.split(' ') {
                    let name = format!("{rel}.{col}");
                    data_row(out, &[Some(name.as_bytes())]);
                    n += 1;
                }
            }
            cmd_complete(out, &format!("SELECT {n}"));
        } else if sql.contains("pg_stat_activity") {
            cmd_complete(out, "SELECT 0");
        } else if sql.contains("secret_form = 'recoverable'") {
            data_row(out, &[Some(&0i64.to_be_bytes())]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("coalesce(k.position, 0)::int8") {
            data_row(
                out,
                &[Some(b"id"), Some(b"text"), Some(&1i64.to_be_bytes())],
            );
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("uuid_send(gen_random_uuid())") {
            data_row(
                out,
                &[Some(&DATASET), Some(&ATOMIC_DOMAIN), Some(&AUTHORITY)],
            );
            cmd_complete(out, "SELECT 1");
        } else if sql.starts_with("INSERT INTO busbar_persistence_v4.metadata") {
            cmd_complete(out, "INSERT 0 1");
        } else if sql.starts_with("INSERT INTO busbar_persistence_v4.records") {
            self.saw_record_insert = true;
            cmd_complete(out, "INSERT 0 1");
        } else if sql.contains("FROM \"public\".\"credentials\"")
            || sql.contains("FROM \"public\".\"store_revision\"")
        {
            cmd_complete(out, "SELECT 0");
        } else if sql.contains("FROM \"public\".\"denylist\"") {
            let sub = b"oversized-pg-sub";
            data_row(
                out,
                &[
                    Some(sub.as_slice()),
                    Some(self.denylist_reason.as_bytes()),
                    Some(&1i64.to_be_bytes()),
                    Some(sub.as_slice()),
                ],
            );
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("current_setting('fsync')") {
            data_row(out, &[Some(&[1])]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("pg_advisory_xact_lock_shared") {
            data_row(out, &[None]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("SELECT singleton,facts FROM busbar_persistence_v4.metadata") {
            let f = facts_bytes();
            data_row(out, &[Some(&[1]), Some(&f)]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("clock_timestamp()") {
            data_row(out, &[Some(&NOW_SECS.to_be_bytes())]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("SELECT namespace,key,value FROM busbar_persistence_v4.records") {
            let idx = self.get_executes;
            self.get_executes += 1;
            let key = &self.read_keys[idx];
            let len = if idx < 20 { self.value_size } else { 16 };
            let val = vec![0xAB; len];
            data_row(
                out,
                &[
                    Some(NS.as_slice()),
                    Some(key.as_slice()),
                    Some(val.as_slice()),
                ],
            );
            cmd_complete(out, "SELECT 1");
        } else if sql
            .contains("SELECT c.relname::text,a.attname::text,t.typname::text,a.attnotnull")
        {
            for (t, col, ty) in [
                ("metadata", "singleton", "bool"),
                ("metadata", "facts", "bytea"),
                ("metadata", "source_schema", "text"),
                ("records", "locator", "bytea"),
                ("records", "namespace", "bytea"),
                ("records", "key", "bytea"),
                ("records", "value", "bytea"),
                ("slots", "writer", "bytea"),
                ("slots", "slot", "int4"),
                ("slots", "seq", "int8"),
                ("slots", "fp", "bytea"),
                ("slots", "verdict", "int2"),
                ("slots", "observed", "int8"),
            ] {
                data_row(
                    out,
                    &[
                        Some(t.as_bytes()),
                        Some(col.as_bytes()),
                        Some(ty.as_bytes()),
                        Some(&[1]),
                    ],
                );
            }
            cmd_complete(out, "SELECT 13");
        } else if sql.contains("pg_get_constraintdef") {
            for (t, def) in [
                ("metadata", "CHECK (singleton)"),
                ("metadata", "PRIMARY KEY (singleton)"),
                ("records", "PRIMARY KEY (locator)"),
                ("slots", "CHECK ((slot >= 0))"),
                ("slots", "PRIMARY KEY (writer, slot)"),
            ] {
                data_row(out, &[Some(t.as_bytes()), Some(def.as_bytes())]);
            }
            cmd_complete(out, "SELECT 5");
        } else if sql.contains("relpersistence='p'") || sql.contains("records_by_key") {
            data_row(out, &[Some(&[1])]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("pg_attrdef") {
            data_row(out, &[Some(&[0])]);
            cmd_complete(out, "SELECT 1");
        } else {
            panic!("unhandled execute SQL in mock server: {sql}");
        }
    }

    fn on_message(&mut self, tag: u8, body: &[u8]) {
        match tag {
            b'P' => {
                let (name, rest) = Self::cstr(body);
                let (sql, _) = Self::cstr(rest);
                self.prepared.insert(name.to_owned(), sql.to_owned());
                pg_msg(&mut self.pending, b'1', &[]);
            }
            b'D' => {
                let name = Self::cstr(&body[1..]).0;
                let sql = self.prepared.get(name).expect("prepared stmt").clone();
                let (params, cols) = Self::describe_sql(&sql);
                param_desc(&mut self.pending, &params);
                match cols {
                    Some(cols) => row_desc(&mut self.pending, &cols),
                    None => pg_msg(&mut self.pending, b'n', &[]),
                }
            }
            b'B' => {
                let (_, rest) = Self::cstr(body);
                let (stmt, _) = Self::cstr(rest);
                stmt.clone_into(&mut self.bound_stmt);
                pg_msg(&mut self.pending, b'2', &[]);
            }
            b'E' => {
                let sql = self
                    .prepared
                    .get(&self.bound_stmt)
                    .expect("bound stmt")
                    .clone();
                self.execute_sql(&sql);
            }
            b'S' => {
                ready(&mut self.pending, self.in_tx);
            }
            b'Q' => {
                let (sql, _) = Self::cstr(body);
                if sql.starts_with("BEGIN") {
                    self.in_tx = true;
                    cmd_complete(&mut self.pending, "BEGIN");
                } else if sql == "COMMIT" {
                    self.saw_commit = true;
                    self.in_tx = false;
                    cmd_complete(&mut self.pending, "COMMIT");
                } else if sql == "ROLLBACK" {
                    self.saw_rollback = true;
                    self.in_tx = false;
                    cmd_complete(&mut self.pending, "ROLLBACK");
                } else {
                    if sql.contains("ALTER TABLE") {
                        self.saw_alter = true;
                    }
                    cmd_complete(&mut self.pending, "OK");
                }
                ready(&mut self.pending, self.in_tx);
            }
            b'C' => {
                pg_msg(&mut self.pending, b'3', &[]);
            }
            _ => {}
        }
    }

    fn answer(&mut self, need: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for rec in Records::new(need).map(|r| r.expect("framed NEED")) {
            if rec.tag != tag::NEED {
                continue;
            }
            let op = u32::from_ne_bytes(*rec.body.first_chunk::<4>().expect("NeedRec op"));
            match decode_need(rec.body).expect("valid NEED") {
                Need::Open(_) => {
                    self.next_conn += 1;
                    self.inbox.clear();
                    self.pending.clear();
                    self.started = false;
                    self.in_tx = false;
                    self.prepared.clear();
                    self.bound_stmt.clear();
                    need_res(
                        &mut out,
                        op,
                        self.next_conn,
                        0,
                        &[],
                        &self.next_conn.to_le_bytes(),
                    );
                }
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
                Need::Close { reusable, .. } => {
                    self.last_close_reusable = Some(reusable);
                    need_res(&mut out, op, 0, 0, &[], &[]);
                }
                _ => panic!("unexpected NEED op {op}"),
            }
        }
        out
    }
}

fn cross(entry_index: u8, f: impl FnOnce(&mut OutLease) -> Status) -> (Status, Vec<u8>) {
    let mut block = vec![0; MAX_OUT];
    entry::guard_fixed(SLOT, entry_index, &mut block, |lease| {
        let status = f(lease);
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("entry guard")
}

fn open_plugin(server: &mut MockPg) -> (Status, Vec<u8>, Option<Instance<kind::Marker>>) {
    det::reset();
    let settings = br#"{"url":"postgres://u@db.internal/busbar?sslmode=disable"}"#.to_vec();
    let h: &'static Host = &det::HOST;
    let image = Admitted::linked(&busbar_store_postgres::PLUGIN).expect("linked image");
    let mut chain = None;
    let mut inst = None;
    let (mut status, mut answer) = cross(ENTRY_OPEN, |lease| {
        match image.open::<kind::Marker>(h, settings, 0, lease) {
            OpenAnswer::Done(s, opened) => {
                inst = opened;
                s
            }
            OpenAnswer::Chain(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for _ in 0..MAX_STEPS {
        let Some(c) = chain.as_mut() else { break };
        let results = server.answer(&answer);
        let mut done = false;
        (status, answer) = cross(ENTRY_RESUME, |lease| match c.resume(results, lease) {
            Resumed::Need => Status::NEED,
            Resumed::Done(s, opened) => {
                done = true;
                inst = opened;
                s
            }
        });
        if done {
            chain = None;
        }
    }
    assert!(chain.is_none(), "open completed");
    (status, answer, inst)
}

fn call_read(
    inst: &Instance<kind::Marker>,
    server: &mut MockPg,
    guard: kind::TimeGuard,
    keys: &[Vec<u8>],
) -> (Status, Vec<u8>) {
    let mut request = Reply::new();
    request
        .put_pod(
            kind::tag::READ_HEAD,
            &kind::ReadHead {
                dataset: DATASET,
                guard,
            },
        )
        .unwrap();
    for key in keys {
        request
            .put_pod_tail(kind::tag::ADDRESS, &kind::AddressRec { namespace: NS }, key)
            .unwrap();
    }
    let req_bytes = request.as_bytes().to_vec();
    let slot = kind::slot::read;
    let mut chain = None;
    let (mut status, mut answer) = cross(u8::try_from(slot).unwrap(), |lease| {
        let mut bufs = ChainBufs::new();
        let at = bufs.push(req_bytes);
        match inst.start(
            slot,
            bufs,
            |b, crossing| kind::pack::read(1, b.get(at), crossing),
            lease,
        ) {
            Started::Done(s) => s,
            Started::Need(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for _ in 0..MAX_STEPS {
        let Some(c) = chain.as_mut() else { break };
        let results = server.answer(&answer);
        let mut done = false;
        (status, answer) = cross(ENTRY_RESUME, |lease| match c.resume(results, lease) {
            Resumed::Need => Status::NEED,
            Resumed::Done(s, _) => {
                done = true;
                s
            }
        });
        if done {
            chain = None;
        }
    }
    assert!(chain.is_none(), "read completed");
    (status, answer)
}

fn error_code_and_text(answer: &[u8]) -> (u32, String) {
    for rec in Records::new(answer).map(|r| r.expect("framed answer")) {
        if rec.tag == tag::FAIL {
            let (fail, tail) = rec.pod_tail::<FailRec>().expect("FAIL record");
            let text = std::str::from_utf8(tail).expect("FAIL utf8").to_owned();
            return (fail.code, text);
        }
    }
    panic!("answer had no FAIL record");
}

#[test]
fn read_enforces_byte_budget_while_streaming_pipeline_and_cleans_up_connection() {
    let mut server = MockPg::new(Mode::Native);
    let (status, _, inst) = open_plugin(&mut server);
    assert_eq!(status.0, Status::OK.0, "native store opens");
    let inst = inst.expect("opened instance");

    // 200 keys span multiple 8 KiB pipeline batches (~69 bytes per bound GET -> ~118 per batch).
    // The first 20 rows return 1 MiB values (20 MiB > 16 MiB ANSWER_MAX), so batch 1 overflows
    // mid-pipeline and batch 2 must never be sent.
    let keys: Vec<Vec<u8>> = (0..200_u32)
        .map(|i| format!("read-key-{i:04}").into_bytes())
        .collect();
    server.read_keys = keys.clone();
    server.value_size = 1 << 20;

    // 1. Unguarded READ overflows mid-pipeline, stops fetching later batches, rolls back cleanly.
    server.reset_op_counters();
    let unguarded = kind::TimeGuard {
        flags: 0,
        _r: 0,
        not_before: 0,
        before: 0,
    };
    let (status, answer) = call_read(&inst, &mut server, unguarded, &keys);
    assert_eq!(status.0, Status::FAILED.0, "overflow returns FAILED");
    let (code, _) = error_code_and_text(&answer);
    assert_eq!(code, failed::F_LIMIT, "overflow returns F_LIMIT");
    assert!(
        server.get_executes < keys.len(),
        "pipeline must stop before sending all {} GETs (executed {})",
        keys.len(),
        server.get_executes
    );
    assert!(
        server.saw_rollback,
        "uncommitted overflowed READ must roll back cleanly"
    );
    assert_eq!(
        server.last_close_reusable,
        Some(true),
        "drained and rolled-back connection stays reusable"
    );

    // 2. Failing time guard still answers READ_TIME_GUARD_FAILED even when values overflow.
    server.reset_op_counters();
    let failing_guard = kind::TimeGuard {
        flags: kind::TIME_NOT_BEFORE,
        _r: 0,
        not_before: (NOW_SECS as u64) + 60,
        before: 0,
    };
    let (status, answer) = call_read(&inst, &mut server, failing_guard, &keys);
    assert_eq!(status.0, Status::OK.0, "guard failure still answers OK");
    let first = Records::new(&answer)
        .next_rec()
        .expect("READ_DONE")
        .expect("framed");
    assert_eq!(first.tag, kind::tag::READ_DONE);
    let done = first.pod::<kind::ReadDone>().expect("ReadDone");
    assert_eq!(done.code, kind::READ_TIME_GUARD_FAILED);
    assert!(
        server.get_executes < keys.len(),
        "guard-failed overflowing READ must also stop before sending all batches (executed {})",
        server.get_executes
    );
    assert_eq!(
        server.last_close_reusable,
        Some(true),
        "connection remains reusable after guard failure"
    );
}

#[test]
fn migration_refuses_oversized_denylist_reason_and_rolls_back() {
    let mut server = MockPg::new(Mode::MigrateOversizedDenylist);
    // Fits one row without NEXT, overflows once ScanDone + RowRec + NEXT continuation is included
    // (16 MiB - 128 bytes of reason text + denylist sub/cell headers > 16 MiB with continuation).
    server.denylist_reason = "x".repeat(MAX_OUT - 128);

    let (status, answer, inst) = open_plugin(&mut server);
    assert!(inst.is_none(), "oversized migration row must not open");
    assert_eq!(status.0, Status::REFUSED.0, "oversized row is REFUSED");
    let (code, text) = error_code_and_text(&answer);
    assert_eq!(code, refused::R_VERSION, "{text}");
    assert!(text.starts_with("UNKNOWN:"), "{text}");
    assert!(
        server.saw_rollback,
        "oversized migration row must roll back the transaction"
    );
    assert!(
        !server.saw_record_insert,
        "oversized row must be refused before INSERT into busbar_persistence_v4.records"
    );
    assert!(
        !server.saw_alter && !server.saw_commit,
        "1.5.5 tables must not be renamed or committed"
    );
}
