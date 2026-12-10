// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! In-process PostgreSQL wire v3 regression tests for READ streaming budgets, migration limits, and golden open/INFO.

use std::collections::HashMap;

use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::ffi::host::{ChainBufs, Instance, OpenAnswer, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::driver::{decode_need, Need};
use busbar_plugin_sdk::host_side::watch::{ENTRY_OPEN, ENTRY_RESUME};
use busbar_plugin_sdk::records::{tag, FailRec, Records, Reply, Writer};
use busbar_plugin_sdk::store as kind;
use busbar_plugin_sdk::types::Status;
use common::{cross, need_res, MAX_OUT};

mod common;
mod golden;
use golden::det;

const MAX_STEPS: usize = 16_384;

const DATASET: [u8; 16] = [1; 16];
const ATOMIC_DOMAIN: [u8; 16] = [2; 16];
const AUTHORITY: [u8; 16] = [3; 16];
const NS: [u8; 16] = [9; 16];
const NOW_SECS: i64 = 1_767_225_600;

const OID_BOOL: i32 = 16;
const OID_BYTEA: i32 = 17;
const OID_INT8: i32 = 20;
const OID_INT2: i32 = 21;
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

fn facts_bytes(version: u32) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[..8].copy_from_slice(&[b'B', b'S', b'P', b'4', 1, 0, 0, 0]);
    b[8..24].copy_from_slice(&DATASET);
    b[24..40].copy_from_slice(&ATOMIC_DOMAIN);
    b[40..56].copy_from_slice(&AUTHORITY);
    b[56..60].copy_from_slice(&version.to_le_bytes());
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

type SqlDesc = (Vec<i32>, Option<Vec<(&'static str, i32)>>);

// The format 3 to 4 upgrade's two marker statements.
const LOCKED_MARKER: &str = "SELECT facts FROM busbar_persistence_v4.metadata FOR UPDATE";
const ADVANCE_MARKER: &str = "UPDATE busbar_persistence_v4.metadata SET facts=$1";

// The source table a `FETCH` of the 1.5.5 data step reads.
fn fetched_table(sql: &str) -> Option<&str> {
    let (_, table) = sql
        .strip_prefix("FETCH ")?
        .split_once(" FROM busbar_copy_")?;
    Some(table)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Native,
    Unindexed,
    Future,
    FreshShadowed,
    Legacy,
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
    get_groups: Vec<usize>,
    created_schema: bool,
    quotes_off: bool,
    denylist_reason: String,
    marker_flood: Vec<u8>,
    resumed_denylist: bool,
    saw_rollback: bool,
    saw_commit: bool,
    saw_record_insert: bool,
    saw_alter: bool,
    last_close_reusable: Option<bool>,
    // Every statement run, in order: simple queries and executed prepared statements.
    ran: Vec<String>,
    // The two columns of the durability check: settings keep a commit, server is a writable primary.
    durable: [bool; 2],
    // `application_name` of another client session on the database.
    other_session: Option<&'static str>,
    // The marker update bound format-4 metadata.
    marker_advanced: bool,
    // Decline in-band SSLRequest with `N`.
    decline_tls: bool,
    // Number of recoverable credentials reported by the 1.5.5 gate query.
    recoverable_creds: i64,
    // First N connections answer `on` to `SHOW transaction_read_only`.
    read_only_conns: u64,
    // Emit an oversized (> 30,000 byte) control frame header on startup.
    oversize_banner: bool,
    // Return SQLSTATE 26000 once on Execute of `SHOW transaction_read_only`.
    stale_once: bool,
    // Rows returned by `WITH RECURSIVE walk` scan query.
    scan_rows: Vec<(Vec<u8>, Vec<u8>)>,
    // Generation returned for `GET` on generation record.
    scan_gen: u64,
    // When set, `Need::Open` returns a reused pooled connection with this id.
    reuse_conn_id: Option<u64>,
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
            get_groups: Vec::new(),
            created_schema: false,
            quotes_off: false,
            denylist_reason: String::new(),
            marker_flood: Vec::new(),
            resumed_denylist: false,
            saw_rollback: false,
            saw_commit: false,
            saw_record_insert: false,
            saw_alter: false,
            last_close_reusable: None,
            ran: Vec::new(),
            durable: [true, true],
            other_session: None,
            marker_advanced: false,
            decline_tls: false,
            recoverable_creds: 0,
            read_only_conns: 0,
            oversize_banner: false,
            stale_once: false,
            scan_rows: Vec::new(),
            scan_gen: 1,
            reuse_conn_id: None,
        }
    }

    fn reset_op_counters(&mut self) {
        self.get_groups.clear();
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
                let frame: Vec<u8> = self.inbox.drain(..len).collect();
                if self.decline_tls
                    && len == 8
                    && u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]) == 80_877_103
                {
                    self.pending.push(b'N');
                    continue;
                }
                self.started = true;
                if self.oversize_banner {
                    self.pending.push(b'S');
                    self.pending.extend_from_slice(&30_001u32.to_be_bytes());
                    continue;
                }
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
                vec![OID_TEXT],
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
        } else if sql == LOCKED_MARKER {
            (vec![], Some(vec![("facts", OID_BYTEA)]))
        } else if sql.starts_with(ADVANCE_MARKER) {
            (vec![OID_BYTEA], None)
        } else if sql.starts_with("SELECT pg_catalog.max(") {
            (vec![], Some(vec![("max", OID_INT8)]))
        } else if let Some(table) = fetched_table(sql) {
            let cols = match table {
                "denylist" | "denylist_narrow" | "denylist_wide" => vec![
                    ("sub", OID_TEXT),
                    ("reason", OID_TEXT),
                    ("created_at", OID_INT8),
                ],
                "keys" | "keys_narrow" | "keys_wide" => vec![("id", OID_TEXT)],
                _ => panic!("a cursor over the empty table {table}"),
            };
            (vec![], Some(cols))
        } else if sql.contains("current_setting('fsync')") {
            (
                vec![],
                Some(vec![("configured", OID_BOOL), ("writable", OID_BOOL)]),
            )
        } else if sql.contains("pg_advisory_xact_lock_shared") {
            (vec![OID_INT8], Some(vec![("lock", OID_TEXT)]))
        } else if sql.contains("SELECT singleton,facts FROM busbar_persistence_v4.metadata") {
            (
                vec![],
                Some(vec![("singleton", OID_BOOL), ("facts", OID_BYTEA)]),
            )
        } else if sql.contains("clock_timestamp()") {
            (vec![], Some(vec![("now", OID_INT8)]))
        } else if sql.contains("FROM busbar_persistence_v4.slots") {
            (
                vec![OID_BYTEA, OID_INT4],
                Some(vec![
                    ("seq", OID_INT8),
                    ("fp", OID_BYTEA),
                    ("verdict", OID_INT2),
                    ("observed", OID_INT8),
                ]),
            )
        } else if sql.starts_with("SELECT namespace,key FROM") {
            (
                vec![OID_BYTEA],
                Some(vec![("namespace", OID_BYTEA), ("key", OID_BYTEA)]),
            )
        } else if sql.contains("pg_catalog.unnest($1::bytea[]) WITH ORDINALITY") {
            (
                vec![OID_BYTEA_ARRAY],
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
        } else if sql == "SHOW transaction_read_only" {
            (vec![], Some(vec![("transaction_read_only", OID_TEXT)]))
        } else if sql.starts_with("WITH RECURSIVE walk") {
            (
                vec![
                    OID_BYTEA, OID_BYTEA, OID_BYTEA, OID_BYTEA, OID_BOOL, OID_BYTEA, OID_INT8,
                    OID_TEXT,
                ],
                Some(vec![("key", OID_BYTEA), ("value", OID_BYTEA)]),
            )
        } else if sql
            == "SELECT namespace,key,value FROM busbar_persistence_v4.records WHERE locator=$1"
        {
            (
                vec![OID_BYTEA],
                Some(vec![
                    ("namespace", OID_BYTEA),
                    ("key", OID_BYTEA),
                    ("value", OID_BYTEA),
                ]),
            )
        } else if sql.starts_with(
            "SELECT singleton,facts,floor(extract(epoch FROM pg_catalog.clock_timestamp()))",
        ) {
            (
                vec![],
                Some(vec![
                    ("singleton", OID_BOOL),
                    ("facts", OID_BYTEA),
                    ("now", OID_INT8),
                ]),
            )
        } else if sql.contains("relpersistence='p'")
            || sql.contains("records_by_key")
            || sql.contains("pg_attrdef")
        {
            (vec![], Some(vec![("ok", OID_BOOL)]))
        } else {
            panic!("unhandled SQL in mock server: {sql}");
        }
    }

    // `first`: this SQL text has not been executed before.
    fn execute_sql(&mut self, sql: &str, first: bool) {
        let out = &mut self.pending;
        if sql.contains("SELECT facts, source_schema") {
            match self.mode {
                Mode::Native | Mode::Unindexed | Mode::Future => {
                    out.extend_from_slice(&self.marker_flood);
                    let ver = match self.mode {
                        Mode::Unindexed => 3,
                        Mode::Future => 5,
                        _ => 4,
                    };
                    let f = facts_bytes(ver);
                    data_row(
                        out,
                        &[Some(&f), Some(b"public"), Some(b"public"), Some(b"busbar")],
                    );
                    cmd_complete(out, "SELECT 1");
                }
                Mode::FreshShadowed | Mode::Legacy => {
                    error_response(
                        out,
                        "42P01",
                        "relation \"busbar_persistence_v4.metadata\" does not exist",
                    );
                }
            }
        } else if sql.contains("SELECT current_schema()::text, current_database()::text") {
            let schema: &[u8] = if self.mode == Mode::FreshShadowed && self.created_schema {
                b"busbar_persistence_v4"
            } else {
                b"public"
            };
            data_row(out, &[Some(schema), Some(b"busbar")]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("SELECT n.nspname::text, c.relname::text") {
            if self.mode == Mode::FreshShadowed {
                cmd_complete(out, "SELECT 0");
                return;
            }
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
            if let Some(name) = self.other_session {
                data_row(
                    out,
                    &[
                        Some(&4242i32.to_be_bytes()),
                        Some(b"app\x07"),
                        Some(name.as_bytes()),
                        Some(b"10.0.0.9\r"),
                        Some(b"2026-12-23\n"),
                    ],
                );
            }
            cmd_complete(out, "SELECT");
        } else if sql.contains("secret_form = 'recoverable'") {
            data_row(out, &[Some(&self.recoverable_creds.to_be_bytes())]);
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
        } else if sql.starts_with("SELECT pg_catalog.max(") {
            // Only `denylist` and `keys` hold a row in this fixture.
            let widest = if sql.ends_with(" FROM \"public\".\"denylist\"") {
                Some(self.denylist_reason.len() as i64 + 38)
            } else if sql.ends_with(" FROM \"public\".\"keys\"") {
                Some(11)
            } else {
                None
            };
            let widest = widest.map(i64::to_be_bytes);
            data_row(out, &[widest.as_ref().map(|n| &n[..])]);
            cmd_complete(out, "SELECT 1");
        } else if let Some(table) = fetched_table(sql) {
            match (table, first) {
                ("denylist_narrow", _) => {
                    cmd_complete(out, "FETCH 0");
                }
                ("denylist" | "denylist_wide", true) => {
                    data_row(
                        out,
                        &[
                            Some(b"oversized-pg-sub"),
                            Some(self.denylist_reason.as_bytes()),
                            Some(&1i64.to_be_bytes()),
                        ],
                    );
                    cmd_complete(out, "FETCH 1");
                }
                ("denylist" | "denylist_wide", false) => {
                    self.resumed_denylist = true;
                    cmd_complete(out, "FETCH 0");
                }
                ("keys", true) => {
                    data_row(out, &[Some(b"key-1")]);
                    cmd_complete(out, "FETCH 1");
                }
                // End the fixture once both copy paths have requested another page.
                _ => error_response(out, "57014", "second keys page"),
            }
        } else if sql.contains("current_setting('fsync')") {
            let [configured, writable] = self.durable.map(u8::from);
            data_row(out, &[Some(&[configured]), Some(&[writable])]);
            cmd_complete(out, "SELECT 1");
        } else if sql == LOCKED_MARKER {
            data_row(out, &[Some(&facts_bytes(3))]);
            cmd_complete(out, "SELECT 1");
        } else if sql.starts_with(ADVANCE_MARKER) {
            cmd_complete(out, "UPDATE 1");
        } else if sql.contains("pg_advisory_xact_lock_shared") {
            data_row(out, &[None]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("SELECT singleton,facts FROM busbar_persistence_v4.metadata") {
            let f = facts_bytes(4);
            data_row(out, &[Some(&[1]), Some(&f)]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("clock_timestamp()") {
            data_row(out, &[Some(&NOW_SECS.to_be_bytes())]);
            cmd_complete(out, "SELECT 1");
        } else if sql.contains("FROM busbar_persistence_v4.slots") {
            // An existing placeholder is fresh. The later predicate aborts this transaction.
            data_row(
                out,
                &[
                    Some(&0i64.to_be_bytes()),
                    Some(b""),
                    Some(&0i16.to_be_bytes()),
                    Some(&0i64.to_be_bytes()),
                ],
            );
            cmd_complete(out, "SELECT 1");
        } else if sql.starts_with("SELECT namespace,key FROM") {
            error_response(out, "57014", "canceling statement due to statement timeout");
        } else if sql.contains("pg_catalog.unnest($1::bytea[]) WITH ORDINALITY") {
            let count = *self.get_groups.last().expect("bound locator array");
            let end: usize = self.get_groups.iter().sum();
            for idx in end - count..end {
                let key = &self.read_keys[idx];
                let len = if idx < 20 { self.value_size } else { 16 };
                let val = vec![0xAB; len];
                data_row(out, &[Some(&NS), Some(key), Some(&val)]);
            }
            cmd_complete(out, &format!("SELECT {count}"));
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
            assert!(
                self.quotes_off,
                "constraint rendering must disable identifier quoting"
            );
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
        } else if sql == "SHOW transaction_read_only" {
            if self.stale_once {
                self.stale_once = false;
                error_response(out, "26000", "prepared statement does not exist");
            } else {
                let ro: &[u8] = if self.next_conn <= self.read_only_conns {
                    b"on"
                } else {
                    b"off"
                };
                data_row(out, &[Some(ro)]);
                cmd_complete(out, "SHOW");
            }
        } else if sql.starts_with("WITH RECURSIVE walk") {
            let n = self.scan_rows.len();
            for (k, v) in &self.scan_rows {
                data_row(out, &[Some(k.as_slice()), Some(v.as_slice())]);
            }
            cmd_complete(out, &format!("SELECT {n}"));
        } else if sql
            == "SELECT namespace,key,value FROM busbar_persistence_v4.records WHERE locator=$1"
        {
            let gen_bytes = self.scan_gen.to_le_bytes();
            data_row(
                out,
                &[
                    Some(&kind::GENERATION_NS[..]),
                    Some(&NS[..]),
                    Some(&gen_bytes[..]),
                ],
            );
            cmd_complete(out, "SELECT 1");
        } else if sql.starts_with(
            "SELECT singleton,facts,floor(extract(epoch FROM pg_catalog.clock_timestamp()))",
        ) {
            let f = facts_bytes(4);
            data_row(out, &[Some(&[1]), Some(&f), Some(&NOW_SECS.to_be_bytes())]);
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
                let (stmt, params) = Self::cstr(rest);
                if self.prepared[stmt].contains("pg_catalog.unnest($1::bytea[]) WITH ORDINALITY") {
                    // Bind's one binary parameter starts after the format list, count and length.
                    let array = &params[10..];
                    let count = u32::from_be_bytes(array[12..16].try_into().unwrap()) as usize;
                    assert!((1..=128).contains(&count));
                    assert_eq!(array.len(), 20 + count * 36 + 4, "array and result formats");
                    self.get_groups.push(count);
                }
                if self.prepared[stmt].starts_with(ADVANCE_MARKER) {
                    let current = facts_bytes(4);
                    self.marker_advanced = params.windows(current.len()).any(|w| w == current);
                }
                stmt.clone_into(&mut self.bound_stmt);
                pg_msg(&mut self.pending, b'2', &[]);
            }
            b'E' => {
                let sql = self
                    .prepared
                    .get(&self.bound_stmt)
                    .expect("bound stmt")
                    .clone();
                let first = !self.ran.contains(&sql);
                self.execute_sql(&sql, first);
                self.ran.push(sql);
            }
            b'S' => {
                ready(&mut self.pending, self.in_tx);
            }
            b'Q' => {
                let (sql, _) = Self::cstr(body);
                self.ran.push(sql.to_owned());
                if sql.starts_with("BEGIN") {
                    self.in_tx = true;
                    self.quotes_off = false;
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
                    if sql == "SET LOCAL quote_all_identifiers = off" {
                        assert!(self.in_tx);
                        self.quotes_off = true;
                    }
                    if sql.contains("CREATE SCHEMA busbar_persistence_v4") {
                        self.created_schema = true;
                    }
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
                    if let Some(id) = self.reuse_conn_id {
                        self.inbox.clear();
                        self.pending.clear();
                        self.started = true;
                        self.in_tx = false;
                        need_res(&mut out, op, id, 1, &[], &id.to_le_bytes());
                    } else {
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

fn open_plugin(server: &mut MockPg) -> (Status, Vec<u8>, Option<Instance<kind::Marker>>) {
    open_plugin_with(
        server,
        br#"{"url":"postgres://u@db.internal/busbar?sslmode=disable"}"#,
    )
}

fn open_plugin_with(
    server: &mut MockPg,
    settings: &[u8],
) -> (Status, Vec<u8>, Option<Instance<kind::Marker>>) {
    det::reset();
    let settings = settings.to_vec();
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
    call_store(inst, server, kind::slot::read, &request)
}

fn call_store(
    inst: &Instance<kind::Marker>,
    server: &mut MockPg,
    slot: usize,
    request: &Reply,
) -> (Status, Vec<u8>) {
    let req_bytes = request.as_bytes().to_vec();
    let mut chain = None;
    let (mut status, mut answer) = cross(u8::try_from(slot).unwrap(), |lease| {
        let mut bufs = ChainBufs::new();
        let at = bufs.push(req_bytes);
        match inst.start(
            slot,
            bufs,
            |b, crossing| match slot {
                kind::slot::read => kind::pack::read(1, b.get(at), crossing),
                kind::slot::scan => kind::pack::scan(1, b.get(at), crossing),
                kind::slot::commit => kind::pack::commit(1, b.get(at), crossing),
                _ => unreachable!(),
            },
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
    assert!(chain.is_none(), "store call completed");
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

    // 256 keys span two 128-key groups; 1 MiB values overflow mid-stream on group 1.
    let keys: Vec<Vec<u8>> = (0..256_u32)
        .map(|i| format!("read-key-{i:04}").into_bytes())
        .collect();
    server.read_keys = keys.clone();
    server.value_size = 1 << 20;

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
    assert_eq!(server.get_groups, [128], "stop sending on overflow");
    assert!(
        server.saw_rollback,
        "uncommitted overflowed READ must roll back cleanly"
    );
    assert_eq!(
        server.last_close_reusable,
        Some(true),
        "drained and rolled-back connection stays reusable"
    );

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
    assert_eq!(
        server.get_groups,
        [128],
        "stop sending even for a failed guard"
    );
    assert_eq!(
        server.last_close_reusable,
        Some(true),
        "connection remains reusable after guard failure"
    );
}

#[test]
fn a_flood_of_tiny_rows_is_stopped_by_the_retained_memory_cap() {
    // The payload stays far below the 128 MiB cap; the memory the retained rows occupy does not.
    const ROWS: usize = (128 << 20) / 96;
    let shapes: [&[Option<&[u8]>]; 2] = [&[], &[None]];
    for fields in shapes {
        let mut row = Vec::new();
        data_row(&mut row, fields);
        let mut server = MockPg::new(Mode::Native);
        server.marker_flood = row.repeat(ROWS);
        let (status, answer, inst) = open_plugin(&mut server);
        assert!(inst.is_none(), "a flooded marker read must not open");
        assert_eq!(status.0, Status::FAILED.0);
        let (code, text) = error_code_and_text(&answer);
        assert_eq!(code, failed::F_UNAVAILABLE, "{text}");
        assert!(
            text.contains("more rows than the store keeps"),
            "rows of {} fields: {text}",
            fields.len()
        );
    }
}

#[test]
fn migration_refuses_oversized_denylist_reason_and_rolls_back() {
    let mut server = MockPg::new(Mode::Legacy);
    // Fits alone, but overflows 16 MiB once ScanDone + RowRec + NEXT continuation are included.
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

#[test]
fn a_format_3_store_is_indexed_before_its_marker_advances() {
    let mut server = MockPg::new(Mode::Unindexed);
    let (status, answer, inst) = open_plugin(&mut server);
    assert_eq!(status.0, Status::OK.0, "{answer:?}");
    assert!(inst.is_some());
    let at = |start: &str| {
        let found = server.ran.iter().position(|sql| sql.starts_with(start));
        found.unwrap_or_else(|| panic!("never ran: {start}"))
    };
    let steps = [
        at(LOCKED_MARKER),
        at("CREATE INDEX records_by_key ON busbar_persistence_v4.records"),
        at(ADVANCE_MARKER),
        at("COMMIT"),
    ];
    assert!(steps.is_sorted(), "{steps:?}");
    assert!(server.marker_advanced, "the new marker names format 4");
    assert!(!server.saw_rollback);
}

#[test]
fn a_server_that_would_lose_a_commit_is_refused_before_any_schema_change() {
    for mode in [Mode::Legacy, Mode::FreshShadowed, Mode::Unindexed] {
        for (durable, expected_status, expected) in [
            ([false, true], Status::REFUSED, refused::R_INVALID),
            ([true, false], Status::FAILED, failed::F_UNAVAILABLE),
        ] {
            let mut server = MockPg::new(mode);
            server.durable = durable;
            let (status, answer, inst) = open_plugin(&mut server);
            assert!(inst.is_none(), "{durable:?}");
            assert_eq!(status.0, expected_status.0, "{durable:?}");
            let (code, text) = error_code_and_text(&answer);
            assert_eq!(code, expected, "{text}");
            for sql in &server.ran {
                assert!(
                    !["CREATE ", "ALTER ", "UPDATE ", "INSERT ", "LOCK "]
                        .iter()
                        .any(|verb| sql.contains(verb)),
                    "{durable:?}: {sql}"
                );
            }
            assert!(server.saw_rollback && !server.saw_commit, "{durable:?}");
        }
    }
}

#[test]
fn a_live_writer_refusal_escapes_what_the_other_session_named_itself() {
    let mut server = MockPg::new(Mode::Legacy);
    server.other_session = Some("batch\x1b[2J\nforged");
    let (status, answer, inst) = open_plugin(&mut server);
    assert!(inst.is_none());
    assert_eq!(status.0, Status::REFUSED.0);
    let (code, text) = error_code_and_text(&answer);
    assert_eq!(code, refused::R_CONFLICT, "{text}");
    assert!(text.starts_with("LIVE_WRITER:"), "{text}");
    assert!(
        text.contains("pid 4242") && text.contains("application `batch\\u{1b}[2J\\nforged`"),
        "{text}"
    );
    assert!(!text.chars().any(char::is_control), "{text:?}");
    assert!(!server.created_schema && !server.saw_alter && !server.saw_commit);
}

#[test]
fn schema_creation_that_changes_search_path_resolution_rolls_back() {
    let mut server = MockPg::new(Mode::FreshShadowed);
    let (status, answer, inst) = open_plugin(&mut server);
    assert!(inst.is_none());
    assert_eq!(status.0, Status::REFUSED.0);
    let (code, text) = error_code_and_text(&answer);
    assert_eq!(code, refused::R_CONFIG, "{text}");
    assert!(text.contains("search_path"), "{text}");
    assert!(server.created_schema && server.saw_rollback && !server.saw_commit);
}

#[test]
fn successful_open_and_info_match_the_wire_golden() {
    let plugin = &busbar_store_postgres::PLUGIN;
    let bag = br#"{"url":"postgres://u:pw@db.internal/busbar?sslmode=disable"}"#;
    let unreachable = golden::store(plugin, bag, golden::unreachable);
    let mut server = MockPg::new(Mode::Native);
    let wire = golden::store(plugin, bag, |need| server.answer(need));
    // Describe and check match verbatim; pin terminal open and info answers byte-for-byte.
    assert!(wire.lines().take(2).eq(unreachable.lines().take(2)));
    let mut lines = wire.lines().rev();
    assert_eq!(
        lines.next(),
        Some(concat!(
            "info 0 1701000038000000",
            "01010101010101010101010101010101",
            "02020202020202020202020202020202",
            "03030303030303030303030303030303",
            "0400000002000000"
        ))
    );
    let (label, answer) = lines
        .next()
        .expect("successful open")
        .split_once(' ')
        .unwrap();
    assert!(label.starts_with("open."));
    assert_eq!(answer, "0 09000000080000000000000000000000");
}

#[test]
fn a_failed_time_guard_does_not_mask_a_pipelined_predicate_timeout() {
    let mut server = MockPg::new(Mode::Native);
    let (_, _, inst) = open_plugin(&mut server);
    let inst = inst.expect("native store opens");
    server.reset_op_counters();
    let mut request = Reply::new();
    request
        .put_pod(
            kind::tag::CAND_HEAD,
            &kind::CandHead {
                id: kind::AttemptId {
                    dataset: DATASET,
                    writer: [4; 16],
                    operation: [5; 16],
                    writer_epoch: 1,
                    execution_epoch: 1,
                },
                codec: kind::CODEC_VERSION,
                slot: 0,
                seq: 1,
                guard: kind::TimeGuard {
                    flags: kind::TIME_NOT_BEFORE,
                    _r: 0,
                    not_before: NOW_SECS as u64 + 60,
                    before: 0,
                },
            },
        )
        .unwrap();
    request
        .put_pod_tail(
            kind::tag::PREDICATE,
            &kind::PredicateRec {
                namespace: NS,
                tag: kind::PREDICATE_ABSENT,
                key_len: 1,
            },
            b"k",
        )
        .unwrap();
    request.put(kind::tag::RESULT, b"result").unwrap();
    let (status, answer) = call_store(&inst, &mut server, kind::slot::commit, &request);
    assert_eq!(status.0, Status::FAILED.0);
    let (code, text) = error_code_and_text(&answer);
    assert_eq!(code, failed::F_UNAVAILABLE);
    assert!(text.contains("57014"), "{text}");
    assert!(server.saw_rollback && !server.saw_commit);
}

#[test]
fn the_data_step_reads_each_source_table_once_through_a_byte_bounded_cursor() {
    let mut server = MockPg::new(Mode::Legacy);
    // Three rows this wide fit one 1 MiB page; four do not.
    server.denylist_reason = "x".repeat(300 << 10);
    let (_, answer, _) = open_plugin(&mut server);
    let (_, text) = error_code_and_text(&answer);
    assert!(text.contains("57014: second keys page"), "{text}");
    let ran = |start: &str| {
        let sqls = server.ran.iter().filter(|sql| sql.starts_with(start));
        sqls.collect::<Vec<_>>()
    };
    let declared = ran("DECLARE ");
    assert_eq!(declared.len(), 2, "one read per filled table: {declared:?}");
    for sql in declared {
        assert!(sql.contains(" NO SCROLL CURSOR FOR SELECT "), "{sql}");
        assert!(
            !sql.contains("ORDER BY") && !sql.contains(" OVER "),
            "a sorted read: {sql}"
        );
    }
    assert_eq!(ran("FETCH 3 FROM busbar_copy_denylist").len(), 2);
    assert_eq!(ran("FETCH 500 FROM busbar_copy_keys").len(), 2);
    assert!(
        ran("SELECT pg_catalog.max(")
            .iter()
            .any(|sql| sql.contains("pg_catalog.octet_length(reason)")),
        "the page size comes from the widest row"
    );
}

#[test]
fn a_short_source_page_resumes_both_core_and_legacy_copies() {
    let mut server = MockPg::new(Mode::Legacy);
    let (status, answer, _) = open_plugin(&mut server);
    assert_eq!(status.0, Status::FAILED.0);
    let (_, text) = error_code_and_text(&answer);
    assert!(server.resumed_denylist && server.saw_record_insert);
    assert!(text.contains("57014: second keys page"), "{text}");
    assert!(server.saw_rollback && !server.saw_commit);
}

#[test]
fn server_declining_tls_is_refused_without_plaintext_fallback() {
    let mut server = MockPg::new(Mode::Native);
    server.decline_tls = true;
    let (status, answer, inst) = open_plugin_with(
        &mut server,
        br#"{"url":"postgres://u@db.internal/busbar?sslmode=require"}"#,
    );
    assert!(inst.is_none());
    assert_eq!(status.0, Status::REFUSED.0);
    let (code, text) = error_code_and_text(&answer);
    assert_eq!(code, refused::R_CONFIG, "{text}");
    assert!(text.contains("BUSBAR-3142"), "{text}");
    assert!(!server.started, "must not send plaintext startup after N");
}

#[test]
fn open_refuses_store_written_in_newer_format() {
    let mut server = MockPg::new(Mode::Future);
    let (status, answer, inst) = open_plugin(&mut server);
    assert!(inst.is_none());
    assert_eq!(status.0, Status::REFUSED.0);
    let (code, text) = error_code_and_text(&answer);
    assert_eq!(code, refused::R_VERSION, "{text}");
}

#[test]
fn recoverable_credentials_gate_is_consulted_before_writing_schema() {
    let mut server = MockPg::new(Mode::Legacy);
    server.recoverable_creds = 2;
    let (status, _, inst) = open_plugin(&mut server);
    assert!(inst.is_none());
    assert_ne!(status.0, Status::OK.0);
    assert!(
        !server.created_schema && server.saw_rollback && !server.saw_commit,
        "recoverable gate must stop migration before schema creation"
    );
}

#[test]
fn already_migrated_store_refuses_operation_when_durability_drops() {
    let mut server = MockPg::new(Mode::Native);
    let (status, _, inst) = open_plugin(&mut server);
    assert_eq!(status.0, Status::OK.0);
    let inst = inst.expect("opened instance");

    server.durable = [false, true];
    let unguarded = kind::TimeGuard {
        flags: 0,
        _r: 0,
        not_before: 0,
        before: 0,
    };
    let (status, answer) = call_read(&inst, &mut server, unguarded, &[]);
    assert_eq!(status.0, Status::REFUSED.0);
    let (code, _) = error_code_and_text(&answer);
    assert_eq!(code, refused::R_INVALID);
}

#[test]
fn scan_pages_results_and_pinned_stale_scan_skips_walk_query() {
    let mut server = MockPg::new(Mode::Native);
    let (status, _, inst) = open_plugin(&mut server);
    assert_eq!(status.0, Status::OK.0);
    let inst = inst.expect("opened instance");

    server.scan_gen = 7;
    server.scan_rows = vec![
        (b"k1".to_vec(), b"v1".to_vec()),
        (b"k2".to_vec(), b"v2".to_vec()),
    ];
    let mut req = Reply::new();
    req.put_pod(
        kind::tag::SCAN_HEAD,
        &kind::ScanHead {
            dataset: DATASET,
            namespace: NS,
            flags: 0,
            max_rows: 1,
            max_bytes: 1024,
            generation: 0,
        },
    )
    .unwrap();
    req.put(kind::tag::SCAN_PREFIX, b"").unwrap();
    let (status, answer) = call_store(&inst, &mut server, kind::slot::scan, &req);
    assert_eq!(status.0, Status::OK.0);
    let mut saw_done = None;
    let mut saw_next = None;
    for rec in Records::new(&answer).map(|r| r.expect("framed")) {
        if rec.tag == kind::tag::SCAN_DONE {
            saw_done = Some(rec.pod::<kind::ScanDone>().unwrap());
        } else if rec.tag == kind::tag::NEXT {
            saw_next = Some(rec.body.to_vec());
        }
    }
    let done = saw_done.expect("SCAN_DONE");
    assert_eq!(done.code, kind::SCAN_PAGE);
    assert_eq!(done.continuation, kind::SCAN_CONTINUE);
    assert_eq!(done.generation, 7);
    assert_eq!(saw_next.as_deref(), Some(b"k1".as_slice()));

    // Pinned scan with stale generation must return SCAN_STALE without executing WITH RECURSIVE walk.
    server.ran.clear();
    let mut stale_req = Reply::new();
    stale_req
        .put_pod(
            kind::tag::SCAN_HEAD,
            &kind::ScanHead {
                dataset: DATASET,
                namespace: NS,
                flags: kind::SCAN_FLAG_GENERATION,
                max_rows: 10,
                max_bytes: 1024,
                generation: 6,
            },
        )
        .unwrap();
    stale_req.put(kind::tag::SCAN_PREFIX, b"").unwrap();
    let (status, answer) = call_store(&inst, &mut server, kind::slot::scan, &stale_req);
    assert_eq!(status.0, Status::OK.0);
    let first = Records::new(&answer).next_rec().unwrap().unwrap();
    let done = first.pod::<kind::ScanDone>().unwrap();
    assert_eq!(done.code, kind::SCAN_STALE);
    assert_eq!(done.generation, 7);
    assert!(
        !server
            .ran
            .iter()
            .any(|s| s.starts_with("WITH RECURSIVE walk")),
        "stale pinned scan must not execute scan walk query"
    );
}

#[test]
fn commit_refuses_unsupported_codec_version() {
    let mut server = MockPg::new(Mode::Native);
    let (_, _, inst) = open_plugin(&mut server);
    let inst = inst.expect("opened instance");
    let mut req = Reply::new();
    req.put_pod(
        kind::tag::CAND_HEAD,
        &kind::CandHead {
            id: kind::AttemptId {
                dataset: DATASET,
                writer: [4; 16],
                operation: [5; 16],
                writer_epoch: 1,
                execution_epoch: 1,
            },
            codec: kind::CODEC_VERSION + 1,
            slot: 0,
            seq: 1,
            guard: kind::TimeGuard {
                flags: 0,
                _r: 0,
                not_before: 0,
                before: 0,
            },
        },
    )
    .unwrap();
    req.put(kind::tag::RESULT, b"r").unwrap();
    let (status, answer) = call_store(&inst, &mut server, kind::slot::commit, &req);
    assert_eq!(status.0, Status::REFUSED.0);
    let (code, _) = error_code_and_text(&answer);
    assert_eq!(code, refused::R_INVALID);
}

#[test]
fn multi_host_read_write_fails_over_past_read_only_and_refuses_when_all_read_only() {
    let url = br#"{"url":"postgres://u@ro.internal:5432,rw.internal:5432/busbar?sslmode=disable&target_session_attrs=read-write"}"#;
    let mut server = MockPg::new(Mode::Native);
    server.read_only_conns = 1;
    let (status, _, inst) = open_plugin_with(&mut server, url);
    assert_eq!(status.0, Status::OK.0);
    assert!(inst.is_some());
    assert_eq!(
        server.next_conn, 2,
        "failed over to writable second endpoint"
    );

    let mut all_ro = MockPg::new(Mode::Native);
    all_ro.read_only_conns = 2;
    let (status, answer, inst) = open_plugin_with(&mut all_ro, url);
    assert!(inst.is_none());
    assert_eq!(status.0, Status::FAILED.0);
    let (code, _) = error_code_and_text(&answer);
    assert_eq!(code, failed::F_UNAVAILABLE);
}

#[test]
fn oversized_server_message_is_rejected_on_read_path() {
    let mut server = MockPg::new(Mode::Native);
    server.oversize_banner = true;
    let (status, answer, inst) = open_plugin(&mut server);
    assert!(inst.is_none());
    assert_eq!(status.0, Status::FAILED.0);
    let (code, _) = error_code_and_text(&answer);
    assert_eq!(code, failed::F_UNAVAILABLE);
}

#[test]
fn stale_prepared_statement_is_invalidated_and_reprepared() {
    let url = br#"{"url":"postgres://u@db.internal/busbar?sslmode=disable&target_session_attrs=read-write"}"#;
    let mut server = MockPg::new(Mode::Native);
    let (status, _, inst) = open_plugin_with(&mut server, url);
    assert_eq!(status.0, Status::OK.0);
    let inst = inst.expect("opened instance");

    // Reuse pooled conn 1 where `SHOW transaction_read_only` is already cached, and inject 26000 once.
    server.reuse_conn_id = Some(1);
    server.stale_once = true;
    server.ran.clear();
    let unguarded = kind::TimeGuard {
        flags: 0,
        _r: 0,
        not_before: 0,
        before: 0,
    };
    let (status, _) = call_read(&inst, &mut server, unguarded, &[]);
    assert_eq!(
        status.0,
        Status::OK.0,
        "stale statement must re-prepare and succeed"
    );
    assert!(!server.stale_once, "stale 26000 error was triggered");
    let show_runs = server
        .ran
        .iter()
        .filter(|s| s.as_str() == "SHOW transaction_read_only")
        .count();
    assert_eq!(
        show_runs, 2,
        "failed once with 26000, then succeeded after re-prepare"
    );
}
