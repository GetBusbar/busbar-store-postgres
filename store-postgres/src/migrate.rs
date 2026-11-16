// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §A5, postgres: the store upgrades its own 1.5.5 data the first time it opens.
//!
//! Settings: the bag rule lives in [`crate::settings`] (the bag keeps exactly `url`, the one key 1.5.5 read;
//! every other key is dropped with one report line naming it).
//!
//! The data step ([`data`], run by the ordinary open before the native admission). Detect reads the
//! native marker in one statement: present → the marker verdict (current returns at once; the
//! store must be bound to the schema this deployment's url resolves to). Absent → S =
//! `current_schema()`, the schema 1.5.5's unqualified names resolved to, and one catalog query
//! decides: fresh, migrate, or a refusal. Fresh and migrate are each ONE transaction under the
//! advisory key 1.5.5's own migrate took, re-detected under it, so a kill anywhere before COMMIT
//! leaves the store exactly as it was and the next open converges on the same result.
//!
//! Migrate, in that transaction: the live-writer check (every session on the database that is not a
//! 1.6.0 connection; `pg_stat_clear_snapshot()` before each read, since PostgreSQL loads backend
//! status once per transaction); `LOCK` of the nine 1.5.5 relations; the recoverable gate; the
//! native DDL (the open's own `create`); the R0 rows into IMPORT, keyset-paged; the verify (source
//! counts, head sums, and every IMPORT row read back); SUMMARY; the nine renames to `busbar155_*`
//! and the `busbar_schema` stub that makes 1.5.5's own open fail; the live-writer check again; COMMIT.

use crate::cells::{self, table, Cell, HEADLESS, IMPORT_NS};
use crate::native::{metadata, PHYSICAL_VERSION};
use crate::pgwire::{Client, Error as PgError, Param};
use crate::Session;
use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{level, Hash, Host, HostExt};
use busbar_plugin_abi::kinds::store::plumbing::RECEIPT_ERA_REFUSAL;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The advisory key 1.5.5's own `migrate` took (ASCII `busbar_p`): a 1.5.5 booting beside the data
/// step waits, and so does a 1.6.0 peer, which then re-detects.
const MIGRATE_KEY: i64 = 0x6275_7362_6172_5f70;
/// Rows per keyset page and per IMPORT insert.
const PAGE: usize = 500;
/// The nine relations of a 1.5.5 (store-postgres v1.0.6) store, each with the columns read here.
const RELATIONS: [(&str, &str); 9] = [
    ("audit_log", "seq ts action resource outcome principal prev_hash hash"),
    ("busbar_schema", "version"),
    ("credentials", "id key_id kind slot public_id secret secret_form created_at updated_at expires_at revoked_at revoke_reason revision"),
    ("denylist", "sub reason created_at"),
    ("keys", "id generation_hash name allowed_pools enabled created_at key_group labels expires_at deleted_at revision"),
    ("store_revision", "only_row revision"),
    ("usage_ledger", "bucket_id window_start model tokens_input tokens_output tokens_cache_read tokens_cache_write"),
    ("usage_metering", "key_id bucket model provider tokens_input tokens_output tokens_cache_read tokens_cache_write requests billable_requests key_group_at_use pricing_version"),
    ("usage_windows", "bucket_id window_start requests billable_requests"),
];
/// The pre-1.5.0 names 1.5.5's drop predicate tests (`max(version)` < 5 and any of these → DROP).
const LEGACY: [&str; 3] = ["usage_counters", "virtual_keys", "aws_credentials"];
/// The R0 table names, by tag.
const NAMES: [&str; 8] = [
    "SUMMARY",
    "KEY",
    "CREDENTIAL",
    "REVISION",
    "DENY",
    "USAGE",
    "METERING",
    "AUDIT",
];

/// How a data step stopped.
enum Stop {
    /// The server or the connection failed.
    Db(PgError),
    /// A refusal, its text starting with the precise word (§4).
    Refuse(String),
    /// The `LOCK` (or a rename) of the 1.5.5 relations waited past `lock_timeout`.
    Locked,
    /// The store changed while the step waited for the key: detect again.
    Raced,
    /// The host answered a refusal or a failure of its own (the recoverable gate, the crypto): returned
    /// unchanged.
    Host(Fail),
}

impl From<PgError> for Stop {
    fn from(e: PgError) -> Self {
        if e.code().is_some_and(|c| c.code() == "55P03") {
            Self::Locked
        } else {
            Self::Db(e)
        }
    }
}

fn refuse<T>(text: String) -> Result<T, Stop> {
    Err(Stop::Refuse(text))
}

/// An identifier, quoted, so no search_path entry can capture a name.
fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// THE DATA STEP: return once the store on this connection is native, current and bound to this
/// deployment's schema (fresh or migrated first when it is not), or the refusal.
pub(crate) async fn data(s: &mut Session, h: &'static Host) -> Result<(), Fail> {
    let mut answer = Err(Stop::Raced);
    for _ in 0..3 {
        answer = step(s.client(), h).await;
        if !matches!(answer, Err(Stop::Raced)) {
            break;
        }
    }
    match answer {
        Ok(()) => Ok(()),
        Err(Stop::Refuse(text)) => Err(fail_of(text)),
        Err(Stop::Host(fail)) => Err(fail),
        Err(Stop::Raced | Stop::Locked) => Err(fail_of(
            "UNKNOWN: schema `busbar_persistence_v4` exists without its metadata row: a damaged \
             busbar 1.6 store; restore a backup"
                .into(),
        )),
        Err(Stop::Db(e)) => Err(Fail::failed_because(
            failed::F_UNAVAILABLE,
            format!(
                "postgres store: the 1.5.5 data step failed: {}",
                s.config.redact(crate::render_pg_error(&e))
            ),
        )),
    }
}

/// The refusal a data-step text stands for (the text's leading word names the class, §4).
fn fail_of(text: String) -> Fail {
    let word = text.split([':', ' ']).next().unwrap_or_default();
    match word {
        "LIVE_WRITER" => Fail::refused_because(refused::R_CONFLICT, text),
        "NEWER" | "UNSUPPORTED" | "UNKNOWN" => Fail::refused_because(refused::R_VERSION, text),
        "CONFIG" => Fail::refused_because(refused::R_CONFIG, text),
        "VERIFY" => Fail::failed_because(failed::F_INTERNAL, text),
        _ => Fail::failed_because(failed::F_UNAVAILABLE, text),
    }
}

async fn step(c: &mut Client, h: &'static Host) -> Result<(), Stop> {
    let (schema, db) = match detect(c).await? {
        None => return Ok(()),
        Some(at) => at,
    };
    let fresh = match arm(c, &schema, &db).await? {
        Arm::Native => return Err(Stop::Raced),
        Arm::Fresh => true,
        Arm::Migrate => false,
    };
    c.batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL synchronous_commit = on")
        .await?;
    let done = if fresh {
        create_fresh(c, &schema, &db).await
    } else {
        migrate(c, h, &schema, &db).await
    };
    match done {
        Ok(report) => {
            c.batch_execute("COMMIT").await?;
            h.log(level::INFO, &report);
            Ok(())
        }
        Err(stop) => {
            let _ = c.batch_execute("ROLLBACK").await;
            if !matches!(stop, Stop::Locked) {
                return Err(stop);
            }
            let held = sessions(c, HOLDERS, &[&schema]).await?;
            refuse(format!(
                "LIVE_WRITER: the 1.5.5 tables in schema `{schema}` of database `{db}` stayed \
                 locked by another session for 10 s; stop every 1.5.5 instance and close the \
                 listed sessions, then start 1.6.0 again; nothing was written: {}",
                held.join("; ")
            ))
        }
    }
}

/// Detect's one statement and the marker verdict: `None` when the store is current, else the
/// schema and database of the marker-absent arm.
async fn detect(c: &mut Client) -> Result<Option<(String, String)>, Stop> {
    const MARKER: &str = "SELECT facts, source_schema, current_schema()::text, \
                          current_database()::text FROM busbar_persistence_v4.metadata";
    let read = match c.query(MARKER, &[]).await {
        Ok(rows) => rows
            .iter()
            .map(|r| Ok((r.try_get(0)?, r.try_get(1)?, r.try_get(2)?, r.try_get(3)?)))
            .collect::<Result<Vec<(Vec<u8>, String, Option<String>, String)>, PgError>>()
            .map(Some)?,
        Err(e) => match e.code().map(|c| c.code()) {
            Some("42P01" | "3F000") => None,
            Some("42703") => {
                return refuse(
                    "UNSUPPORTED: this postgres store (no `source_schema` in its native \
                    metadata) is from a pre-release busbar 1.6 build; restore the 1.5.5 backup \
                    and upgrade again"
                        .into(),
                )
            }
            _ => return Err(e.into()),
        },
    };
    let Some(rows) = read else {
        let row = c
            .query_one(
                "SELECT current_schema()::text, current_database()::text",
                &[],
            )
            .await?;
        let (schema, db): (Option<String>, String) = (row.try_get(0)?, row.try_get(1)?);
        return match schema {
            Some(schema) => Ok(Some((schema, db))),
            None => refuse(format!(
                "CONFIG: database `{db}`: the url's search_path names no existing schema \
                 (current_schema() is NULL), so busbar 1.5.5 cannot have created its store there; \
                 fix the url's search_path"
            )),
        };
    };
    let [(facts, source, current, db)] = rows.as_slice() else {
        return refuse(format!(
            "UNKNOWN: `busbar_persistence_v4.metadata` holds {} rows, not one: a damaged busbar \
             1.6 store; restore a backup",
            rows.len()
        ));
    };
    if current.as_deref() != Some(source.as_str()) {
        let b = current.as_deref().unwrap_or("<none>");
        return refuse(format!(
            "CONFIG: database `{db}` holds the busbar 1.6 store migrated from schema `{source}`; \
             this deployment's url resolves to schema `{b}`. If this is that deployment, set its \
             url's search_path to `{source}`; otherwise give it its own database"
        ));
    }
    let Some(info) = metadata::decode(facts) else {
        return refuse(
            "UNKNOWN: the native marker `busbar_persistence_v4.metadata` cannot be \
            read: a damaged busbar 1.6 store; restore a backup"
                .into(),
        );
    };
    let (n, p) = (info.physical_version, PHYSICAL_VERSION);
    match n.cmp(&p) {
        std::cmp::Ordering::Equal => Ok(None),
        std::cmp::Ordering::Greater => refuse(format!(
            "NEWER: this store was written by a newer busbar (store format {n}, this build reads \
             {p}); start that busbar, or restore the backup taken before it"
        )),
        std::cmp::Ordering::Less => refuse(format!(
            "UNSUPPORTED: {RECEIPT_ERA_REFUSAL} (store format {n}, this build reads {p})"
        )),
    }
}

/// The marker-absent arm's decision.
enum Arm {
    Fresh,
    Migrate,
    /// The native schema exists without a metadata row (a peer is creating it, or damage).
    Native,
}

/// The marker-absent arm from the catalog, read-only: in S, which 1.5.5 names exist; elsewhere,
/// any `busbar_schema`; and the native schema. Run again under the key before any write.
async fn arm(c: &mut Client, schema: &str, db: &str) -> Result<Arm, Stop> {
    let names = RELATIONS
        .iter()
        .map(|(t, _)| *t)
        .chain(LEGACY)
        .map(|t| format!("'{t}'"));
    let names = names.collect::<Vec<_>>().join(",");
    let catalog = format!(
        "SELECT n.nspname::text, c.relname::text FROM pg_catalog.pg_class c JOIN \
         pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p','v','m','f') \
         AND (c.relname = 'busbar_schema' OR (n.nspname = $1::text AND (c.relname IN ({names}) OR \
         c.relname LIKE 'busbar155\\_%'))) UNION ALL SELECT nspname::text, '' FROM \
         pg_catalog.pg_namespace WHERE nspname = 'busbar_persistence_v4'"
    );
    let found = c
        .query(&catalog, &[&schema])
        .await?
        .iter()
        .map(|r| Ok((r.try_get(0)?, r.try_get(1)?)))
        .collect::<Result<Vec<(String, String)>, PgError>>()?;
    if found.iter().any(|(n, _)| n == "busbar_persistence_v4") {
        return Ok(Arm::Native);
    }
    if let Some((t, _)) = found
        .iter()
        .find(|(n, r)| n != schema && r == "busbar_schema")
    {
        return refuse(format!(
            "CONFIG: database `{db}` also holds a busbar store in schema `{t}` (`busbar_schema`); \
             busbar 1.6 keeps one store per database: move one deployment to its own database \
             first, e.g. `pg_dump -n {t}`; nothing was written"
        ));
    }
    let here: BTreeSet<&str> = found.iter().map(|(_, r)| r.as_str()).collect();
    if let Some(saved) = here.iter().find(|r| r.starts_with("busbar155_")) {
        return refuse(format!(
            "UNKNOWN: schema `{schema}` already holds `{saved}`, a 1.5.5 table an earlier upgrade \
             set aside, but no busbar 1.6 store; finish the rollback (rename the `busbar155_*` \
             tables back) or restore a backup; nothing was written"
        ));
    }
    if !here.contains("busbar_schema") {
        return match RELATIONS.iter().find(|(t, _)| here.contains(t)) {
            None => Ok(Arm::Fresh),
            Some((t, _)) => refuse(format!(
                "UNKNOWN: schema `{schema}` holds `{t}` but no `busbar_schema`: not a busbar \
                 1.5.5 store; nothing was written"
            )),
        };
    }
    let s = ident(schema);
    let row = c
        .query_one(
            &format!("SELECT count(*), max(version) FROM {s}.busbar_schema"),
            &[],
        )
        .await?;
    let version: Option<i64> = row.try_get(1)?;
    match version {
        None => refuse(format!(
            "UNKNOWN: `{schema}.busbar_schema` holds no version row: a busbar 1.6 stub without \
             native data, or a damaged store; restore a backup"
        )),
        Some(v @ 1..=5) if v < 5 && LEGACY.iter().any(|t| here.contains(t)) => refuse(format!(
            "UNSUPPORTED: this postgres store (schema `{schema}`) is schema v{v}, from before \
             busbar 1.5.0. busbar 1.5.5 deletes these tables when it opens the database, and \
             1.6.0 cannot read them, so 'upgrade to 1.5.5 first' would erase this data. Back up \
             the database now and export what you need with your own tools; then start 1.5.5 on \
             it, or start 1.6.0 on a new store"
        )),
        Some(v @ 1..=5) => refuse(format!(
            "UNSUPPORTED: postgres schema v{v} (schema `{schema}`) is busbar 1.5.0-1.5.4: start \
             1.5.5 once on this database, stop it, then start 1.6.0"
        )),
        Some(6) => columns(c, schema).await.map(|()| Arm::Migrate),
        Some(v) => refuse(format!(
            "UNKNOWN: `{schema}.busbar_schema` holds version {v}, which no busbar 1.5 wrote; \
             nothing was written"
        )),
    }
}

/// The exact 1.5.5 catalog: the nine relations in S, each a table with every column read here.
async fn columns(c: &mut Client, schema: &str) -> Result<(), Stop> {
    let sql = "SELECT c.relname::text || '.' || a.attname::text FROM pg_catalog.pg_attribute a \
               JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON \
               n.oid = c.relnamespace WHERE n.nspname = $1::text AND c.relkind IN ('r','p') AND \
               a.attnum > 0 AND NOT a.attisdropped";
    let have = c
        .query(sql, &[&schema])
        .await?
        .iter()
        .map(|r| r.try_get(0))
        .collect::<Result<BTreeSet<String>, PgError>>()?;
    for (t, cols) in RELATIONS {
        if let Some(col) = cols
            .split(' ')
            .find(|col| !have.contains(&format!("{t}.{col}")))
        {
            return refuse(format!(
                "UNKNOWN: `{schema}.{t}` has no column `{col}`: not the busbar 1.5.5 catalog; \
                 nothing was written"
            ));
        }
    }
    Ok(())
}

async fn take_key(c: &mut Client) -> Result<(), Stop> {
    let sql = format!("SELECT pg_catalog.pg_advisory_xact_lock({MIGRATE_KEY})");
    Ok(c.batch_execute(&sql).await?)
}

/// The stub under 1.5.5's own name: its final `INSERT INTO busbar_schema` fails the CHECK, so its
/// whole transaction rolls back. The key is named so it never meets the renamed table's index.
fn stub(s: &str) -> String {
    format!(
        "CREATE TABLE {s}.busbar_schema (version BIGINT CONSTRAINT busbar_migrated_to_1_6_pkey \
         PRIMARY KEY, CONSTRAINT busbar_migrated_to_1_6 CHECK (false));"
    )
}

fn native_failed(f: crate::native::Failure) -> Stop {
    Stop::Refuse(format!(
        "UNKNOWN: postgres store: the native store could not be created ({f:?}); nothing was written"
    ))
}

/// Fresh (r21): the native store, its marker bound to S, and the stub; one transaction.
async fn create_fresh(c: &mut Client, schema: &str, db: &str) -> Result<String, Stop> {
    take_key(c).await?;
    if !matches!(arm(c, schema, db).await?, Arm::Fresh) {
        return Err(Stop::Raced);
    }
    crate::native::create(c, schema)
        .await
        .map_err(native_failed)?;
    c.batch_execute(&stub(&ident(schema))).await?;
    Ok(format!(
        "postgres store: created a new store, arm fresh, schema `{schema}`"
    ))
}

/// Every session on this database that is not a 1.6.0 connection.
const SESSIONS: &str = "SELECT a.pid, coalesce(a.usename::text, ''), coalesce(a.application_name, \
    ''), coalesce(host(a.client_addr), ''), coalesce(a.backend_start::text, '') FROM \
    pg_catalog.pg_stat_activity a WHERE a.datname = current_database() AND a.pid <> \
    pg_catalog.pg_backend_pid() AND a.usesysid IS NOT NULL AND coalesce(a.backend_type, 'client \
    backend') = 'client backend' AND coalesce(a.application_name, '') NOT LIKE 'busbar-1.6%' \
    ORDER BY a.pid LIMIT 16";
/// Every other session holding a lock on a relation of schema `$1`.
const HOLDERS: &str = "SELECT DISTINCT a.pid, coalesce(a.usename::text, ''), \
    coalesce(a.application_name, ''), coalesce(host(a.client_addr), ''), \
    coalesce(a.backend_start::text, '') FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_stat_activity \
    a ON a.pid = l.pid JOIN pg_catalog.pg_class c ON c.oid = l.relation JOIN pg_catalog.pg_namespace \
    n ON n.oid = c.relnamespace WHERE l.granted AND a.pid <> pg_catalog.pg_backend_pid() AND \
    n.nspname = $1::text ORDER BY 1 LIMIT 16";

async fn sessions(c: &mut Client, sql: &str, params: &[Param<'_>]) -> Result<Vec<String>, Stop> {
    let listed = c.query(sql, params).await?.iter().map(|r| {
        Ok(format!(
            "pid {} (user `{}`, application `{}`, client `{}`, since {})",
            r.try_get::<_, i32>(0)?,
            r.try_get::<_, String>(1)?,
            r.try_get::<_, String>(2)?,
            r.try_get::<_, String>(3)?,
            r.try_get::<_, String>(4)?
        ))
    });
    Ok(listed.collect::<Result<Vec<String>, PgError>>()?)
}

/// The live-writer check (255): before the lock retried each second for 10 s, at the point of no
/// return once. Each read follows `pg_stat_clear_snapshot()` (P2 (5d)).
async fn live(c: &mut Client, db: &str, mut tries: u32) -> Result<(), Stop> {
    loop {
        c.batch_execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
            .await?;
        let found = sessions(c, SESSIONS, &[]).await?;
        if found.is_empty() {
            return Ok(());
        }
        tries = tries.saturating_sub(1);
        if tries == 0 {
            return refuse(format!(
                "LIVE_WRITER: stop every 1.5.5 instance and close the listed sessions on database \
                 `{db}`, then start 1.6.0 again; nothing was written: {}",
                found.join("; ")
            ));
        }
        c.batch_execute("SELECT pg_catalog.pg_sleep(1)").await?;
    }
}

/// The recoverable gate (§5): the count, read under the lock before any write, and the host's
/// verdict, returned unchanged.
async fn gate(c: &mut Client, h: &Host, s: &str) -> Result<(), Stop> {
    let sql = format!("SELECT count(*) FROM {s}.credentials WHERE secret_form = 'recoverable'");
    let n: i64 = c.query_one(&sql, &[]).await?.try_get(0)?;
    let n = u64::try_from(n).unwrap_or(0);
    if n == 0 {
        return Ok(());
    }
    // The host answers: admitted, or its own refusal (returned unchanged, nothing written).
    h.migrate_admit(n).map_err(Stop::Host)
}

/// One read value: what the R0 cell is made from.
#[derive(Clone)]
enum V {
    Null,
    I(i64),
    T(String),
}

static NULL: Option<i64> = None;

impl V {
    fn cell(&self) -> Cell<'_> {
        match self {
            Self::Null => Cell::Null,
            Self::I(v) => Cell::Int(*v),
            Self::T(t) => Cell::Text(t),
        }
    }
    fn param(&self) -> Param<'_> {
        match self {
            Self::Null => &NULL,
            Self::I(v) => v,
            Self::T(t) => t,
        }
    }
}

/// The rows of one page, each column read by its kind (`i` bigint, `t` text; NULL kept).
fn owned(rows: &[crate::pgwire::Row], kinds: &[u8]) -> Result<Vec<Vec<V>>, PgError> {
    rows.iter()
        .map(|r| {
            kinds
                .iter()
                .enumerate()
                .map(|(i, kind)| {
                    Ok(if *kind == b'i' {
                        r.try_get::<_, Option<i64>>(i)?.map_or(V::Null, V::I)
                    } else {
                        r.try_get::<_, Option<String>>(i)?.map_or(V::Null, V::T)
                    })
                })
                .collect()
        })
        .collect()
}

/// One R0 table read straight from one 1.5.5 table: `cols` are the value's cells in R0 order
/// (1.5.5's read semantics in SQL: counters clamped at 0, `enabled` 0/1, postgres's bigint metering
/// bucket as its decimal text, `updated_at` = `created_at` where 1.5.5 kept none), then the primary
/// key's columns for the keyset; `kinds` covers both; `key` indexes the value cells of the R0 key.
struct Spec {
    tag: u8,
    from: &'static str,
    cols: &'static str,
    kinds: &'static [u8],
    key: &'static [usize],
    pk: &'static [&'static str],
}

const SPECS: [Spec; 6] = [
    Spec { tag: table::KEY, from: "keys", cols: "id, name, key_group, allowed_pools, labels, \
        enabled::int4::int8, generation_hash, created_at, created_at, expires_at, deleted_at, \
        revision, id", kinds: b"tttttitiiiiit", key: &[0], pk: &["id"] },
    Spec { tag: table::CREDENTIAL, from: "credentials", cols: "id, key_id, kind, slot::int8, \
        public_id, secret, secret_form, created_at, updated_at, expires_at, revoked_at, \
        revoke_reason, revision, id", kinds: b"tttitttiiiitit", key: &[0], pk: &["id"] },
    Spec { tag: table::REVISION, from: "store_revision", cols: "revision, only_row::int4::int8",
        kinds: b"ii", key: &[], pk: &["only_row::int4::int8"] },
    Spec { tag: table::DENY, from: "denylist", cols: "sub, reason, created_at, sub",
        kinds: b"ttit", key: &[0], pk: &["sub"] },
    Spec { tag: table::METERING, from: "usage_metering", cols: "bucket::text, key_id, provider, \
        model, key_group_at_use, pricing_version, greatest(requests, 0), greatest(billable_requests, \
        0), greatest(tokens_input, 0), greatest(tokens_output, 0), greatest(tokens_cache_read, 0), \
        greatest(tokens_cache_write, 0), key_id, bucket, model, provider",
        kinds: b"ttttttiiiiiititt", key: &[0, 1, 2, 3], pk: &["key_id", "bucket", "model", "provider"] },
    Spec { tag: table::AUDIT, from: "audit_log", cols: "seq, ts, action, resource, outcome, \
        principal, prev_hash, hash, seq", kinds: b"iitttttti", key: &[0], pk: &["seq"] },
];

/// What the convert wrote, counted as it wrote it.
struct Tally {
    /// The host, for the SHA-256 of every row.
    h: &'static Host,
    /// IMPORT rows per tag.
    rows: [i64; 8],
    /// Σ fold per tag (a usage cell: its head, if read, plus its model entries; else 1).
    fold: [i64; 8],
    /// Σ head requests, billable_requests over the usage cells.
    heads: [u128; 2],
    headless: i64,
    digest: [u64; 4],
    batch: (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>),
}

/// The order-independent digest of a set of rows: the wrapping sum of each row's sha256.
fn add(h: &Host, digest: &mut [u64; 4], key: &[u8], value: &[u8]) -> Result<(), Stop> {
    let mut bytes = (key.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(value);
    let sum = sha256(h, &bytes)?;
    for (limb, chunk) in digest.iter_mut().zip(sum.chunks_exact(8)) {
        let mut word = [0u8; 8];
        word.copy_from_slice(chunk);
        *limb = limb.wrapping_add(u64::from_le_bytes(word));
    }
    Ok(())
}

/// SHA-256 by the host's crypto.
fn sha256(h: &Host, bytes: &[u8]) -> Result<[u8; 32], Stop> {
    let digest = h
        .digest(Hash::Sha256, bytes)
        .map_err(|e| Stop::Host(Fail::from(e)))?;
    <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
        Stop::Host(Fail::failed_because(
            failed::F_INTERNAL,
            "the host's SHA-256 is not 32 bytes",
        ))
    })
}

/// A record's locator, as the native store computes it: sha256(namespace ‖ key).
fn locator(h: &Host, key: &[u8]) -> Result<Vec<u8>, Stop> {
    let mut bytes = IMPORT_NS.to_vec();
    bytes.extend_from_slice(key);
    Ok(sha256(h, &bytes)?.to_vec())
}

const INSERT: &str = "INSERT INTO busbar_persistence_v4.records(locator, namespace, key, value) \
    SELECT l, $2::bytea, k, v FROM unnest($1::bytea[], $3::bytea[], $4::bytea[]) AS t(l, k, v)";

impl Tally {
    fn new(h: &'static Host) -> Self {
        Self {
            h,
            rows: [0; 8],
            fold: [0; 8],
            heads: [0; 2],
            headless: 0,
            digest: [0; 4],
            batch: (Vec::new(), Vec::new(), Vec::new()),
        }
    }
    fn push(&mut self, tag: u8, key: Vec<u8>, value: Vec<u8>, fold: i64) -> Result<(), Stop> {
        let t = usize::from(tag);
        self.rows[t] += 1;
        self.fold[t] += fold;
        add(self.h, &mut self.digest, &key, &value)?;
        self.batch.0.push(locator(self.h, &key)?);
        self.batch.1.push(key);
        self.batch.2.push(value);
        Ok(())
    }
    /// Insert what was pushed: plain INSERTs into the IMPORT namespace, created empty in this
    /// transaction, so a row can never overwrite another.
    async fn flush(&mut self, c: &mut Client) -> Result<(), Stop> {
        if !self.batch.1.is_empty() {
            let (l, k, v) = std::mem::take(&mut self.batch);
            c.execute(INSERT, &[&l, &&IMPORT_NS[..], &k, &v]).await?;
        }
        Ok(())
    }
}

/// Copy one 1.5.5 table to its R0 rows, keyset page by keyset page.
async fn copy(c: &mut Client, s: &str, spec: &Spec, out: &mut Tally) -> Result<(), Stop> {
    let pk_kinds = &spec.kinds[spec.kinds.len() - spec.pk.len()..];
    let order = spec.pk.iter().zip(pk_kinds).map(|(col, kind)| {
        if *kind == b't' {
            format!("{col} COLLATE \"C\"")
        } else {
            (*col).to_owned()
        }
    });
    let order = order.collect::<Vec<_>>().join(", ");
    let marks = pk_kinds.iter().enumerate().map(|(i, kind)| {
        format!(
            "${}::{}",
            i + 1,
            if *kind == b't' { "text" } else { "bigint" }
        )
    });
    let after = format!(
        " WHERE ({order}) > ({})",
        marks.collect::<Vec<_>>().join(", ")
    );
    let mut cursor: Option<Vec<V>> = None;
    loop {
        let rows = {
            let filter = if cursor.is_some() { after.as_str() } else { "" };
            let sql = format!(
                "SELECT {} FROM {s}.{}{filter} ORDER BY {order} LIMIT {PAGE}",
                spec.cols,
                ident(spec.from)
            );
            let params: Vec<Param<'_>> = cursor.iter().flatten().map(V::param).collect();
            owned(c.query(&sql, &params).await?, spec.kinds)?
        };
        for row in &rows {
            let value = &row[..row.len() - spec.pk.len()];
            let key: Vec<Cell<'_>> = spec.key.iter().map(|i| value[*i].cell()).collect();
            let cells: Vec<Cell<'_>> = value.iter().map(V::cell).collect();
            out.push(
                spec.tag,
                cells::key(spec.tag, &key),
                cells::value(&cells),
                1,
            )?;
        }
        out.flush(c).await?;
        if rows.len() < PAGE {
            return Ok(());
        }
        cursor = rows.last().map(|r| r[r.len() - spec.pk.len()..].to_vec());
    }
}

/// USAGE: one cell per 1.5.5 read key `(bucket_id, window_start)`, its head the `usage_windows`
/// row (none: HEADLESS, zero head) and its models the `usage_ledger` rows, merge-joined in key order.
async fn usage(c: &mut Client, s: &str, out: &mut Tally) -> Result<(), Stop> {
    let keys_sql = |after: bool| {
        format!(
            "SELECT k.bucket_id, k.window_start, greatest(w.requests, 0), \
             greatest(w.billable_requests, 0) FROM (SELECT bucket_id, window_start FROM \
             {s}.usage_windows UNION SELECT bucket_id, window_start FROM {s}.usage_ledger) k LEFT \
             JOIN {s}.usage_windows w ON w.bucket_id = k.bucket_id AND w.window_start = \
             k.window_start{} ORDER BY k.bucket_id COLLATE \"C\", k.window_start LIMIT {PAGE}",
            if after {
                " WHERE (k.bucket_id COLLATE \"C\", k.window_start) > ($1::text, $2::bigint)"
            } else {
                ""
            }
        )
    };
    let models_sql = format!(
        "SELECT bucket_id, window_start, model, greatest(tokens_input, 0), \
         greatest(tokens_output, 0), greatest(tokens_cache_read, 0), \
         greatest(tokens_cache_write, 0) FROM {s}.usage_ledger WHERE (bucket_id COLLATE \"C\", \
         window_start) >= ($1::text, $2::bigint) AND (bucket_id COLLATE \"C\", window_start) <= \
         ($3::text, $4::bigint) ORDER BY bucket_id COLLATE \"C\", window_start, model COLLATE \"C\""
    );
    let mut cursor: Option<Vec<V>> = None;
    loop {
        let keys = {
            let params: Vec<Param<'_>> = cursor.iter().flatten().map(V::param).collect();
            owned(
                c.query(&keys_sql(cursor.is_some()), &params).await?,
                b"tiii",
            )?
        };
        let (Some(first), Some(last)) = (keys.first(), keys.last()) else {
            return Ok(());
        };
        let models = {
            let params = [
                first[0].param(),
                first[1].param(),
                last[0].param(),
                last[1].param(),
            ];
            owned(c.query(&models_sql, &params).await?, b"titiiii")?
        };
        let mut j = 0;
        for k in &keys {
            let headless = matches!(k[2], V::Null);
            let mut cells = vec![
                Cell::Int(if headless { HEADLESS } else { 0 }),
                k[0].cell(),
                k[1].cell(),
            ];
            for i in [2, 3] {
                let v = if let V::I(v) = k[i] { v } else { 0 };
                out.heads[i - 2] += u128::from(v.unsigned_abs());
                cells.push(Cell::Int(v));
            }
            let mut fold = i64::from(!headless);
            while let Some(m) = models.get(j) {
                if !(same(&m[0], &k[0]) && same(&m[1], &k[1])) {
                    break;
                }
                cells.extend([m[2].cell(), Cell::Int(0), Cell::Int(0)]);
                cells.extend(m[3..7].iter().map(V::cell));
                fold += 1;
                j += 1;
            }
            out.headless += i64::from(headless);
            let key = cells::key(table::USAGE, &[k[0].cell(), k[1].cell()]);
            out.push(table::USAGE, key, cells::value(&cells), fold)?;
        }
        out.flush(c).await?;
        if keys.len() < PAGE {
            return Ok(());
        }
        cursor = Some(last[..2].to_vec());
    }
}

fn same(a: &V, b: &V) -> bool {
    match (a, b) {
        (V::I(x), V::I(y)) => x == y,
        (V::T(x), V::T(y)) => x == y,
        _ => false,
    }
}

/// Verify, both directions: per tag, Σ fold equals the source rows counted independently, and the
/// usage head sums equal the source's; every IMPORT row read back equals what was converted (count
/// per tag and the row digest), so nothing was dropped or invented. Answers the source counts.
async fn verify(c: &mut Client, s: &str, out: &Tally) -> Result<[i64; 8], Stop> {
    let n = |t: &str| format!("(SELECT count(*) FROM {s}.{})", ident(t));
    let sum = |col: &str| {
        format!("(SELECT coalesce(sum(greatest({col}, 0)), 0)::text FROM {s}.usage_windows)")
    };
    let sql = format!(
        "SELECT {}, {}, {}, {}, {} + {}, {}, {}, {}, {}",
        n("keys"),
        n("credentials"),
        n("store_revision"),
        n("denylist"),
        n("usage_windows"),
        n("usage_ledger"),
        n("usage_metering"),
        n("audit_log"),
        sum("requests"),
        sum("billable_requests")
    );
    let row = c.query_one(&sql, &[]).await?;
    let mut source = [0i64; 8];
    for (t, slot) in source.iter_mut().enumerate().skip(1) {
        *slot = row.try_get(t - 1)?;
    }
    let heads: [String; 2] = [row.try_get(7)?, row.try_get(8)?];
    let mut back = ([0i64; 8], [0u64; 4]);
    let mut after: Vec<u8> = Vec::new();
    loop {
        let page = c
            .query(
                &format!(
                    "SELECT key, value FROM busbar_persistence_v4.records WHERE namespace = \
                          $1 AND key > $2 ORDER BY key LIMIT {PAGE}"
                ),
                &[&&IMPORT_NS[..], &after],
            )
            .await?
            .iter()
            .map(|r| Ok((r.try_get(0)?, r.try_get(1)?)))
            .collect::<Result<Vec<(Vec<u8>, Vec<u8>)>, PgError>>()?;
        for (key, value) in &page {
            let t = usize::from(cells::tag_of(key).unwrap_or(0));
            let n = if t < 8 { t } else { 0 };
            back.0[n] += 1;
            add(out.h, &mut back.1, key, value)?;
        }
        match page.last() {
            Some((key, _)) if page.len() == PAGE => after.clone_from(key),
            _ => break,
        }
    }
    for (t, name) in NAMES.iter().enumerate().skip(1) {
        if source[t] != out.fold[t] || back.0[t] != out.rows[t] {
            return refuse(format!(
                "VERIFY: R0 table {}: {} source rows, {} converted, {} IMPORT rows written, {} \
                 read back; rolled back, nothing was written",
                name, source[t], out.fold[t], out.rows[t], back.0[t]
            ));
        }
    }
    if back.0[0] != 0 || back.1 != out.digest {
        return refuse(
            "VERIFY: an IMPORT row read back differs from what was converted; rolled \
            back, nothing was written"
                .into(),
        );
    }
    if heads != [out.heads[0].to_string(), out.heads[1].to_string()] {
        return refuse(format!(
            "VERIFY: USAGE: the usage_windows head sums ({}, {}) differ from the converted ({}, \
             {}); rolled back, nothing was written",
            heads[0], heads[1], out.heads[0], out.heads[1]
        ));
    }
    Ok(source)
}

/// Migrate (one transaction, the caller's): see the module doc for the order.
async fn migrate(c: &mut Client, h: &'static Host, schema: &str, db: &str) -> Result<String, Stop> {
    take_key(c).await?;
    if !matches!(arm(c, schema, db).await?, Arm::Migrate) {
        return Err(Stop::Raced);
    }
    live(c, db, 10).await?;
    let s = ident(schema);
    let all = RELATIONS.iter().map(|(t, _)| format!("{s}.{}", ident(t)));
    let all = all.collect::<Vec<_>>().join(", ");
    c.batch_execute(&format!(
        "SET LOCAL lock_timeout = '10s'; LOCK TABLE {all} IN EXCLUSIVE MODE"
    ))
    .await?;
    gate(c, h, &s).await?;
    crate::native::create(c, schema)
        .await
        .map_err(native_failed)?;
    let mut out = Tally::new(h);
    for spec in &SPECS {
        copy(c, &s, spec, &mut out).await?;
    }
    usage(c, &s, &mut out).await?;
    let source = verify(c, &s, &out).await?;
    let to = i64::try_from(PHYSICAL_VERSION).unwrap_or(i64::MAX);
    let mut summary = vec![Cell::Int(6), Cell::Int(to)];
    for (src, rows) in source.iter().zip(&out.rows).skip(1) {
        summary.extend([Cell::Int(*src), Cell::Int(*rows), Cell::Int(0)]);
    }
    let digest: Vec<u8> = out.digest.iter().flat_map(|l| l.to_le_bytes()).collect();
    summary.extend([Cell::Int(out.headless), Cell::Int(0), Cell::Blob(&digest)]);
    let key = cells::key(table::SUMMARY, &[]);
    let value = cells::value(&summary);
    let sql = "INSERT INTO busbar_persistence_v4.records(locator, namespace, key, value) VALUES \
               ($1, $2, $3, $4)";
    c.execute(sql, &[&locator(h, &key)?, &&IMPORT_NS[..], &key, &value])
        .await?;
    let mut ddl = String::new();
    for (t, _) in RELATIONS {
        let _ = write!(
            ddl,
            "ALTER TABLE {s}.{} RENAME TO {};",
            ident(t),
            ident(&format!("busbar155_{t}"))
        );
    }
    ddl.push_str(&stub(&s));
    c.batch_execute(&ddl).await?;
    live(c, db, 1).await?;
    let mut report =
        format!("postgres store: migrated the 1.5.5 data, arm migrate, schema `{schema}`:");
    for ((name, src), rows) in NAMES.iter().zip(&source).zip(&out.rows).skip(1) {
        let _ = write!(report, " {name} {src}/{rows},");
    }
    let _ = write!(
        report,
        " (source rows/IMPORT rows); {} headless usage cells, 0 ignored; the 1.5.5 tables are kept \
         as `busbar155_*` in `{schema}` for rollback",
        out.headless
    );
    Ok(report)
}
