// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! First-open initialization and 1.5.5-to-1.6.0 schema migration.
//! Fast-paths native current stores in one query; fresh creation and 1.5.5 migration each run
//! inside a single transaction serialized under `MIGRATE_KEY`.

use crate::cells::{self, table, Cell, IMPORT_NS};
use crate::native::{metadata, PHYSICAL_VERSION, UNINDEXED_VERSION};
use crate::pgwire::{Client, Error as PgError, Param, APPLICATION_NAME};
use crate::secure::{SecureString, SecureVec};
use crate::Session;
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{level, Digest, Hash, HostExt};
use busbar_plugin_sdk::secure::Overflow;
use busbar_plugin_sdk::typed::store::migrate_admit;
use busbar_plugin_sdk::typed::store::plumbing::RECEIPT_ERA_REFUSAL;
use busbar_plugin_sdk::typed::Ctx;
use std::collections::BTreeSet;
use std::fmt::Write as _;

// Advisory lock key (`busbar_p`) shared with 1.5.5 migration so concurrent startups serialize and re-detect.
const MIGRATE_KEY: i64 = 0x6275_7362_6172_5f70;
const PAGE: usize = 500;
// Bounds DDL/relation lock waits to 30s; `take_key` clears lock_timeout only while acquiring `MIGRATE_KEY`.
const MIGRATION_BEGIN: &str =
    "BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL lock_timeout = '30s'; \
    SET LOCAL idle_in_transaction_session_timeout = '60s'; SET LOCAL synchronous_commit = on";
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
// Pre-1.5.0 tables dropped by 1.5.5 when schema version < 5.
const LEGACY: [&str; 3] = ["usage_counters", "virtual_keys", "aws_credentials"];
// Indexed by R0 tag; tags 1, 5, and 6 are retired and exported as legacy `ROW` records.
const NAMES: [&str; TAGS] = [
    "SUMMARY",
    "KEY",
    "CREDENTIAL",
    "REVISION",
    "DENY",
    "USAGE",
    "METERING",
    "AUDIT",
    "ROW",
];

enum Stop {
    Db(PgError),
    Refuse(String),
    Locked,
    LegacyLocked(LegacyLock),
    Raced,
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

#[derive(Clone, Copy)]
enum LegacyLock {
    Exclusive,
    AccessExclusive,
}

fn legacy_locked(e: PgError, requested: LegacyLock) -> Stop {
    match Stop::from(e) {
        Stop::Locked => Stop::LegacyLocked(requested),
        other => other,
    }
}

fn refuse<T>(text: String) -> Result<T, Stop> {
    Err(Stop::Refuse(text))
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

// Escape control chars and cap length so server-controlled text cannot inject log lines or terminal escapes.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(QUOTED_CHARS));
    let mut chars = text.chars();
    for ch in chars.by_ref().take(QUOTED_CHARS) {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    if chars.next().is_some() {
        out.push_str(" [truncated]");
    }
    out
}

const QUOTED_CHARS: usize = 256;

pub(crate) async fn data(s: &mut Session, h: Ctx<'static>) -> Result<(), Fail> {
    let mut answer = Err(Stop::Raced);
    for _ in 0..3 {
        answer = step(s.client(), h).await;
        if !matches!(answer, Err(Stop::Raced)) {
            break;
        }
    }
    answer.map_err(|stop| stopped(stop, &s.config))
}

fn stopped(stop: Stop, config: &crate::pgwire::Config) -> Fail {
    match stop {
        Stop::Refuse(text) => fail_of(text),
        Stop::Host(fail) => fail,
        Stop::Locked | Stop::LegacyLocked(_) => Fail::failed_because(
            failed::F_UNAVAILABLE,
            "postgres store: the data step waited past lock_timeout for a lock another session \
             holds; nothing was written; open again once that session ends",
        ),
        Stop::Raced => fail_of(
            "UNKNOWN: schema `busbar_persistence_v4` exists without its metadata row: a damaged \
             busbar 1.6 store; restore a backup"
                .into(),
        ),
        Stop::Db(e) => {
            let diagnostic = format!(
                "postgres store: the 1.5.5 data step failed: {}",
                crate::escape_and_bound_error(&config.redact(crate::render_pg_error_raw(&e)))
            );
            match crate::native::SqlCode::of(&e) {
                Some(code) => crate::native::server_fail(code, Some(diagnostic)),
                None => Fail::failed_because(failed::F_UNAVAILABLE, diagnostic),
            }
        }
    }
}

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

fn admit_durability(configured: bool, writable: bool) -> Result<(), Stop> {
    crate::native::durable_verdict(configured, writable).map_err(native_failed)
}

async fn durable(c: &mut Client) -> Result<(), Stop> {
    let row = c.query_one(crate::native::DURABLE, &[]).await?;
    admit_durability(row.try_get(0)?, row.try_get(1)?)
}

fn live_writer_locked_refusal(schema: &str, db: &str, held: &[String]) -> String {
    format!(
        "LIVE_WRITER: the 1.5.5 tables in schema `{}` of database `{}` stayed \
         locked by another session past the step's lock timeout (10 s for the LOCK, 30 s for \
         the renames); stop every 1.5.5 instance and retry once the locks clear; nothing was \
         written. Possible holders observed after rollback: {}",
        escaped(schema),
        escaped(db),
        if held.is_empty() {
            "none observed".into()
        } else {
            held.join("; ")
        }
    )
}

fn schema_mismatch_refusal(db: &str, source: &str, current: Option<&str>) -> String {
    let db = escaped(db);
    let source = escaped(source);
    let current = current.map(escaped);
    let b = current.as_deref().unwrap_or("<none>");
    format!(
        "CONFIG: database `{db}` holds the busbar 1.6 store migrated from schema `{source}`; \
         this deployment's url resolves to schema `{b}`. If this is that deployment, set its \
         url's search_path to `{source}`; otherwise give it its own database"
    )
}

fn fresh_report(schema: &str) -> String {
    format!(
        "postgres store: created a new store, arm fresh, schema `{}`",
        escaped(schema)
    )
}

fn migrate_report(schema: &str, source: &[i64; TAGS], rows: &[i64; TAGS]) -> String {
    let schema = escaped(schema);
    let mut report =
        format!("postgres store: migrated the 1.5.5 data, arm migrate, schema `{schema}`:");
    let written = [
        table::CREDENTIAL,
        table::REVISION,
        table::DENY,
        table::AUDIT,
        table::ROW,
    ];
    for tag in written {
        let t = usize::from(tag);
        let _ = write!(report, " {} {}/{},", NAMES[t], source[t], rows[t]);
    }
    let _ = write!(
        report,
        " (source rows/IMPORT rows); 0 ignored; the 1.5.5 tables are kept as `busbar155_*` in `{schema}` \
         for rollback"
    );
    report
}

async fn step(c: &mut Client, h: Ctx<'static>) -> Result<(), Stop> {
    let (schema, db) = match detect(c).await? {
        Marker::Current => return Ok(()),
        Marker::Unindexed => return index(c, h).await,
        Marker::Absent(schema, db) => (schema, db),
    };
    c.batch_execute(MIGRATION_BEGIN).await?;
    let done = async {
        durable(c).await?;
        take_key(c).await?;
        match arm(c, &schema, &db).await? {
            Arm::Native => Err(Stop::Raced),
            Arm::Fresh => create_fresh(c, &schema).await,
            Arm::Migrate => migrate(c, h, &schema, &db).await,
        }
    }
    .await;
    match done {
        Ok(report) => {
            c.batch_execute("COMMIT").await?;
            h.services().log(level::INFO, &report);
            Ok(())
        }
        Err(stop) => {
            // Preserve the original failure even if ROLLBACK fails on a dropped session.
            if c.batch_execute("ROLLBACK").await.is_err() {
                return Err(stop);
            }
            let Stop::LegacyLocked(requested) = stop else {
                return Err(stop);
            };
            let held = match sessions(c, &holders_sql(requested), &[&schema]).await {
                Ok(held) => held,
                Err(_) => vec!["unavailable (lock-holder query failed)".to_owned()],
            };
            refuse(live_writer_locked_refusal(&schema, &db, &held))
        }
    }
}

// Upgrades format 3 to 4 in place by adding the scan index before advancing the metadata marker.
async fn index(c: &mut Client, h: Ctx<'_>) -> Result<(), Stop> {
    c.batch_execute(MIGRATION_BEGIN).await?;
    let done = async {
        durable(c).await?;
        take_key(c).await?;
        let facts: Vec<u8> = c
            .query_one(
                "SELECT facts FROM busbar_persistence_v4.metadata FOR UPDATE",
                &[],
            )
            .await?
            .try_get(0)?;
        let Some(facts) = metadata::decode(&facts)
            .filter(|f| f.local && f.physical_version == UNINDEXED_VERSION)
            .and_then(|f| metadata::encode(&f.info))
        else {
            return Ok(false);
        };
        c.batch_execute(crate::native::INDEX).await?;
        // Validate schema before advancing marker so a damaged format-3 store stays format 3.
        crate::native::validate_schema(c)
            .await
            .map_err(native_failed)?;
        c.execute(
            "UPDATE busbar_persistence_v4.metadata SET facts=$1",
            &[&&facts[..]],
        )
        .await?;
        Ok::<bool, Stop>(true)
    }
    .await;
    match done {
        Ok(indexed) => {
            c.batch_execute("COMMIT").await?;
            if indexed {
                h.services().log(
                    level::INFO,
                    "postgres store: added the scan index (store format 3 to 4)",
                );
            }
            Ok(())
        }
        Err(stop) => {
            let _ = c.batch_execute("ROLLBACK").await;
            Err(stop)
        }
    }
}

enum Marker {
    Current,
    Unindexed,
    Absent(String, String),
}

const CURRENT: &str = "SELECT current_schema()::text, current_database()::text";

async fn detect(c: &mut Client) -> Result<Marker, Stop> {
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
        let row = c.query_one(CURRENT, &[]).await?;
        let (schema, db): (Option<String>, String) = (row.try_get(0)?, row.try_get(1)?);
        return match schema {
            Some(schema) => Ok(Marker::Absent(schema, db)),
            None => refuse(format!(
                "CONFIG: database `{}`: the url's search_path names no existing schema \
                 (current_schema() is NULL), so busbar 1.5.5 cannot have created its store there; \
                 fix the url's search_path",
                escaped(&db)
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
        return refuse(schema_mismatch_refusal(db, source, current.as_deref()));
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
        std::cmp::Ordering::Equal => Ok(Marker::Current),
        std::cmp::Ordering::Less if n == UNINDEXED_VERSION => Ok(Marker::Unindexed),
        std::cmp::Ordering::Greater => refuse(format!(
            "NEWER: this store was written by a newer busbar (store format {n}, this build reads \
             {p}); start that busbar, or restore the backup taken before it"
        )),
        std::cmp::Ordering::Less => refuse(format!(
            "UNSUPPORTED: {RECEIPT_ERA_REFUSAL} (store format {n}, this build reads {p})"
        )),
    }
}

enum Arm {
    Fresh,
    Migrate,
    Native,
}

// Qualify `~~` in `pg_catalog` to prevent search_path operator capture (CVE-2018-1058).
fn catalog_sql() -> String {
    let names = RELATIONS
        .iter()
        .map(|(t, _)| *t)
        .chain(LEGACY)
        .map(|t| format!("'{t}'"));
    let names = names.collect::<Vec<_>>().join(",");
    format!(
        "SELECT n.nspname::text, c.relname::text FROM pg_catalog.pg_class c JOIN \
         pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','p','v','m','f') \
         AND (c.relname = 'busbar_schema' OR (n.nspname = $1::text AND (c.relname IN ({names}) OR \
         c.relname OPERATOR(pg_catalog.~~) 'busbar155\\_%'))) UNION ALL SELECT nspname::text, '' FROM \
         pg_catalog.pg_namespace WHERE nspname = 'busbar_persistence_v4'"
    )
}

async fn arm(c: &mut Client, schema: &str, db: &str) -> Result<Arm, Stop> {
    let found = c
        .query(&catalog_sql(), &[&schema])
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
        let db = escaped(db);
        let t = escaped(t);
        return refuse(format!(
            "CONFIG: database `{db}` also holds a busbar store in schema `{t}` (`busbar_schema`); \
             busbar 1.6 keeps one store per database: move one deployment to its own database \
             first, e.g. `pg_dump -n {t}`; nothing was written"
        ));
    }
    let here: BTreeSet<&str> = found.iter().map(|(_, r)| r.as_str()).collect();
    if let Some(saved) = here.iter().find(|r| r.starts_with("busbar155_")) {
        return refuse(format!(
            "UNKNOWN: schema `{}` already holds `{}`, a 1.5.5 table an earlier upgrade \
             set aside, but no busbar 1.6 store; finish the rollback (rename the `busbar155_*` \
             tables back) or restore a backup; nothing was written",
            escaped(schema),
            escaped(saved)
        ));
    }
    if !here.contains("busbar_schema") {
        return match RELATIONS.iter().find(|(t, _)| here.contains(t)) {
            None => Ok(Arm::Fresh),
            Some((t, _)) => refuse(format!(
                "UNKNOWN: schema `{}` holds `{t}` but no `busbar_schema`: not a busbar \
                 1.5.5 store; nothing was written",
                escaped(schema)
            )),
        };
    }
    let s = ident(schema);
    let row = c
        .query_one(&format!("SELECT max(version) FROM {s}.busbar_schema"), &[])
        .await?;
    let version: Option<i64> = row.try_get(0)?;
    match version {
        None => refuse(format!(
            "UNKNOWN: `{}.busbar_schema` holds no version row: a busbar 1.6 stub without \
             native data, or a damaged store; restore a backup",
            escaped(schema)
        )),
        Some(v @ 1..=5) if v < 5 && LEGACY.iter().any(|t| here.contains(t)) => refuse(format!(
            "UNSUPPORTED: this postgres store (schema `{}`) is schema v{v}, from before \
             busbar 1.5.0. busbar 1.5.5 deletes these tables when it opens the database, and \
             1.6.0 cannot read them, so 'upgrade to 1.5.5 first' would erase this data. Back up \
             the database now and export what you need with your own tools; then start 1.5.5 on \
             it, or start 1.6.0 on a new store",
            escaped(schema)
        )),
        Some(v @ 1..=5) => refuse(format!(
            "UNSUPPORTED: postgres schema v{v} (schema `{}`) is busbar 1.5.0-1.5.4: start \
             1.5.5 once on this database, stop it, then start 1.6.0",
            escaped(schema)
        )),
        Some(6) => columns(c, schema).await.map(|()| Arm::Migrate),
        Some(v) => refuse(format!(
            "UNKNOWN: `{}.busbar_schema` holds version {v}, which no busbar 1.5 wrote; \
             nothing was written",
            escaped(schema)
        )),
    }
}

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
                "UNKNOWN: `{}.{t}` has no column `{col}`: not the busbar 1.5.5 catalog; \
                 nothing was written",
                escaped(schema)
            ));
        }
    }
    Ok(())
}

// Waits unbounded for `MIGRATE_KEY` so concurrent startups serialize, then restores the 30s timeout.
async fn take_key(c: &mut Client) -> Result<(), Stop> {
    let sql = format!(
        "SET LOCAL lock_timeout = 0; SELECT pg_catalog.pg_advisory_xact_lock({MIGRATE_KEY}); \
         SET LOCAL lock_timeout = '30s'"
    );
    Ok(c.batch_execute(&sql).await?)
}

// CHECK(false) stub makes 1.5.5's `INSERT INTO busbar_schema` fail; custom PK name avoids index collision.
fn stub(s: &str) -> String {
    format!(
        "CREATE TABLE {s}.busbar_schema (version BIGINT CONSTRAINT busbar_migrated_to_1_6_pkey \
         PRIMARY KEY, CONSTRAINT busbar_migrated_to_1_6 CHECK (false));"
    )
}

fn native_failed(f: crate::native::Failure) -> Stop {
    Stop::Host(f.into())
}

// Refuse inside the tx if creating `busbar_persistence_v4` shifts `current_schema()` via search_path.
async fn create_native(c: &mut Client, schema: &str) -> Result<(), Stop> {
    crate::native::create(c, schema)
        .await
        .map_err(native_failed)?;
    let current: Option<String> = c.query_one(CURRENT, &[]).await?.try_get(0)?;
    if current.as_deref() != Some(schema) {
        return refuse(format!(
            "CONFIG: creating `busbar_persistence_v4` changed current_schema() from `{}` to `{}`; \
             put `{}` first in search_path and retry; nothing was written",
            escaped(schema),
            escaped(current.as_deref().unwrap_or("<none>")),
            escaped(schema),
        ));
    }
    crate::native::validate_schema(c)
        .await
        .map_err(native_failed)
}

async fn create_fresh(c: &mut Client, schema: &str) -> Result<String, Stop> {
    create_native(c, schema).await?;
    c.batch_execute(&stub(&ident(schema))).await?;
    Ok(fresh_report(schema))
}

// Non-1.6 sessions excluding waiters on `MIGRATE_KEY` (classid 1651864418, objid 1634885488, objsubid 1).
const SESSIONS: &str = "SELECT a.pid, coalesce(a.usename::text, ''), coalesce(a.application_name, \
    ''), coalesce(host(a.client_addr), ''), coalesce(a.backend_start::text, '') FROM \
    pg_catalog.pg_stat_activity a WHERE a.datname = current_database() AND a.pid <> \
    pg_catalog.pg_backend_pid() AND a.usesysid IS NOT NULL AND coalesce(a.backend_type, 'client \
    backend') = 'client backend' AND coalesce(a.application_name, '') <> $1::text AND \
    coalesce(a.application_name, '') NOT LIKE ($1::text || ':%') \
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid = a.pid AND l.locktype = \
    'advisory' AND NOT l.granted AND l.classid = 1651864418::oid AND l.objid = 1634885488::oid AND \
    l.objsubid = 1) ORDER BY a.pid LIMIT 16";

// EXCLUSIVE conflicts with everything except ACCESS SHARE; ACCESS EXCLUSIVE conflicts with all.
fn holders_sql(requested: LegacyLock) -> String {
    let names = RELATIONS
        .iter()
        .map(|(name, _)| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(",");
    let modes = match requested {
        LegacyLock::Exclusive => " AND l.mode <> 'AccessShareLock'",
        LegacyLock::AccessExclusive => "",
    };
    format!(
        "SELECT DISTINCT a.pid, coalesce(a.usename::text, ''), \
         coalesce(a.application_name, ''), coalesce(host(a.client_addr), ''), \
         coalesce(a.backend_start::text, '') FROM pg_catalog.pg_locks l \
         JOIN pg_catalog.pg_stat_activity a ON a.pid = l.pid AND a.datid = l.database \
         JOIN pg_catalog.pg_class c ON c.oid = l.relation \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE a.datname = current_database() AND a.pid <> pg_catalog.pg_backend_pid() \
         AND l.locktype = 'relation' AND l.granted{modes} AND n.nspname = $1::text \
         AND c.relname IN ({names}) ORDER BY 1 LIMIT 16"
    )
}

async fn sessions(c: &mut Client, sql: &str, params: &[Param<'_>]) -> Result<Vec<String>, Stop> {
    let listed = c.query(sql, params).await?.iter().map(|r| {
        Ok(format!(
            "pid {} (user `{}`, application `{}`, client `{}`, since {})",
            r.try_get::<_, i32>(0)?,
            escaped(r.try_get::<_, &str>(1)?),
            escaped(r.try_get::<_, &str>(2)?),
            escaped(r.try_get::<_, &str>(3)?),
            escaped(r.try_get::<_, &str>(4)?)
        ))
    });
    Ok(listed.collect::<Result<Vec<String>, PgError>>()?)
}

// Must call `pg_stat_clear_snapshot()` before each check since PostgreSQL caches stats per tx.
async fn live(c: &mut Client, db: &str, mut tries: u32) -> Result<(), Stop> {
    loop {
        c.batch_execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
            .await?;
        let found = sessions(c, SESSIONS, &[&APPLICATION_NAME]).await?;
        if found.is_empty() {
            return Ok(());
        }
        tries = tries.saturating_sub(1);
        if tries == 0 {
            return refuse(format!(
                "LIVE_WRITER: stop every 1.5.5 instance and check the other sessions on database \
                 `{}` before retrying; nothing was written: {}",
                escaped(db),
                found.join("; ")
            ));
        }
        c.batch_execute("SELECT pg_catalog.pg_sleep(1)").await?;
    }
}

async fn gate(c: &mut Client, h: Ctx<'_>, s: &str) -> Result<(), Stop> {
    let sql = format!("SELECT count(*) FROM {s}.credentials WHERE secret_form = 'recoverable'");
    let n: i64 = c.query_one(&sql, &[]).await?.try_get(0)?;
    let n = u64::try_from(n).unwrap_or(0);
    if n == 0 {
        return Ok(());
    }
    migrate_admit(h, n).map_err(Stop::Host)
}

enum V {
    Null,
    I(i64),
    #[cfg(test)]
    T(String),
    SecretText(SecureString),
    SecretBlob(SecureVec),
}

impl V {
    fn cell(&self) -> Cell<'_> {
        match self {
            Self::Null => Cell::Null,
            Self::I(v) => Cell::Int(*v),
            #[cfg(test)]
            Self::T(t) => Cell::Text(t),
            Self::SecretText(t) => Cell::Text(t.as_str()),
            Self::SecretBlob(b) => Cell::Blob(b.as_slice()),
        }
    }
}

// Decodes rows by column kind (`i` bigint, `t` text, `b` bytea), keeping secrets in wiping buffers.
fn owned(rows: &[crate::pgwire::Row], kinds: &[u8]) -> Result<Vec<Vec<V>>, PgError> {
    rows.iter()
        .map(|r| {
            kinds
                .iter()
                .enumerate()
                .map(|(i, kind)| {
                    Ok(match kind {
                        b'i' => r.try_get::<_, Option<i64>>(i)?.map_or(V::Null, V::I),
                        b'b' => r
                            .try_get::<_, Option<&[u8]>>(i)?
                            .map_or(V::Null, |b| V::SecretBlob(SecureVec::from(b))),
                        _ => r
                            .try_get::<_, Option<&str>>(i)?
                            .map_or(V::Null, |t| V::SecretText(SecureString::from(t))),
                    })
                })
                .collect()
        })
        .collect()
}

// `cols` lists the R0 value cells; `key` indexes them for the R0 key.
struct Spec {
    tag: u8,
    from: &'static str,
    cols: &'static [&'static str],
    kinds: &'static [u8],
    key: &'static [usize],
}

const SPECS: [Spec; 4] = [
    Spec {
        tag: table::CREDENTIAL,
        from: "credentials",
        cols: &[
            "id",
            "key_id",
            "kind",
            "slot::int8",
            "public_id",
            "secret",
            "secret_form",
            "created_at",
            "updated_at",
            "expires_at",
            "revoked_at",
            "revoke_reason",
            "revision",
        ],
        kinds: b"tttitttiiiiti",
        key: &[0],
    },
    Spec {
        tag: table::REVISION,
        from: "store_revision",
        cols: &["revision"],
        kinds: b"i",
        key: &[],
    },
    Spec {
        tag: table::DENY,
        from: "denylist",
        cols: &["sub", "reason", "created_at"],
        kinds: b"tti",
        key: &[0],
    },
    Spec {
        tag: table::AUDIT,
        from: "audit_log",
        cols: &[
            "seq",
            "ts",
            "action",
            "resource",
            "outcome",
            "principal",
            "prev_hash",
            "hash",
        ],
        kinds: b"iitttttt",
        key: &[0],
    },
];

const BOOKKEEPING: &str = "busbar_schema";

struct Legacy {
    name: &'static str,
    role: u8,
    names: Vec<String>,
    cols: Vec<String>,
    kinds: Vec<u8>,
    pk: Vec<usize>,
}

fn overflow(_: Overflow) -> Stop {
    Stop::Host(Fail::failed(failed::F_LIMIT))
}

impl Legacy {
    fn encode_secure(&self, row: &[V]) -> Result<(SecureVec, SecureVec), Stop> {
        let mut key = vec![Cell::Text(self.name)];
        key.extend(self.pk.iter().map(|i| row[*i].cell()));
        let mut value = vec![Cell::Text(self.name)];
        value.extend(row.iter().map(V::cell));
        Ok((
            cells::key_secure(table::ROW, &key).map_err(overflow)?,
            cells::value_secure(&value).map_err(overflow)?,
        ))
    }
}

pub(crate) fn legacy_names() -> impl Iterator<Item = &'static str> {
    RELATIONS
        .iter()
        .map(|(t, _)| *t)
        .filter(|t| *t != BOOKKEEPING && SPECS.iter().all(|s| s.from != *t))
}

pub(crate) fn role_of(name: &str) -> Option<u8> {
    use busbar_plugin_sdk::store::{R0_KEY, R0_METERING, R0_USAGE};
    [
        ("keys", R0_KEY),
        ("usage_ledger", R0_USAGE),
        ("usage_windows", R0_USAGE),
        ("usage_metering", R0_METERING),
    ]
    .iter()
    .find(|r| r.0 == name)
    .map(|r| r.1)
}

fn head_row_secure(
    name: &str,
    role: u8,
    pk_cells: usize,
    names: &[&str],
) -> Result<(SecureVec, SecureVec), Stop> {
    let mut value = vec![
        Cell::Text(name),
        Cell::Int(i64::from(role)),
        Cell::Int(i64::try_from(pk_cells).unwrap_or(i64::MAX)),
    ];
    value.extend(names.iter().map(|n| Cell::Text(n)));
    Ok((
        cells::key_secure(table::HEAD, &[Cell::Text(name)]).map_err(overflow)?,
        cells::value_secure(&value).map_err(overflow)?,
    ))
}

// Qualify `pg_catalog.unnest` to prevent search_path function capture (CVE-2018-1058).
const LEGACY_COLUMNS: &str =
    "SELECT a.attname::text, t.typname::text, coalesce(k.position, 0)::int8 \
    FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = \
    a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace JOIN pg_catalog.pg_type t \
    ON t.oid = a.atttypid LEFT JOIN pg_catalog.pg_index i ON i.indrelid = c.oid AND i.indisprimary \
    LEFT JOIN LATERAL pg_catalog.unnest(i.indkey) WITH ORDINALITY AS k(attnum, position) \
    ON k.attnum = a.attnum AND k.position <= i.indnkeyatts \
    WHERE n.nspname = $1::text AND c.relname = $2::text AND a.attnum > 0 AND NOT a.attisdropped \
    ORDER BY a.attnum";

async fn legacy(c: &mut Client, schema: &str) -> Result<Vec<Legacy>, Stop> {
    let mut out = Vec::new();
    for name in legacy_names() {
        let Some(role) = role_of(name) else {
            return refuse(format!(
                "UNKNOWN: `{}.{name}` has no legacy role; nothing was written",
                escaped(schema)
            ));
        };
        let rows = c.query(LEGACY_COLUMNS, &[&schema, &name]).await?;
        let mut table = Legacy {
            name,
            role,
            names: Vec::new(),
            cols: Vec::new(),
            kinds: Vec::new(),
            pk: Vec::new(),
        };
        let mut keyed: Vec<(i64, usize)> = Vec::new();
        for row in rows.iter() {
            let (col, ty, at): (String, String, i64) =
                (row.try_get(0)?, row.try_get(1)?, row.try_get(2)?);
            let (expr, kind) = match ty.as_str() {
                "int2" | "int4" | "int8" => (format!("{}::int8", ident(&col)), b'i'),
                "bytea" => (ident(&col), b'b'),
                _ => (format!("{}::text", ident(&col)), b't'),
            };
            if at > 0 {
                keyed.push((at, table.cols.len()));
            }
            table.names.push(col);
            table.cols.push(expr);
            table.kinds.push(kind);
        }
        keyed.sort();
        table.pk = keyed.into_iter().map(|(_, i)| i).collect();
        if table.cols.is_empty() || table.pk.is_empty() {
            return refuse(format!(
                "UNKNOWN: `{}.{name}` has no columns or no primary key; nothing was written",
                escaped(schema)
            ));
        }
        out.push(table);
    }
    Ok(out)
}

const TAGS: usize = table::LAST as usize + 1;

type Batch = (Vec<Vec<u8>>, Vec<SecureVec>, Vec<SecureVec>);

struct Tally {
    h: Ctx<'static>,
    rows: [i64; TAGS],
    per_table: Vec<i64>,
    heads: i64,
    digest: [u64; 4],
    batch: Batch,
    bytes: usize,
}

// Flushes INSERT batches well below PostgreSQL's i32 parameter length limit and host write bounds.
const BATCH_BYTES: usize = 1 << 20;

// Order-independent set digest via wrapping sum of per-row SHA-256 digests.
fn add(h: Ctx<'_>, digest: &mut [u64; 4], key: &[u8], value: &[u8]) -> Result<(), Stop> {
    let length = (key.len() as u64).to_le_bytes();
    let total = length
        .len()
        .checked_add(key.len())
        .and_then(|n| n.checked_add(value.len()))
        .ok_or_else(|| Stop::Host(Fail::failed(failed::F_LIMIT)))?;
    let mut bytes = SecureVec::with_capacity(total).map_err(overflow)?;
    bytes.extend(&length).map_err(overflow)?;
    bytes.extend(key).map_err(overflow)?;
    bytes.extend(value).map_err(overflow)?;
    let sum = sha256(h, &bytes)?;
    for (limb, word) in digest.iter_mut().zip(sum.as_chunks::<8>().0) {
        *limb = limb.wrapping_add(u64::from_le_bytes(*word));
    }
    Ok(())
}

fn sha256(h: Ctx<'_>, bytes: &[u8]) -> Result<[u8; 32], Stop> {
    let mut digest = Digest::empty();
    h.services()
        .digest_into(Hash::Sha256, bytes, &mut digest)
        .map_err(|e| Stop::Host(Fail::from(e)))?;
    <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
        Stop::Host(Fail::failed_because(
            failed::F_INTERNAL,
            "the host's SHA-256 is not 32 bytes",
        ))
    })
}

fn locator(h: Ctx<'_>, key: &[u8]) -> Result<Vec<u8>, Stop> {
    let mut bytes = Vec::with_capacity(IMPORT_NS.len() + key.len());
    bytes.extend_from_slice(&IMPORT_NS);
    bytes.extend_from_slice(key);
    Ok(sha256(h, &bytes)?.to_vec())
}

// Multi-argument `unnest` must stay unqualified: PostgreSQL rewrites the SQL-standard form to
// per-argument `pg_catalog.unnest`, whereas qualifying it looks up a nonexistent 3-arg function.
const INSERT: &str = "INSERT INTO busbar_persistence_v4.records(locator, namespace, key, value) \
    SELECT l, $2::bytea, k, v FROM unnest($1::bytea[], $3::bytea[], $4::bytea[]) AS t(l, k, v)";

impl Tally {
    fn new(h: Ctx<'static>, tables: usize) -> Self {
        Self {
            h,
            rows: [0; TAGS],
            per_table: vec![0; tables],
            heads: 0,
            digest: [0; 4],
            batch: (Vec::new(), Vec::new(), Vec::new()),
            bytes: 0,
        }
    }
    fn full(&self) -> bool {
        self.bytes >= BATCH_BYTES
    }
    fn push(&mut self, tag: u8, key: SecureVec, value: SecureVec) -> Result<(), Stop> {
        if !crate::native::scan_row_fits(key.len(), value.len()) {
            let name = NAMES.get(usize::from(tag)).copied().unwrap_or("HEAD");
            return refuse(format!(
                "UNKNOWN: R0 table {name} row exceeds the scan reply limit; rolled back, nothing was written"
            ));
        }
        match self.rows.get_mut(usize::from(tag)) {
            Some(n) => *n += 1,
            None => self.heads += 1,
        }
        add(self.h, &mut self.digest, &key, &value)?;
        self.bytes = self
            .bytes
            .saturating_add(32)
            .saturating_add(key.len())
            .saturating_add(value.len());
        self.batch.0.push(locator(self.h, &key)?);
        self.batch.1.push(key);
        self.batch.2.push(value);
        Ok(())
    }
    async fn flush(&mut self, c: &mut Client) -> Result<(), Stop> {
        if !self.batch.1.is_empty() {
            self.bytes = 0;
            let (l, k, v) = std::mem::take(&mut self.batch);
            c.execute(INSERT, &[&l, &&IMPORT_NS[..], &k, &v]).await?;
        }
        Ok(())
    }
}

// Rows per page, so that `PAGE` rows or `BATCH_BYTES` of the widest one bound what a page holds.
fn page_rows(widest: i64) -> usize {
    let widest = usize::try_from(widest).unwrap_or(usize::MAX).max(1);
    (BATCH_BYTES / widest).clamp(1, PAGE)
}

// SQL expression for the wire byte size of a projected row (always non-NULL).
fn row_size_expr(cols: &[&str], kinds: &[u8]) -> String {
    debug_assert_eq!(cols.len(), kinds.len());
    let mut size = format!("{}::bigint", 2 + 4 * cols.len());
    for (col, kind) in cols.iter().zip(kinds) {
        if *kind == b'i' {
            size.push_str(" + 8");
        } else {
            let _ = write!(size, " + coalesce(pg_catalog.octet_length({col}), 0)");
        }
    }
    size
}

// Bytes of the widest projected row as sent (not its compressed tuple size); NULL for no rows.
fn widest_row_sql(schema: &str, table: &str, cols: &[&str], kinds: &[u8]) -> String {
    let size = row_size_expr(cols, kinds);
    format!(
        "SELECT pg_catalog.max({size}) FROM {schema}.{}",
        ident(table)
    )
}

// Row-size split threshold when a table has at least one row >= BATCH_BYTES: PAGE narrow rows
// are guaranteed to fit within BATCH_BYTES.
const NARROW_ROW_LIMIT: usize = BATCH_BYTES / PAGE;

// One unsorted pass over a source table. The tables are locked and the set digest ignores order,
// while a sort would repeat per page: 1.5.5's indexes follow the database's collation.
// When a table has a wide row (>= BATCH_BYTES), narrow and wide rows are read from separate
// cursors so one wide outlier does not force FETCH 1 on all narrow rows.
struct Source {
    cursors: Vec<(String, String)>,
    at: usize,
}

impl Source {
    // `None`: the table is empty.
    async fn open(
        c: &mut Client,
        schema: &str,
        table: &str,
        cols: &[&str],
        kinds: &[u8],
    ) -> Result<Option<Self>, Stop> {
        let sql = widest_row_sql(schema, table, cols, kinds);
        let widest: Option<i64> = c.query_one(&sql, &[]).await?.try_get(0)?;
        let Some(widest) = widest else {
            return Ok(None);
        };
        let mut cursors = Vec::new();
        if usize::try_from(widest).unwrap_or(usize::MAX) >= BATCH_BYTES {
            let size = row_size_expr(cols, kinds);
            let narrow = format!("busbar_copy_{table}_narrow");
            let wide = format!("busbar_copy_{table}_wide");
            c.batch_execute(&format!(
                "DECLARE {narrow} NO SCROLL CURSOR FOR SELECT {} FROM {schema}.{} WHERE ({size}) <= {NARROW_ROW_LIMIT}",
                cols.join(", "),
                ident(table)
            ))
            .await?;
            c.batch_execute(&format!(
                "DECLARE {wide} NO SCROLL CURSOR FOR SELECT {} FROM {schema}.{} WHERE ({size}) > {NARROW_ROW_LIMIT}",
                cols.join(", "),
                ident(table)
            ))
            .await?;
            cursors.push((
                format!("FETCH {PAGE} FROM {narrow}"),
                format!("CLOSE {narrow}"),
            ));
            cursors.push((
                format!("FETCH {} FROM {wide}", page_rows(widest)),
                format!("CLOSE {wide}"),
            ));
        } else {
            // Statements are cached by text, so each table's `FETCH` must be its own text.
            let cursor = format!("busbar_copy_{table}");
            c.batch_execute(&format!(
                "DECLARE {cursor} NO SCROLL CURSOR FOR SELECT {} FROM {schema}.{}",
                cols.join(", "),
                ident(table)
            ))
            .await?;
            cursors.push((
                format!("FETCH {} FROM {cursor}", page_rows(widest)),
                format!("CLOSE {cursor}"),
            ));
        }
        Ok(Some(Self { cursors, at: 0 }))
    }

    // An empty page closes the active cursor and advances to the next; ends when all cursors drain.
    async fn page(&mut self, c: &mut Client, kinds: &[u8]) -> Result<Vec<Vec<V>>, Stop> {
        while let Some((fetch, close)) = self.cursors.get(self.at) {
            let rows = owned(c.query(fetch, &[]).await?, kinds)?;
            if !rows.is_empty() {
                return Ok(rows);
            }
            c.batch_execute(close).await?;
            self.at += 1;
        }
        Ok(Vec::new())
    }
}

async fn copy(c: &mut Client, s: &str, spec: &Spec, out: &mut Tally) -> Result<(), Stop> {
    let Some(mut source) = Source::open(c, s, spec.from, spec.cols, spec.kinds).await? else {
        return Ok(());
    };
    loop {
        let rows = source.page(c, spec.kinds).await?;
        if rows.is_empty() {
            out.flush(c).await?;
            return Ok(());
        }
        for row in &rows {
            let key: Vec<Cell<'_>> = spec.key.iter().map(|i| row[*i].cell()).collect();
            let cells: Vec<Cell<'_>> = row.iter().map(V::cell).collect();
            out.push(
                spec.tag,
                cells::key_secure(spec.tag, &key).map_err(overflow)?,
                cells::value_secure(&cells).map_err(overflow)?,
            )?;
            if out.full() {
                out.flush(c).await?;
            }
        }
    }
}

async fn copy_legacy(
    c: &mut Client,
    s: &str,
    at: usize,
    table: &Legacy,
    out: &mut Tally,
) -> Result<(), Stop> {
    let names: Vec<&str> = table.names.iter().map(String::as_str).collect();
    let (key, value) = head_row_secure(table.name, table.role, table.pk.len(), &names)?;
    out.push(table::HEAD, key, value)?;
    out.flush(c).await?;
    let cols: Vec<&str> = table.cols.iter().map(String::as_str).collect();
    let Some(mut source) = Source::open(c, s, table.name, &cols, &table.kinds).await? else {
        return Ok(());
    };
    loop {
        let rows = source.page(c, &table.kinds).await?;
        if rows.is_empty() {
            out.flush(c).await?;
            return Ok(());
        }
        for row in &rows {
            let (key, value) = table.encode_secure(row)?;
            out.per_table[at] += 1;
            out.push(table::ROW, key, value)?;
            if out.full() {
                out.flush(c).await?;
            }
        }
    }
}

// Pages by unique locator and caps preceding bytes at `BATCH_BYTES` so large rows never accumulate.
fn verification_page_sql(page: usize) -> String {
    format!(
        "SELECT locator, key, value FROM (SELECT locator, key, value, \
         sum(octet_length(key)::bigint + octet_length(value)::bigint) OVER (ORDER BY locator \
         ROWS UNBOUNDED PRECEDING) - (octet_length(key)::bigint + octet_length(value)::bigint) \
         AS ahead FROM busbar_persistence_v4.records WHERE namespace = $1 AND locator > $2 \
         ORDER BY locator LIMIT {page}) p WHERE ahead < {BATCH_BYTES} ORDER BY locator"
    )
}

async fn verify(
    c: &mut Client,
    s: &str,
    tables: &[Legacy],
    out: &Tally,
) -> Result<[i64; TAGS], Stop> {
    let count = |t: &str| format!("SELECT count(*) FROM {s}.{}", ident(t));
    let mut source = [0i64; TAGS];
    for spec in &SPECS {
        source[usize::from(spec.tag)] = c.query_one(&count(spec.from), &[]).await?.try_get(0)?;
    }
    for (table, held) in tables.iter().zip(&out.per_table) {
        let rows: i64 = c.query_one(&count(table.name), &[]).await?.try_get(0)?;
        if rows != *held {
            return refuse(format!(
                "VERIFY: `{}`: {rows} source rows, {held} copied as legacy rows; rolled back, nothing was \
                 written",
                table.name
            ));
        }
        source[usize::from(table::ROW)] += rows;
    }
    let (mut back, mut heads) = (([0i64; TAGS], [0u64; 4]), 0i64);
    let sql = verification_page_sql(PAGE);
    let mut after: Vec<u8> = Vec::new();
    loop {
        let page = c.query(&sql, &[&&IMPORT_NS[..], &after]).await?;
        for row in page {
            let key: &[u8] = row.try_get(1)?;
            let value: &[u8] = row.try_get(2)?;
            let t = usize::from(cells::tag_of(key).unwrap_or(0));
            if t == usize::from(table::HEAD) {
                heads += 1;
            } else {
                back.0[if t < TAGS { t } else { 0 }] += 1;
            }
            add(out.h, &mut back.1, key, value)?;
        }
        // Byte-bounded pages may be shorter than `PAGE`; only an empty page ends iteration.
        match page.last() {
            Some(last) => {
                after.clear();
                after.extend_from_slice(last.try_get(0)?);
            }
            None => break,
        }
    }
    for (t, name) in NAMES.iter().enumerate().skip(1) {
        if source[t] != out.rows[t] || back.0[t] != out.rows[t] {
            return refuse(format!(
                "VERIFY: R0 table {}: {} source rows, {} IMPORT rows written, {} read back; rolled back, \
                 nothing was written",
                name, source[t], out.rows[t], back.0[t]
            ));
        }
    }
    if heads != out.heads || usize::try_from(heads) != Ok(tables.len()) {
        return refuse(format!(
            "VERIFY: {heads} legacy heads read back, {} written, for {} legacy tables; rolled back, nothing \
             was written",
            out.heads,
            tables.len()
        ));
    }
    if back.0[0] != 0 || back.1 != out.digest {
        return refuse(
            "VERIFY: an IMPORT row read back differs from what was converted; rolled \
            back, nothing was written"
                .into(),
        );
    }
    Ok(source)
}

async fn migrate(c: &mut Client, h: Ctx<'static>, schema: &str, db: &str) -> Result<String, Stop> {
    live(c, db, 10).await?;
    let s = ident(schema);
    let all = RELATIONS.iter().map(|(t, _)| format!("{s}.{}", ident(t)));
    let all = all.collect::<Vec<_>>().join(", ");
    // LOCK waits 10s; restore the transaction's 30s bound immediately afterward.
    c.batch_execute(&format!(
        "SET LOCAL lock_timeout = '10s'; LOCK TABLE {all} IN EXCLUSIVE MODE; \
         SET LOCAL lock_timeout = '30s'"
    ))
    .await
    .map_err(|e| legacy_locked(e, LegacyLock::Exclusive))?;
    gate(c, h, &s).await?;
    let tables = legacy(c, schema).await?;
    create_native(c, schema).await?;
    let mut out = Tally::new(h, tables.len());
    for spec in &SPECS {
        copy(c, &s, spec, &mut out).await?;
    }
    for (at, table) in tables.iter().enumerate() {
        copy_legacy(c, &s, at, table, &mut out).await?;
    }
    let source = verify(c, &s, &tables, &out).await?;
    let to = i64::from(PHYSICAL_VERSION);
    // SUMMARY layout: [from_ver, to_ver, (source, emitted, consumed=0) per tag 1..=LAST, 0, 0, digest].
    let mut summary = vec![Cell::Int(6), Cell::Int(to)];
    for (src, rows) in source.iter().zip(&out.rows).skip(1) {
        summary.extend([Cell::Int(*src), Cell::Int(*rows), Cell::Int(0)]);
    }
    let digest: Vec<u8> = out.digest.iter().flat_map(|l| l.to_le_bytes()).collect();
    summary.extend([Cell::Int(0), Cell::Int(0), Cell::Blob(&digest)]);
    let key = cells::key_secure(table::SUMMARY, &[]).map_err(overflow)?;
    let value = cells::value_secure(&summary).map_err(overflow)?;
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
    c.batch_execute(&ddl)
        .await
        .map_err(|e| legacy_locked(e, LegacyLock::AccessExclusive))?;
    live(c, db, 1).await?;
    Ok(migrate_report(schema, &source, &out.rows))
}

#[cfg(test)]
#[path = "tests/r0_rows.rs"]
mod r0_rows;
