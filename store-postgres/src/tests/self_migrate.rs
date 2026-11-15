// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT §A9 item 6 (P2): the store migrates its own 1.5.5 data the first time it opens,
//! through the real compiled-in door over a live PostgreSQL (`BUSBAR_TEST_POSTGRES_URL`, a
//! disposable administrator). Every database is created per test and dropped with it. Every
//! connection the test itself holds on a test database is named `busbar-1.6-test`, so the
//! live-writer check, which ignores 1.6.0 connections, never counts it; a session that stands for a
//! running 1.5.5 carries any other name.

use super::{postgres_clock, postgres_io};
use busbar_contract::abi::sdk::store::cells::{self, Cell};
use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
use busbar_plugin_loader::dispatch::{
    load_linked, Bind, ConnTable, Diagnostic, DispatchConfig, Dispatcher, Dropped, EnvelopeSink,
    LinkedRow, Metric, NoSink,
};
use busbar_plugin_loader::store_v4::{Limits, LoadedPersistence};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The advisory key 1.5.5's own `migrate` takes (ASCII `busbar_p`); the 1.6.0 data step takes the
/// same key, so a 1.5.5 booting beside it waits too.
const MIGRATE_KEY: i64 = 0x6275_7362_6172_5f70;
/// What every connection the test holds is called.
const TEST_APP: &str = "busbar-1.6-test";
/// The R0 import namespace.
const IMPORT: &[u8; 16] = b"busbar.import.r0";
/// The nine relations of a 1.5.5 (store-postgres v1.0.6) store.
const RELATIONS: [&str; 9] = [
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

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    struct Wake(std::thread::Thread);
    impl std::task::Wake for Wake {
        fn wake(self: Arc<Self>) {
            self.0.unpark()
        }
    }
    let waker = std::task::Waker::from(Arc::new(Wake(std::thread::current())));
    let mut cx = std::task::Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => return v,
            std::task::Poll::Pending => std::thread::park(),
        }
    }
}

/// The plugin's log records, as the host's envelope sink receives them.
#[derive(Default)]
struct Logs(Mutex<Vec<String>>);
impl EnvelopeSink for Logs {
    fn metric(&self, _: Metric<'_>) {}
    fn diag(&self, d: Diagnostic<'_>) {
        self.0
            .lock()
            .unwrap()
            .push(String::from_utf8_lossy(d.text).into_owned());
    }
    fn dropped(&self, _: Dropped) {}
}

/// Open the store on `url` through the compiled-in door: the open is where the data step runs.
fn open_with(url: &str, sink: Arc<dyn EnvelopeSink>) -> Result<(), String> {
    let dispatcher = Arc::new(Dispatcher::with_services(
        DispatchConfig::default(),
        Arc::new(postgres_clock::PostgresClock),
        busbar_contract::services::test_caller_binding(),
    ));
    let conns = postgres_io::host(dispatcher.conn_waker(), Default::default());
    let row =
        LinkedRow::of_kind::<StoreV4>(crate::door as busbar_contract::abi::mechanism::door::DoorFn)
            .map_err(|e| format!("{e:?}"))?;
    let plugin = load_linked::<StoreV4>(
        &row,
        Bind {
            instance: Arc::from("postgres-self-migrate"),
            max_inflight_cap: 64,
            sink,
            dispatcher: dispatcher.adopter(),
            conns: ConnTable::Host(
                busbar_contract::conn::admissions::AdmissionAuthority::issue(
                    &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
                    conns,
                    Default::default(),
                ),
            ),
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    let settings = format!(r#"{{"url":"{url}"}}"#);
    block_on(LoadedPersistence::open(
        plugin,
        dispatcher,
        settings.as_bytes(),
        Limits {
            descriptor_bytes: 16 * 1024 * 1024,
            output_items: 4096,
            output_bytes: 4 * 1024 * 1024,
            decode_bytes: 8 * 1024 * 1024,
        },
    ))
    .map(drop)
}

fn open(url: &str) -> Result<(), String> {
    open_with(url, Arc::new(NoSink))
}

/// The administrator URL's parts: `postgres://user:password@host:port/db`.
struct Admin {
    user: String,
    password: String,
    at: String,
    url: String,
}
fn admin() -> Admin {
    let url = std::env::var("BUSBAR_TEST_POSTGRES_URL")
        .expect("BUSBAR_TEST_POSTGRES_URL: a disposable PostgreSQL administrator");
    let rest = url.split("://").nth(1).expect("a postgres:// url");
    let (userinfo, rest) = rest.rsplit_once('@').expect("the url names its user");
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let at = rest.split('/').next().unwrap().to_string();
    Admin {
        user: user.into(),
        password: password.into(),
        at,
        url: url.clone(),
    }
}

/// One disposable database (and the roles a test made for it), dropped on drop.
struct Db {
    name: String,
    roles: Vec<String>,
}
impl Db {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let name = format!(
            "{prefix}_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let mut maint = postgres::Client::connect(&admin().url, postgres::NoTls).unwrap();
        maint
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .unwrap();
        Self {
            name,
            roles: Vec::new(),
        }
    }
    /// The plugin's url to this database as `user` (the administrator when `None`), with `query`.
    fn url_as(&self, user: Option<(&str, &str)>, query: &str) -> String {
        let a = admin();
        let (u, p) = user.unwrap_or((a.user.as_str(), a.password.as_str()));
        let sep = if query.is_empty() { "" } else { "?" };
        format!("postgres://{u}:{p}@{}/{}{sep}{query}", a.at, self.name)
    }
    fn url(&self, query: &str) -> String {
        self.url_as(None, query)
    }
    /// A connection of the test's own, as the administrator, named [`TEST_APP`].
    fn raw(&self) -> postgres::Client {
        self.raw_named(None, TEST_APP)
    }
    fn raw_named(&self, user: Option<(&str, &str)>, app: &str) -> postgres::Client {
        let url = format!("{}?application_name={app}", self.url_as(user, ""));
        postgres::Client::connect(&url, postgres::NoTls).unwrap()
    }
    /// A login role with a schema of its own name in this database (the PG15+ `"$user"` setup).
    fn role_with_schema(&mut self) -> String {
        let role = format!("{}_r", self.name);
        let mut raw = self.raw();
        raw.batch_execute(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD 'pw'; GRANT CONNECT, CREATE ON DATABASE {} TO {role}; \
             CREATE SCHEMA {role} AUTHORIZATION {role}",
            self.name
        ))
        .unwrap();
        self.roles.push(role.clone());
        role
    }
}
impl Drop for Db {
    fn drop(&mut self) {
        if let Ok(mut maint) = postgres::Client::connect(&admin().url, postgres::NoTls) {
            let _ = maint.batch_execute(&format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                self.name
            ));
            for role in &self.roles {
                let _ = maint.batch_execute(&format!("DROP ROLE IF EXISTS {role}"));
            }
        }
    }
}

/// The published 1.5.5 fixture (pinned v1.0.6's own dump) as v1.0.6 wrote it: every relation
/// unqualified, so it lands in the session's creation schema.
fn fixture() -> String {
    include_str!("../../tests/fixtures/1.5.5/dump.sql")
        .lines()
        .filter(|l| !l.starts_with("SELECT pg_catalog.set_config('search_path'"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("public.", "")
}

/// Load the fixture into `schema` (created when it is not `public`).
fn load_into(raw: &mut postgres::Client, schema: &str) {
    if schema != "public" {
        raw.batch_execute(&format!("CREATE SCHEMA IF NOT EXISTS {schema}"))
            .unwrap();
    }
    raw.batch_execute(&format!("SET search_path TO {schema}; {}", fixture()))
        .unwrap();
    raw.batch_execute("RESET search_path").unwrap();
}

/// Everything a migration may change: every user relation, the rows of each one outside the
/// native schema, the IMPORT rows and the native store's source schema (its random facts aside).
fn state(raw: &mut postgres::Client) -> Vec<String> {
    let mut out = Vec::new();
    let relations: Vec<(String, String)> = raw
        .query(
            "SELECT n.nspname::text, c.relname::text FROM pg_class c JOIN pg_namespace n ON \
             n.oid = c.relnamespace WHERE c.relkind IN ('r','p') AND n.nspname NOT IN \
             ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' ORDER BY 1, 2",
            &[],
        )
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    for (schema, name) in &relations {
        out.push(format!("relation {schema}.{name}"));
        if schema == "busbar_persistence_v4" {
            continue;
        }
        let rows: String = raw
            .query_one(
                &format!(
                    "SELECT coalesce(string_agg(t::text, E'\\n' ORDER BY t::text), '') FROM \
                     \"{schema}\".\"{name}\" t"
                ),
                &[],
            )
            .unwrap()
            .get(0);
        out.push(rows);
        let checks: String = raw
            .query_one(
                "SELECT coalesce(string_agg(k.conname || ' ' || pg_get_constraintdef(k.oid), ',' \
                 ORDER BY k.conname), '') FROM pg_constraint k JOIN pg_class c ON c.oid = \
                 k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 \
                 AND c.relname = $2",
                &[schema, name],
            )
            .unwrap()
            .get(0);
        out.push(checks);
    }
    if relations
        .iter()
        .any(|(s, n)| s == "busbar_persistence_v4" && n == "records")
    {
        for row in import_rows(raw) {
            out.push(format!("import {} {}", hex(&row.0), hex(&row.1)));
        }
        out.push(format!("source {:?}", source_schema(raw)));
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The IMPORT rows, `(key, value)`, in key order.
fn import_rows(raw: &mut postgres::Client) -> Vec<(Vec<u8>, Vec<u8>)> {
    raw.query(
        "SELECT key, value FROM busbar_persistence_v4.records WHERE namespace = $1 ORDER BY key",
        &[&&IMPORT[..]],
    )
    .unwrap()
    .iter()
    .map(|r| (r.get(0), r.get(1)))
    .collect()
}

fn source_schema(raw: &mut postgres::Client) -> Option<String> {
    raw.query_opt(
        "SELECT source_schema::text FROM busbar_persistence_v4.metadata",
        &[],
    )
    .ok()
    .flatten()
    .map(|r| r.get(0))
}

/// The relations of `schema`.
fn relations_in(raw: &mut postgres::Client, schema: &str) -> Vec<String> {
    raw.query(
        "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relkind IN ('r','p') ORDER BY 1",
        &[&schema],
    )
    .unwrap()
    .iter()
    .map(|r| r.get(0))
    .collect()
}

/// A migrated (or fresh) store in `schema`: the native marker names it, every 1.5.5 relation was
/// renamed `busbar155_<t>` (migrated only), and `busbar_schema` is the stub whose CHECK makes
/// 1.5.5's own open fail.
fn assert_bound_to(raw: &mut postgres::Client, schema: &str, migrated: bool) {
    assert_eq!(source_schema(raw).as_deref(), Some(schema));
    let names = relations_in(raw, schema);
    for t in RELATIONS {
        assert_eq!(
            names.iter().any(|n| *n == format!("busbar155_{t}")),
            migrated,
            "{schema}.busbar155_{t} in {names:?}"
        );
        if t != "busbar_schema" {
            assert!(
                !names.iter().any(|n| n == t),
                "{schema}.{t} left in {names:?}"
            );
        }
    }
    let stub: String = raw
        .query_one(
            "SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k JOIN pg_class c ON c.oid = \
             k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 AND \
             c.relname = 'busbar_schema' AND k.conname = 'busbar_migrated_to_1_6'",
            &[&schema],
        )
        .unwrap()
        .get(0);
    assert_eq!(stub, "CHECK (false)");
    let refused = raw
        .execute(
            &format!("INSERT INTO \"{schema}\".busbar_schema (version) VALUES (6)"),
            &[],
        )
        .expect_err("1.5.5's own final INSERT fails the stub's CHECK");
    assert_eq!(refused.code().map(|c| c.code()), Some("23514"));
}

/// The IMPORT rows of R0 table `tag`.
fn tagged(raw: &mut postgres::Client, tag: u8) -> usize {
    import_rows(raw)
        .iter()
        .filter(|(k, _)| cells::tag_of(k) == Some(tag))
        .count()
}

/// The migration's own connection, while it waits on a lock.
fn waiting(raw: &mut postgres::Client, db: &str) -> Option<i32> {
    raw.query_opt(
        "SELECT pid FROM pg_stat_activity WHERE datname = $1 AND application_name = 'busbar-1.6' \
         AND wait_event_type = 'Lock' LIMIT 1",
        &[&db],
    )
    .unwrap()
    .map(|r| r.get(0))
}

fn wait_for_lock_wait(raw: &mut postgres::Client, db: &str) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(pid) = waiting(raw, db) {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "the data step never waited on the test's lock"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Settings (1): bag' keeps exactly `url`, the one key 1.5.5 read; every other key is dropped with
/// one report line naming it; a current bag is echoed.
#[test]
fn a_1_5_5_bag_keeps_its_url_and_drops_every_other_key_with_a_report_line() {
    use busbar_contract::abi::mechanism::door::Door;
    extern "C" fn raw() -> *const Door {
        crate::door()
    }
    let seal = busbar_contract::plugin::TestKernelSeal;
    let bag = std::collections::BTreeMap::from([
        ("license_key", "lk-1"),
        ("pool_size", "4"),
        ("url", "postgres://u:p@db.internal/busbar?sslmode=require"),
    ]);
    let answer = busbar_plugin_loader::dispatch::migrate::migrate_door(raw, &bag, "1.5.5")
        .expect("the door answers")
        .expect("the store states a settings migration");
    assert_eq!(
        answer.encode().unwrap().expose(&seal).as_slice(),
        br#"{"url":"postgres://u:p@db.internal/busbar?sslmode=require"}"#
    );
    assert_eq!(answer.report.len(), 2, "{:?}", answer.report);
    assert!(
        answer.report[0].contains("`license_key`"),
        "{:?}",
        answer.report
    );
    assert!(
        answer.report[1].contains("`pool_size`"),
        "{:?}",
        answer.report
    );
    assert!(answer.needs.is_empty());
    let current = std::collections::BTreeMap::from([("url", "postgres://u:p@h/d?sslmode=require")]);
    let echoed = busbar_plugin_loader::dispatch::migrate::migrate_door(raw, &current, "1.6.0")
        .unwrap()
        .unwrap();
    assert_eq!(
        echoed.encode().unwrap().expose(&seal).as_slice(),
        br#"{"url":"postgres://u:p@h/d?sslmode=require"}"#
    );
    assert!(echoed.report.is_empty());
}

/// (tls1)(2): `sslmode=prefer`, `allow` and no sslmode to a host that is not loopback are refused
/// with BUSBAR-3142 and a fix the operator can follow, which no longer names the retired flag.
#[test]
fn the_opportunistic_tls_refusal_names_its_fix_and_not_the_retired_flag() {
    for query in ["?sslmode=prefer", "?sslmode=allow", ""] {
        let settings = format!(r#"{{"url":"postgres://u:p@db.internal/busbar{query}"}}"#);
        let Err(e) = crate::settings::parse(settings.as_bytes(), &[]) else {
            panic!("{query}: refused before any dial")
        };
        assert!(e.contains("BUSBAR-3142"), "{query}: {e}");
        assert!(e.contains("sslmode=require"), "{query}: {e}");
        assert!(!e.contains("--migrate-config"), "{query}: {e}");
    }
}

/// (31): a 1.5.5 store created in `"$user"` (the role's own schema, the usual PG15+ setup) migrates
/// in place: the binding, the renames and the stub are all in that schema, and `public` is
/// untouched.
#[test]
fn a_1_5_5_store_in_the_user_schema_migrates_in_place() {
    let mut db = Db::new("selfmig_user");
    let role = db.role_with_schema();
    let mut as_role = db.raw_named(Some((role.as_str(), "pw")), TEST_APP);
    as_role.batch_execute(&fixture()).unwrap();
    let mut raw = db.raw();
    assert_eq!(relations_in(&mut raw, &role).len(), RELATIONS.len());
    open(&db.url_as(Some((role.as_str(), "pw")), "")).expect("the store migrates in place");
    assert_bound_to(&mut raw, &role, true);
    assert_eq!(tagged(&mut raw, cells::table::KEY), 2);
    assert!(relations_in(&mut raw, "public").is_empty());
}

/// (31): a 1.5.5 store whose url carried `options=-c search_path=X` migrates in X.
#[test]
fn a_1_5_5_store_behind_a_search_path_option_migrates_in_place() {
    let db = Db::new("selfmig_opt");
    let mut raw = db.raw();
    load_into(&mut raw, "tenant_x");
    open(&db.url("options=-c%20search_path%3Dtenant_x")).expect("migrates in tenant_x");
    assert_bound_to(&mut raw, "tenant_x", true);
    assert_eq!(tagged(&mut raw, cells::table::KEY), 2);
    assert!(relations_in(&mut raw, "public").is_empty());
}

/// (31): the native store is one per database and bound to the schema it came from. A second
/// deployment whose url resolves to another schema is refused CONFIG naming both, with nothing
/// read or written.
#[test]
fn a_second_deployment_on_another_schema_is_refused_naming_both() {
    let db = Db::new("selfmig_two");
    let mut raw = db.raw();
    load_into(&mut raw, "dep_a");
    raw.batch_execute("CREATE SCHEMA dep_b").unwrap();
    open(&db.url("options=-c%20search_path%3Ddep_a")).expect("the first deployment migrates");
    let before = state(&mut raw);
    let e = open(&db.url("options=-c%20search_path%3Ddep_b"))
        .expect_err("the second deployment is refused");
    assert!(e.contains("CONFIG"), "{e}");
    assert!(e.contains("`dep_a`") && e.contains("`dep_b`"), "{e}");
    assert_eq!(state(&mut raw), before);
}

/// (31): two 1.5.5 deployments that shared one database are stopped before either migrates: a
/// `busbar_schema` in another schema refuses CONFIG naming that schema, nothing written.
#[test]
fn a_busbar_schema_in_another_schema_is_refused_naming_it() {
    let db = Db::new("selfmig_shared");
    let mut raw = db.raw();
    load_into(&mut raw, "dep_a");
    load_into(&mut raw, "dep_b");
    let before = state(&mut raw);
    let e = open(&db.url("options=-c%20search_path%3Ddep_a")).expect_err("refused");
    assert!(e.contains("CONFIG"), "{e}");
    assert!(e.contains("`dep_b`"), "{e}");
    assert_eq!(state(&mut raw), before);
}

/// Fresh (r21) and poison: an empty database gets the native store, bound to its schema, and the
/// `busbar_schema` stub that makes 1.5.5's own open fail.
#[test]
fn an_empty_database_gets_the_native_store_and_the_1_5_5_stub() {
    let db = Db::new("selfmig_fresh");
    open(&db.url("")).expect("a fresh store opens");
    let mut raw = db.raw();
    assert_bound_to(&mut raw, "public", false);
    assert!(import_rows(&mut raw).is_empty());
    open(&db.url("")).expect("and opens again as current");
}

/// Marker verdict (3): a native store written by a newer busbar is refused NEWER; nothing written.
#[test]
fn a_newer_native_store_is_refused_newer() {
    use busbar_contract::abi::sdk::store::v4::metadata;
    let db = Db::new("selfmig_newer");
    open(&db.url("")).unwrap();
    let mut raw = db.raw();
    let facts: Vec<u8> = raw
        .query_one("SELECT facts FROM busbar_persistence_v4.metadata", &[])
        .unwrap()
        .get(0);
    let mut info = metadata::decode(&facts).unwrap();
    info.physical_version += 1;
    let newer = metadata::encode(info).unwrap();
    raw.execute(
        "UPDATE busbar_persistence_v4.metadata SET facts = $1",
        &[&&newer[..]],
    )
    .unwrap();
    let before = state(&mut raw);
    let e = open(&db.url("")).expect_err("refused");
    assert!(e.contains("NEWER"), "{e}");
    assert_eq!(state(&mut raw), before);
}

/// (5): `busbar_schema` with no version row is not a 1.5.5 store (1.5.5 always seeds it): UNKNOWN.
#[test]
fn an_empty_busbar_schema_is_unknown() {
    let db = Db::new("selfmig_stub");
    let mut raw = db.raw();
    raw.batch_execute("CREATE TABLE public.busbar_schema (version BIGINT PRIMARY KEY)")
        .unwrap();
    let before = state(&mut raw);
    let e = open(&db.url("")).expect_err("refused");
    assert!(e.contains("UNKNOWN") && e.contains("busbar_schema"), "{e}");
    assert_eq!(state(&mut raw), before);
}

/// (7): `busbar_schema` 1..=5 is older than 1.5.5. With a table 1.5.5's drop predicate tests the
/// text warns that 1.5.5 would delete the data (E); without, it says to run 1.5.5 once (K).
#[test]
fn a_store_older_than_1_5_5_is_refused_with_the_right_remedy() {
    for (legacy, remedy) in [
        (true, "from before busbar 1.5.0"),
        (false, "start 1.5.5 once"),
    ] {
        let db = Db::new("selfmig_old");
        let mut raw = db.raw();
        raw.batch_execute(
            "CREATE TABLE public.busbar_schema (version BIGINT PRIMARY KEY); INSERT INTO \
             public.busbar_schema VALUES (4)",
        )
        .unwrap();
        if legacy {
            raw.batch_execute("CREATE TABLE public.virtual_keys (id TEXT PRIMARY KEY)")
                .unwrap();
        }
        let before = state(&mut raw);
        let e = open(&db.url("")).expect_err("refused");
        assert!(e.contains("UNSUPPORTED") && e.contains(remedy), "{e}");
        assert_eq!(state(&mut raw), before);
    }
}

/// (11): an idle session on the database that is not a 1.6.0 connection is a live 1.5.5 writer:
/// refused LIVE_WRITER listing it, nothing written.
#[test]
fn an_idle_session_on_the_database_is_a_live_writer() {
    let db = Db::new("selfmig_idle");
    let mut raw = db.raw();
    load_into(&mut raw, "public");
    let mut idle = db.raw_named(None, "busbar-1.5.5");
    let pid: i32 = idle
        .query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0);
    let before = state(&mut raw);
    let e = open(&db.url("")).expect_err("refused");
    assert!(e.contains("LIVE_WRITER"), "{e}");
    assert!(e.contains(&pid.to_string()), "{e}");
    assert_eq!(state(&mut raw), before);
}

/// P2 (5d): a 1.5.5 session that connects after the first live-writer check and before COMMIT is
/// seen by the second check. PostgreSQL loads backend status once per transaction, so the second
/// read sees the new session only because `pg_stat_clear_snapshot()` precedes it.
#[test]
fn a_session_that_connects_after_the_first_check_is_seen_by_the_second() {
    let db = Db::new("selfmig_late");
    let mut raw = db.raw();
    load_into(&mut raw, "public");
    let before = state(&mut raw);
    let mut blocker = db.raw();
    blocker
        .batch_execute("BEGIN; LOCK TABLE public.denylist IN ACCESS EXCLUSIVE MODE")
        .unwrap();
    let url = db.url("");
    let run = std::thread::spawn(move || open(&url));
    wait_for_lock_wait(&mut raw, &db.name);
    let mut late = db.raw_named(None, "busbar-1.5.5");
    let pid: i32 = late
        .query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0);
    blocker.batch_execute("ROLLBACK").unwrap();
    let e = run
        .join()
        .unwrap()
        .expect_err("the second check sees the late session");
    assert!(e.contains("LIVE_WRITER"), "{e}");
    assert!(e.contains(&pid.to_string()), "{e}");
    assert_eq!(state(&mut raw), before);
}

/// (rg1): recoverable 1.5.5 credentials and a host that cannot seal them: the store's open returns
/// the host's refusal unchanged and has written nothing.
#[test]
fn recoverable_rows_and_no_key_refuse_with_nothing_written() {
    fn refuse(_: u64) -> Result<(), &'static str> {
        Err("CONFIG: test host: no at-rest key to seal these")
    }
    assert!(busbar_plugin_loader::dispatch::migrate::install_admit(
        refuse
    ));
    let db = Db::new("selfmig_gate");
    let mut raw = db.raw();
    load_into(&mut raw, "public");
    raw.batch_execute(
        "INSERT INTO public.credentials (id, key_id, kind, slot, public_id, secret, secret_form, \
         created_at, updated_at, revision) VALUES \
         ('c1', 'vk_4f0b2b4954ccf1f562928c9c9fb06a13', 'sigv4', 0, 'AKIATEST1', 'v1:plain:s1', \
         'recoverable', 1, 1, 3), \
         ('c2', 'vk_72f933cc5b48d4eb4b2bda3d1adbb71a', 'sigv4', 0, 'AKIATEST2', 'v1:plain:s2', \
         'recoverable', 1, 1, 4)",
    )
    .unwrap();
    let before = state(&mut raw);
    let e = open(&db.url("")).expect_err("refused by the gate");
    assert!(
        e.contains("CONFIG: test host: no at-rest key to seal these"),
        "{e}"
    );
    assert_eq!(state(&mut raw), before);
}

/// (34): the completed migration reports the store, the arm, the schema it came from and the
/// per-tag counts of the SUMMARY row it wrote (source rows / IMPORT rows).
#[test]
fn the_report_names_the_store_the_arm_the_schema_and_the_summary_counts() {
    let db = Db::new("selfmig_report");
    let mut raw = db.raw();
    load_into(&mut raw, "public");
    let logs = Arc::new(Logs::default());
    open_with(&db.url(""), logs.clone()).expect("migrates");
    let summary = import_rows(&mut raw)
        .into_iter()
        .find(|(k, _)| k.as_slice() == [cells::table::SUMMARY])
        .expect("one SUMMARY row");
    let summary = cells::decode(&summary.1).unwrap();
    assert_eq!(summary.len(), cells::SUMMARY_CELLS);
    let int = |i: usize| match summary[i] {
        Cell::Int(v) => v,
        other => panic!("SUMMARY cell {i}: {other:?}"),
    };
    assert_eq!(int(0), 6, "physical from-version");
    // The fixture: 2 keys, no credential, 1 revision, no denial, 3 windows + 6 ledger rows folded
    // into 3 cells, 4 metering rows, 2 audit rows.
    let expected = [(2, 2), (0, 0), (1, 1), (0, 0), (9, 3), (4, 4), (2, 2)];
    let names = [
        "KEY",
        "CREDENTIAL",
        "REVISION",
        "DENY",
        "USAGE",
        "METERING",
        "AUDIT",
    ];
    let logs = logs.0.lock().unwrap().clone();
    let report = logs
        .iter()
        .find(|l| l.contains("migrated"))
        .unwrap_or_else(|| panic!("no report line in {logs:?}"));
    assert!(report.contains("postgres"), "{report}");
    assert!(report.contains("arm migrate"), "{report}");
    assert!(report.contains("schema `public`"), "{report}");
    for (t, (name, (source, emitted))) in names.iter().zip(expected).enumerate() {
        let at = 2 + 3 * t;
        assert_eq!(
            (int(at), int(at + 1), int(at + 2)),
            (source, emitted, 0),
            "{name}"
        );
        assert!(
            report.contains(&format!("{name} {source}/{emitted}")),
            "{name}: {report}"
        );
    }
}

/// (33): a kill at each step boundary converges on the next boot to the uninterrupted result. For
/// postgres the data step is one transaction, so nothing happened before COMMIT: the store is as
/// 1.5.5 left it, and the next open ends exactly where an uninterrupted one does. The boundaries a
/// test can hold the step at: waiting for the migration lock (before the first check), at the
/// `LOCK` of the 1.5.5 relations (after it), and at the renames (after the native DDL, the convert
/// and the verify).
#[test]
fn a_kill_at_each_step_boundary_converges_on_the_uninterrupted_result() {
    let twin = Db::new("selfmig_twin");
    let mut twin_raw = twin.raw();
    load_into(&mut twin_raw, "public");
    open(&twin.url("")).expect("the uninterrupted migration");
    let expected = state(&mut twin_raw);
    for (boundary, hold) in [
        (
            "the migration lock",
            format!("SELECT pg_advisory_lock({MIGRATE_KEY})"),
        ),
        (
            "the LOCK of the 1.5.5 relations",
            "BEGIN; LOCK TABLE public.denylist IN ACCESS EXCLUSIVE MODE".to_string(),
        ),
        (
            "the renames",
            "BEGIN; SELECT count(*) FROM public.keys".to_string(),
        ),
    ] {
        let db = Db::new("selfmig_kill");
        let mut raw = db.raw();
        load_into(&mut raw, "public");
        let before = state(&mut raw);
        let mut blocker = db.raw();
        blocker.batch_execute(&hold).unwrap();
        let url = db.url("");
        let run = std::thread::spawn(move || open(&url));
        let mut kills = 0;
        let deadline = Instant::now() + Duration::from_secs(60);
        while !run.is_finished() {
            if let Some(pid) = waiting(&mut raw, &db.name) {
                raw.execute("SELECT pg_terminate_backend($1)", &[&pid])
                    .unwrap();
                kills += 1;
            }
            assert!(
                Instant::now() < deadline,
                "{boundary}: the open never ended"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(kills > 0, "{boundary}: the data step never waited there");
        assert!(
            run.join().unwrap().is_err(),
            "{boundary}: the killed open failed"
        );
        assert_eq!(
            state(&mut raw),
            before,
            "{boundary}: nothing happened before COMMIT"
        );
        drop(blocker);
        open(&db.url("")).unwrap_or_else(|e| panic!("{boundary}: the next boot: {e}"));
        let mut after = state(&mut raw);
        let mut want = expected.clone();
        // The two databases differ only by name: the relation list and every row are compared.
        after.retain(|l| !l.starts_with("source"));
        want.retain(|l| !l.starts_with("source"));
        assert_eq!(
            after, want,
            "{boundary}: converged on the uninterrupted result"
        );
        assert_eq!(source_schema(&mut raw).as_deref(), Some("public"));
    }
}
