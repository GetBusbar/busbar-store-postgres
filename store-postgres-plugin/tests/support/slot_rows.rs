// SPDX-License-Identifier: Apache-2.0
//! The slot-row commit rule (STORE-TRANSACTIONS §2.5, §8) through the actual linked door: the
//! shared SDK conformance cases, the receipt-era refusal and the per-commit statement budget.
use super::*;
use busbar_contract::abi::sdk::store::v4::conformance as cases;
use common::temp_db::TempDb;
use std::time::{Duration, Instant};

/// One real store over its own empty database. The store's clock is the server's
/// `clock_timestamp()`, which a test cannot move.
struct Subject {
    store: LoadedPersistence,
    url: String,
    _database: TempDb,
}
impl Subject {
    fn new(prefix: &str) -> Self {
        let admin = common::postgres_url().expect("owned live PostgreSQL fixture required");
        let database = TempDb::create(&admin, prefix);
        let url = database.url();
        let settings = serde_json::to_vec(&serde_json::json!({ "url": url })).unwrap();
        let store = open(linked(), &settings).expect("the linked store opens");
        Self {
            store,
            url,
            _database: database,
        }
    }
}
impl cases::Subject for Subject {
    fn backend(&self) -> &dyn PersistenceBackend {
        &self.store
    }
    fn slot_rows(&self, writer: [u8; 16]) -> usize {
        let rows: i64 = postgres::Client::connect(&self.url, postgres::NoTls)
            .unwrap()
            .query_one(
                "SELECT count(*) FROM busbar_persistence_v4.slots WHERE writer=$1",
                &[&&writer[..]],
            )
            .unwrap()
            .get(0);
        usize::try_from(rows).unwrap()
    }
    fn jump_clock(&self, _: u64) -> bool {
        false
    }
}

/// 8.1
#[test]
fn slot_detached_original_after_reuse_is_stale() {
    common::run(cases::detached_original_after_reuse(&Subject::new(
        "pg_slot_detached",
    )));
}
/// 8.2
#[test]
fn slot_initialize_lost_reply() {
    common::run(cases::initialize_lost_reply(&Subject::new("pg_slot_init")));
}
/// 8.2b: on postgres the loser's initialization was `Refused`; it is now FENCED.
#[test]
fn slot_initialize_race_lost_reply() {
    common::run(cases::initialize_race_lost_reply(&Subject::new(
        "pg_slot_init_race",
    )));
}
/// 8.2c
#[test]
fn slot_register_race() {
    common::run(cases::register_race(&Subject::new("pg_slot_register")));
}
/// 8.3
#[test]
fn slot_duplicate_and_conflict_replay() {
    common::run(cases::duplicate_and_conflict_replay(&Subject::new(
        "pg_slot_replay",
    )));
}
/// 8.4
#[test]
fn slot_zombie_fenced_in_doubt() {
    common::run(cases::zombie_fenced_in_doubt(&Subject::new(
        "pg_slot_zombie",
    )));
}
/// 8.10: the server clock cannot jump, so only the row bound is proven here.
#[test]
fn slot_no_growth() {
    let subject = Subject::new("pg_slot_growth");
    assert!(!common::run(cases::no_growth(
        &subject,
        cases::NO_GROWTH_COMMITS,
        64
    )));
    let receipts: bool = postgres::Client::connect(&subject.url, postgres::NoTls)
        .unwrap()
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4' AND c.relname='receipts')",
            &[],
        )
        .unwrap()
        .get(0);
    assert!(!receipts, "no receipt table exists");
}
/// 8.11
#[test]
fn slot_clean_exit_and_crash() {
    common::run(cases::clean_exit_and_crash(&Subject::new("pg_slot_exit")));
}

/// The receipt-era table of physical_version 1, as pre-release builds created it.
const RECEIPTS: &str = "CREATE TABLE busbar_persistence_v4.receipts (writer bytea NOT NULL, operation bytea NOT NULL, fingerprint bytea NOT NULL, epoch bytea NOT NULL, observed bytea NOT NULL, result bytea NOT NULL, PRIMARY KEY(writer,operation))";

/// 8.12: a physical_version 1 dataset is refused at open and left untouched.
#[test]
fn receipt_era_dataset_is_refused_at_open_and_untouched() {
    let admin = common::postgres_url().expect("owned live PostgreSQL fixture required");
    let database = TempDb::create(&admin, "pg_receipt_era");
    let url = database.url();
    let settings = serde_json::to_vec(&serde_json::json!({ "url": url })).unwrap();
    drop(open(linked(), &settings).expect("a fresh dataset opens"));
    let mut raw = postgres::Client::connect(&url, postgres::NoTls).unwrap();
    let mut facts: Vec<u8> = raw
        .query_one("SELECT facts FROM busbar_persistence_v4.metadata", &[])
        .unwrap()
        .get(0);
    assert_eq!(
        facts[56..60],
        2u32.to_le_bytes(),
        "this build writes physical_version 2"
    );
    facts[56..60].copy_from_slice(&1u32.to_le_bytes());
    raw.batch_execute("DROP TABLE busbar_persistence_v4.slots")
        .unwrap();
    raw.batch_execute(RECEIPTS).unwrap();
    raw.execute(
        "UPDATE busbar_persistence_v4.metadata SET facts=$1",
        &[&facts],
    )
    .unwrap();
    assert!(
        open(linked(), &settings).is_err(),
        "a receipt-era dataset is refused"
    );
    let after: Vec<u8> = raw
        .query_one("SELECT facts FROM busbar_persistence_v4.metadata", &[])
        .unwrap()
        .get(0);
    assert_eq!(after, facts, "refusal cannot rewrite the dataset");
    let tables: Vec<String> = raw
        .query(
            "SELECT c.relname::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4' AND c.relkind='r' ORDER BY 1",
            &[],
        )
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(tables, ["metadata", "receipts", "records"]);
}

/// Transaction counters of the store's database, read from the administrator database so
/// the measuring session never counts itself.
fn transactions(admin: &mut postgres::Client, name: &str) -> (i64, i64) {
    admin
        .batch_execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
        .unwrap();
    let row = admin
        .query_one(
            "SELECT xact_commit, xact_rollback FROM pg_catalog.pg_stat_database WHERE datname=$1",
            &[&name],
        )
        .unwrap();
    (row.get(0), row.get(1))
}
/// Statistics reach shared memory when a backend idles (at most ~10 s late): wait until
/// two reads 11 s apart agree.
fn settled(admin: &mut postgres::Client, name: &str) -> (i64, i64) {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last = transactions(admin, name);
    loop {
        std::thread::sleep(Duration::from_secs(11));
        let now = transactions(admin, name);
        if now == last {
            return now;
        }
        assert!(Instant::now() < deadline, "statistics never settled");
        last = now;
    }
}
/// Sessions opened to the store's database so far: each new connection is a transaction of its own
/// (diagnostic for the per-commit budget).
fn sessions(admin: &mut postgres::Client, name: &str) -> i64 {
    admin
        .query_one(
            "SELECT sessions FROM pg_catalog.pg_stat_database WHERE datname=$1",
            &[&name],
        )
        .unwrap()
        .get(0)
}
/// Vacuums and analyzes autovacuum has run in the store's database so far, catalogs included
/// (one transaction of `store`; diagnostic for the per-commit budget).
fn autovacuums(store: &mut postgres::Client) -> i64 {
    store
        .query_one(
            "SELECT COALESCE(sum(autovacuum_count + autoanalyze_count), 0)::bigint FROM pg_catalog.pg_stat_all_tables",
            &[],
        )
        .unwrap()
        .get(0)
}
/// Inserted, updated and deleted tuples of the slot table (one transaction of `store`).
fn slot_tuples(store: &mut postgres::Client) -> (i64, i64, i64) {
    let row = store
        .query_one(
            "SELECT pg_catalog.pg_stat_get_tuples_inserted(c.oid), pg_catalog.pg_stat_get_tuples_updated(c.oid), pg_catalog.pg_stat_get_tuples_deleted(c.oid) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4' AND c.relname='slots'",
            &[],
        )
        .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

/// 8.13: a hit-path commit is one transaction holding one slot-row update, and nothing
/// runs after it commits (receipt maintenance used to add a transaction per commit).
#[test]
fn hit_path_commit_is_one_transaction_with_one_slot_update_and_no_post_commit_work() {
    const COMMITS: i64 = 100;
    let admin_url = common::postgres_url().expect("owned live PostgreSQL fixture required");
    let subject = Subject::new("pg_slot_round_trips");
    let name = subject.url.rsplit('/').next().unwrap().to_string();
    let mut admin = postgres::Client::connect(&admin_url, postgres::NoTls).unwrap();
    let mut store = postgres::Client::connect(&subject.url, postgres::NoTls).unwrap();
    // Autovacuum would add its own transactions to the database counters.
    store
        .batch_execute(
            "ALTER TABLE busbar_persistence_v4.records SET (autovacuum_enabled=false); ALTER TABLE busbar_persistence_v4.slots SET (autovacuum_enabled=false)",
        )
        .unwrap();
    common::initialize(&subject.store);
    let at = common::address(9, b"hot");
    let commit = |seq: u64| {
        let candidate = common::prepare(
            &subject.store,
            (u128::from(seq) << 64) | 7,
            vec![],
            vec![common::put(at.clone(), &seq.to_le_bytes())],
        );
        let key = CommitKey::slotted(
            7,
            seq,
            &busbar_contract::caps::SlotSeal::acquire_for_tests(),
        )
        .unwrap();
        assert!(matches!(
            common::run(subject.store.commit(candidate, key)).unwrap(),
            Decision::Applied(_)
        ));
    };
    // First use of the slot creates its row; every later commit is the hit path.
    commit(1);
    let vacuums_before = autovacuums(&mut store);
    let before = settled(&mut admin, &name);
    let sessions_before = sessions(&mut admin, &name);
    // This read is the one store-database transaction inside the window besides the commits.
    let tuples_before = slot_tuples(&mut store);
    for seq in 2..=(COMMITS as u64 + 1) {
        commit(seq);
    }
    let after = settled(&mut admin, &name);
    let sessions_after = sessions(&mut admin, &name);
    let tuples_after = slot_tuples(&mut store);
    let vacuums_after = autovacuums(&mut store);
    assert_eq!(
        after.0 - before.0,
        COMMITS + 1,
        "one transaction per hit-path commit and none after it: {before:?} -> {after:?} (sessions {sessions_before} -> {sessions_after}, autovacuum runs {vacuums_before} -> {vacuums_after})"
    );
    assert_eq!(after.1, before.1, "no hit-path commit rolls back");
    assert_eq!(tuples_after.0, tuples_before.0, "a hit inserts no slot row");
    assert_eq!(
        tuples_after.1 - tuples_before.1,
        COMMITS,
        "one slot update per commit"
    );
    assert_eq!(tuples_after.2, tuples_before.2);
    assert_eq!(cases::Subject::slot_rows(&subject, common::WRITER), 1);
}
