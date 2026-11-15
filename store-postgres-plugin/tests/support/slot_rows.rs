// SPDX-License-Identifier: Apache-2.0
//! The slot-row commit rule (STORE-TRANSACTIONS §2.5, §8) through the actual linked door: the
//! shared SDK conformance cases, and the receipt-era refusal. The per-commit transaction budget (pg_stat counters) is a QA case.
use super::*;
use busbar_contract::abi::sdk::store::v4::conformance as cases;
use common::temp_db::TempDb;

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
        cases::NO_GROWTH_PEAK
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
