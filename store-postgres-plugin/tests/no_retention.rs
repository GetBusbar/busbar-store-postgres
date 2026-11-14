// SPDX-License-Identifier: Apache-2.0
//! LR-118's store cases (`abi::sdk::store::v4::conformance`) over the linked PostgreSQL store, on
//! a private database. Red until STORE-TRANSACTIONS N8 deletes the 24 h receipts.
//!
//! The count is exact (every row of every table, noise 0), so the growth case makes
//! `EXACT_COMMITS` (10 000) commits and asserts zero growth: one row per commit would show as
//! exactly 9 000 more, so this is as strict as 1M commits.
mod common;
use busbar_contract::abi::sdk::store::v4::conformance::{self, Subject};
use busbar_contract::persistence::PersistenceBackend;
use std::sync::Arc;

struct Postgres {
    url: String,
    store: Arc<dyn PersistenceBackend>,
    _database: common::temp_db::TempDb,
}

impl Postgres {
    fn fresh(name: &str) -> Self {
        let admin = common::postgres_url().expect("owned live PostgreSQL fixture required");
        let database = common::temp_db::TempDb::create(&admin, name);
        let url = database.url();
        let settings = serde_json::json!({ "url": url }).to_string();
        let store = common::linked(&settings).unwrap();
        Self {
            url,
            store: Arc::new(store),
            _database: database,
        }
    }
}

impl Subject for Postgres {
    fn store(&self) -> Arc<dyn PersistenceBackend> {
        self.store.clone()
    }
    /// Rows across every table of every non-system schema, read by an independent client on a
    /// thread of its own (the blocking client may not run inside a runtime).
    fn retained(&self) -> u64 {
        let url = self.url.clone();
        std::thread::spawn(move || {
            let mut client = postgres::Client::connect(&url, postgres::NoTls).unwrap();
            let tables = client
                .query(
                    "SELECT table_schema, table_name FROM information_schema.tables \
                     WHERE table_type = 'BASE TABLE' \
                     AND table_schema NOT IN ('pg_catalog', 'information_schema')",
                    &[],
                )
                .unwrap();
            let mut rows = 0_u64;
            for table in tables {
                let schema: String = table.get(0);
                let name: String = table.get(1);
                let quote = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
                let n: i64 = client
                    .query_one(
                        &format!("SELECT count(*) FROM {}.{}", quote(&schema), quote(&name)),
                        &[],
                    )
                    .unwrap()
                    .get(0);
                rows += u64::try_from(n).unwrap();
            }
            rows
        })
        .join()
        .unwrap()
    }
    /// After STORE-TRANSACTIONS N8 this store's code reads no host clock; the server's `now()` is
    /// out of reach.
    fn jump(&self, _: std::time::Duration) {}
}

#[test]
fn postgres_store_state_does_not_grow_over_commits() {
    let subject = Postgres::fresh("pg_lr118_growth");
    common::run(conformance::state_does_not_grow_over_commits(&subject));
}

#[test]
fn postgres_store_nothing_changes_after_clock_jump() {
    let subject = Postgres::fresh("pg_lr118_clock");
    common::run(conformance::nothing_changes_after_clock_jump(&subject));
}
