// SPDX-License-Identifier: Apache-2.0
//! LR-118's store cases (`abi::sdk::store::v4::conformance`) over the linked PostgreSQL store, on
//! a private database.
//!
//! The growth case is the shared one at the shared count (`NO_GROWTH_COMMITS` over `NO_GROWTH_PEAK`
//! slots): the writer holds at most that many slot rows after every full cycle.
pub mod common;
use busbar_contract::abi::sdk::store::v4::conformance::{self, Subject};
use busbar_contract::persistence::PersistenceBackend;

struct Postgres {
    url: String,
    store: busbar_plugin_loader::store_v4::LoadedPersistence,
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
            store,
            _database: database,
        }
    }
}

impl Subject for Postgres {
    fn backend(&self) -> &dyn PersistenceBackend {
        &self.store
    }
    /// The writer's slot rows, read by an independent client on a thread of its own (the
    /// blocking client may not run inside a runtime).
    fn slot_rows(&self, writer: [u8; 16]) -> usize {
        let url = self.url.clone();
        std::thread::spawn(move || {
            let rows: i64 = postgres::Client::connect(&url, postgres::NoTls)
                .unwrap()
                .query_one(
                    "SELECT count(*) FROM busbar_persistence_v4.slots WHERE writer=$1",
                    &[&&writer[..]],
                )
                .unwrap()
                .get(0);
            usize::try_from(rows).unwrap()
        })
        .join()
        .unwrap()
    }
    /// This store's code reads no host clock; the server's `clock_timestamp()` is out of reach.
    fn jump_clock(&self, _: u64) -> bool {
        false
    }
}

#[test]
fn postgres_store_slot_rows_do_not_grow_over_commits() {
    let subject = Postgres::fresh("pg_lr118_growth");
    common::run(conformance::no_growth(
        &subject,
        conformance::NO_GROWTH_COMMITS,
        conformance::NO_GROWTH_PEAK,
    ));
}

#[test]
fn postgres_store_clean_exit_leaves_no_rows_and_a_crash_keeps_its_peak() {
    let subject = Postgres::fresh("pg_lr118_exit");
    common::run(conformance::clean_exit_and_crash(&subject));
}
