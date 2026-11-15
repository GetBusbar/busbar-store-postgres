// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel's store kit (STORE-STARTUP-KIT, decision 190 item 2) over the actual PostgreSQL
//! store: Startup conformance from the pinned core, run against this store through its linked
//! door on a live server.
pub mod common;
use busbar_contract::persistence::PersistenceBackend;
use busbar_kernel::persistence::store_kit::{self, Fixture};
use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
use busbar_plugin_loader::dispatch::{load_linked, LinkedRow};
use busbar_plugin_loader::store_v4::LoadedPersistence;
use common::temp_db::TempDb;
use std::sync::Arc;

/// One case's own database. The helper's `postgres` client runs its own runtime, so creating and
/// dropping the database both happen off the kit's runtime.
struct Dataset {
    database: Option<TempDb>,
    settings: Vec<u8>,
}

impl Drop for Dataset {
    fn drop(&mut self) {
        let database = self.database.take();
        std::thread::scope(|scope| {
            scope.spawn(move || drop(database));
        });
    }
}

/// Every case gets a new database on the live server; every handle is a new store instance with
/// its own connection host on that database.
struct Postgres {
    admin: String,
}

#[async_trait::async_trait]
impl Fixture for Postgres {
    type Dataset = Dataset;
    async fn fresh(&self) -> Dataset {
        let admin = self.admin.clone();
        let database = tokio::task::spawn_blocking(move || TempDb::create(&admin, "pg_kit"))
            .await
            .expect("create the case's database");
        let settings = serde_json::to_vec(&serde_json::json!({ "url": database.url() }))
            .expect("PostgreSQL settings encode");
        Dataset {
            database: Some(database),
            settings,
        }
    }
    async fn open(&self, dataset: &Dataset) -> Arc<dyn PersistenceBackend> {
        let dispatcher = common::dispatcher();
        let row = LinkedRow::of_kind::<StoreV4>(
            busbar_store_postgres::door as busbar_contract::abi::mechanism::door::DoorFn,
        )
        .expect("the linked PostgreSQL door states its kind");
        let plugin = load_linked::<StoreV4>(&row, common::bind(&dispatcher))
            .expect("the linked PostgreSQL door loads");
        Arc::new(
            LoadedPersistence::open(plugin, dispatcher, &dataset.settings, common::limits())
                .await
                .expect("the PostgreSQL store opens the case's database"),
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn kernel_startup_kit() {
    let Some(admin) = common::postgres_url() else {
        return;
    };
    store_kit::run(&Postgres { admin }).await
}
