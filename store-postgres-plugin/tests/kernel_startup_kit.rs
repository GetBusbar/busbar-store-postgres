// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel's store kit (STORE-STARTUP-KIT, decision 190 item 2) over the actual PostgreSQL
//! store: Startup conformance from the pinned core, run against this store through its linked
//! door on a live server.
pub mod common;
use busbar_contract::persistence::PersistenceBackend;
use busbar_contract::records::VirtualKey;
use busbar_kernel::persistence::facade::{CoreStore, Limits as CoreLimits};
use busbar_kernel::persistence::first_start::Binding;
use busbar_kernel::persistence::startup::{Progress, Startup};
use busbar_kernel::persistence::store_kit::{self, Fixture};
use busbar_plugin_loader::dispatch::kinds::store_v4::StoreV4;
use busbar_plugin_loader::dispatch::{load_linked, LinkedRow};
use busbar_plugin_loader::store_v4::LoadedPersistence;
use common::temp_db::TempDb;
use std::sync::Arc;
use std::time::Duration;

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

fn admission_limits() -> CoreLimits {
    CoreLimits {
        pending_operations: 1024,
        conflict_retries: 8,
        scan_items: 128,
        scan_bytes: 1024 * 1024,
    }
}

/// Drive one kernel Startup on `backend` to admission, as the kit's own cases do.
async fn admitted(backend: Arc<dyn PersistenceBackend>, initialize_empty: bool) -> Arc<CoreStore> {
    let mut startup = Startup::new(backend, admission_limits(), initialize_empty)
        .expect("the kernel accepts the store's facts");
    for _ in 0..32 {
        match startup.advance().await {
            Ok(Progress::Admitted) => return startup.store().expect("an admitted store"),
            Ok(Progress::Advanced) => {}
            Ok(Progress::Pending) => tokio::time::sleep(Duration::from_millis(50)).await,
            other => panic!("admission answered {other:?}"),
        }
    }
    panic!("not admitted within 32 steps")
}

/// ADM-04 (ADMIN-API-1.6 §4) stores a key's rotation count and time and its migration origin on
/// the key row. A key the kernel writes through this store reads back whole, from the writing
/// instance and from a second store instance on the same dataset (a restart). A key never
/// rotated is written without the three fields, the exact pre-ADM-04 row shape, and reads back
/// as 0/None/None.
async fn rotated_key_round_trip<F: Fixture>(fixture: &F) {
    let dataset = fixture.fresh().await;
    let first = admitted(fixture.open(&dataset).await, true).await;
    let proof = first
        .first_start()
        .expect("the first writer holds the first start");
    let plan = vec![Binding {
        instance: "kit".into(),
        digest: [7; 32],
    }];
    assert_eq!(proof.freeze(plan).await, Ok(Progress::Advanced));
    assert_eq!(proof.complete("kit").await, Ok(Progress::Advanced));
    assert_eq!(proof.publish().await, Ok(Progress::Advanced));
    let rotated = VirtualKey {
        id: "rotated-twice".into(),
        generation_hash: "binding:rotated-twice:g3".into(),
        name: "rotated twice".into(),
        enabled: true,
        created_at: 1_700_000_000,
        rotated_at: Some(1_700_000_600),
        rotation_count: 2,
        migrated_from: Some("x".into()),
        ..Default::default()
    };
    let never = VirtualKey {
        id: "never-rotated".into(),
        generation_hash: "binding:never-rotated:g1".into(),
        name: "never rotated".into(),
        enabled: true,
        created_at: 1_700_000_000,
        ..Default::default()
    };
    for key in [&rotated, &never] {
        first
            .identity()
            .put_key(key)
            .await
            .expect("the kernel writes the key through the store");
    }
    let second = admitted(fixture.open(&dataset).await, false).await;
    for core in [&first, &second] {
        for key in [&rotated, &never] {
            let read = core
                .identity()
                .get_key(&key.id)
                .await
                .expect("the store answers the read")
                .expect("the key is stored");
            assert_eq!(
                read,
                VirtualKey {
                    revision: read.revision,
                    ..key.clone()
                }
            );
        }
        let read = core
            .identity()
            .get_key(&never.id)
            .await
            .expect("the store answers the read")
            .expect("the key is stored");
        assert_eq!(
            (read.rotation_count, read.rotated_at, read.migrated_from),
            (0, None, None)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rotated_key_round_trips_through_the_store() {
    let Some(admin) = common::postgres_url() else {
        return;
    };
    rotated_key_round_trip(&Postgres { admin }).await
}
