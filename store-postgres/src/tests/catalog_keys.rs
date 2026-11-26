// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//! Exercise the migration's actual catalog reader over the CI PostgreSQL connection.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{Out, Reply};
use busbar_plugin_abi::Store;

struct CatalogKeys(crate::PostgresStore);

impl Open for CatalogKeys {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let parsed = config
            .with(crate::settings::parse)
            .expect("fixture settings");
        let mut session = crate::Session::open(h, parsed.store.shared())
            .await
            .expect("fixture connection");
        session
            .client()
            .batch_execute(
                "BEGIN; \
                 CREATE TEMP TABLE keys (id bigint PRIMARY KEY, payload text) ON COMMIT DROP; \
                 CREATE TEMP TABLE usage_ledger (first bigint, second bigint, payload text, \
                   PRIMARY KEY (second, first) INCLUDE (payload)) ON COMMIT DROP; \
                 CREATE TEMP TABLE usage_metering (id bigint PRIMARY KEY) ON COMMIT DROP; \
                 CREATE TEMP TABLE usage_windows (id bigint PRIMARY KEY) ON COMMIT DROP",
            )
            .await
            .expect("temporary legacy tables");
        let row = session
            .client()
            .query_one(
                "SELECT nspname::text FROM pg_catalog.pg_namespace WHERE oid = pg_my_temp_schema()",
                &[],
            )
            .await
            .expect("temporary schema");
        let schema: String = row.try_get(0).unwrap();
        assert_verification_walk_uses_the_locator_index(session.client()).await;
        let tables = super::legacy(session.client(), &schema)
            .await
            .unwrap_or_else(|_| panic!("single-column primary keys must be accepted"));
        let keys = tables.iter().find(|t| t.name == "keys").unwrap();
        assert_eq!(keys.pk, [0], "retain the first and only key member");
        let ledger = tables.iter().find(|t| t.name == "usage_ledger").unwrap();
        assert_eq!(ledger.names, ["first", "second", "payload"]);
        assert_eq!(ledger.pk, [1, 0], "key order excludes the INCLUDE column");
        let values = vec![
            super::V::I(11),
            super::V::I(22),
            super::V::T("extra".into()),
        ];
        let (key, _) = ledger.encode(&values);
        assert_eq!(
            key,
            crate::cells::key(
                crate::cells::table::ROW,
                &[
                    crate::cells::Cell::Text("usage_ledger"),
                    crate::cells::Cell::Int(22),
                    crate::cells::Cell::Int(11),
                ],
            ),
        );
        session
            .client()
            .batch_execute("ROLLBACK")
            .await
            .expect("fixture cleanup");
        session.close().await;
        crate::PostgresStore::open(h, config).await.map(Self)
    }

    fn check(h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        crate::PostgresStore::check(h, config, ends)
    }

    fn describe(d: &mut Describe<'_>) {
        crate::PostgresStore::describe(d);
    }
}

/// The import digest is order-independent. The verification cursor can follow the primary
/// key without sorting the complete import namespace for each page.
async fn assert_verification_walk_uses_the_locator_index(c: &mut crate::pgwire::Client) {
    c.batch_execute(
        "CREATE TEMP TABLE verify_records (locator bytea PRIMARY KEY, namespace bytea NOT NULL, \
         key bytea NOT NULL, value bytea NOT NULL) ON COMMIT DROP; \
         INSERT INTO verify_records VALUES ('1','i','c','C'),('2','i','a','A'),('3','i','b','B'); \
         SET LOCAL enable_seqscan=off; SET LOCAL enable_bitmapscan=off",
    )
    .await
    .expect("indexed temporary records");
    let sql = super::verification_page_sql(2)
        .replace("busbar_persistence_v4.records", "pg_temp.verify_records");
    let ns = b"i".as_slice();
    let mut after = Vec::<u8>::new();
    let explain = format!("EXPLAIN (COSTS OFF) {sql}");
    let plan = c
        .query(&explain, &[&ns, &after])
        .await
        .expect("verification plan");
    let nodes: Vec<&str> = plan.iter().map(|row| row.try_get(0).unwrap()).collect();
    assert!(
        nodes
            .iter()
            .any(|line| line.contains("verify_records_pkey")),
        "{nodes:?}"
    );
    assert!(nodes.iter().all(|line| !line.contains("Sort")), "{nodes:?}");
    let mut values = Vec::new();
    for _ in 0..2 {
        let rows = c
            .query(&sql, &[&ns, &after])
            .await
            .expect("verification page");
        for row in rows {
            after = row.try_get(0).unwrap();
            values.push((
                row.try_get::<_, Vec<u8>>(1).unwrap(),
                row.try_get::<_, Vec<u8>>(2).unwrap(),
            ));
        }
    }
    assert_eq!(
        values,
        [
            (b"c".to_vec(), b"C".to_vec()),
            (b"a".to_vec(), b"A".to_vec()),
            (b"b".to_vec(), b"B".to_vec())
        ]
    );
}

impl Store for CatalogKeys {
    async fn read(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        self.0.read(h, req).await
    }
    async fn scan(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        self.0.scan(h, req).await
    }
    async fn commit(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        self.0.commit(h, req).await
    }
    async fn clock(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        self.0.clock(h, req).await
    }
    fn info(&self, h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        self.0.info(h, out)
    }
}

busbar_plugin_abi::plugin!(Store, CatalogKeys);

#[test]
fn legacy_catalog_preserves_all_key_members_in_index_order() {
    let Some((host, configs)) = crate::tests::native_host::native_with(&PLUGIN) else {
        return;
    };
    let case = busbar_plugin_test::store::StoreCase::new("native-check", configs["check"].clone());
    let live = host
        .open(&case)
        .expect("catalog assertions and normal store open");
    drop(live);
    host.finish().expect("no unfinished fixture operations");
}
