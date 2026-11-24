// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Inspect the actual SQL projection over tiny session-local records, before page decoding.
//! This catches excess payload buffered by the wire client even when the public page is small.

use super::*;
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{Out, Reply, Writer};
use busbar_plugin_test::store::StoreCase;

struct Observe;

impl Open for Observe {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settings = config
            .with(crate::settings::parse)
            .map_err(|_| Fail::failed(failed::F_INTERNAL))?;
        let mut session = Session::open(h, settings.store.shared())
            .await
            .map_err(|_| Fail::from(Failure::Unavailable))?;
        session.client().batch_execute(
            "CREATE TEMP TABLE scan_records (namespace bytea NOT NULL, key bytea NOT NULL, value bytea NOT NULL);
             INSERT INTO scan_records VALUES (decode('01','hex'), '', ''), (decode('01','hex'), 'a', 'bb'), (decode('01','hex'), 'b', 'cc'), (decode('01','hex'), 'c', 'dd')"
        ).await.expect("session-local scan records");
        let sql = SCAN.replace("busbar_persistence_v4.records", "pg_temp.scan_records");
        // limit includes one lookahead. The budget also covers a real zero-byte row.
        for (limit, budget, expected, payload, sentinel) in [
            (101i64, "3", 3, 3, true),
            (2, "100", 2, 0, true),
            (101, "2", 2, 0, true),
            (101, "18446744073709551615", 4, 9, false),
        ] {
            let namespace: &[u8] = &[1];
            let empty: &[u8] = b"";
            let upper = upper_head(empty);
            let upper_slice = &upper[..];
            let resume = false;
            let mut params: Vec<Param<'_>> = vec![
                &namespace,
                &empty,
                &upper_slice,
                &empty,
                &resume,
                &empty,
                &limit,
            ];
            // The regression can be committed before the fix changes the bind shape.
            if sql.contains("$8") {
                params.push(&budget);
            }
            let rows = session
                .client()
                .query(&sql, &params)
                .await
                .expect("scan projection");
            assert_eq!(rows.len(), expected, "one sentinel at the first bound");
            let mut bytes = 0;
            for (i, row) in rows.iter().enumerate() {
                let key: Option<&[u8]> = row.try_get(0).expect("nullable key");
                let value: Option<&[u8]> = row.try_get(1).expect("nullable value");
                if sentinel && i + 1 == rows.len() {
                    assert!(
                        key.is_none() && value.is_none(),
                        "both overrun payloads are masked"
                    );
                } else {
                    let (key, value) = (key.expect("accepted key"), value.expect("accepted value"));
                    if i == 0 {
                        assert!(
                            key.is_empty() && value.is_empty(),
                            "zero bytes are a real row"
                        );
                    }
                    bytes += key.len() + value.len();
                }
            }
            assert_eq!(
                bytes, payload,
                "wire payload obeys the page's byte and row bounds"
            );
        }
        session
            .client()
            .batch_execute("DROP TABLE pg_temp.scan_records")
            .await
            .expect("remove the session-local fixture before returning the connection");
        session.close().await;
        Ok(Self)
    }
    fn check(h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        <crate::door::PostgresStore as Open>::check(h, config, ends)
    }
    fn describe(d: &mut Describe<'_>) {
        <crate::door::PostgresStore as Open>::describe(d);
    }
}

fn observation_only() -> Fail {
    Fail::refused_because(
        refused::R_INVALID,
        "the scan projection fixture serves no data operation",
    )
}
impl busbar_plugin_abi::Store for Observe {
    async fn read(&self, _: &'static Host, _: ChainBytes) -> Result<Reply, Fail> {
        Err(observation_only())
    }
    async fn scan(&self, _: &'static Host, _: ChainBytes) -> Result<Reply, Fail> {
        Err(observation_only())
    }
    async fn commit(&self, _: &'static Host, _: ChainBytes) -> Result<Reply, Fail> {
        Err(observation_only())
    }
    async fn clock(&self, _: &'static Host, _: ChainBytes) -> Result<Reply, Fail> {
        Err(observation_only())
    }
    fn info(&self, _: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(wire::tag::INFO, &info().rec())?;
        Ok(())
    }
}
busbar_plugin_abi::plugin!(Store, Observe, name: "fixture-postgres-scan-projection");

#[test]
fn scan_wire_result_masks_the_first_overrun_and_omits_the_remaining_payload() {
    let Some((host, configs)) = crate::tests::native_host::native_with(&PLUGIN) else {
        return;
    };
    let case = StoreCase::new("scan-projection", configs["check"].clone());
    host.open(&case)
        .expect("the scan projection observation succeeds");
}
