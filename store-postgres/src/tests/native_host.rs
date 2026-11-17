// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The existing Store conformance suite through this plugin's real host I/O. The job provisions
//! one empty database per case in BUSBAR_TEST_POSTGRES_CASES_FILE (a JSON object from case id to
//! libpq DSN), plus explicit PEM roots in BUSBAR_TEST_POSTGRES_CA_FILE. No database admin driver
//! or alternate protocol/TLS implementation is embedded here.

use crate::pgwire::{Config, SslMode};
use busbar_plugin_test::sockets::{Limits, Security, SocketTargets, TlsProfile, TrustSource};
use busbar_plugin_test::store::{run_suite, StoreCase, StoreHarness};
use busbar_plugin_test::FakeNeeds;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

const CASES: [&str; 10] = [
    "check", "info", "8.1", "8.2", "8.2b", "8.2c", "8.3", "8.4", "c13", "c20",
];

#[test]
fn the_store_suite_runs_against_verified_native_postgres_databases() {
    let Some(path) = std::env::var_os("BUSBAR_TEST_POSTGRES_CASES_FILE") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must provision BUSBAR_TEST_POSTGRES_CASES_FILE for native Store conformance"
        );
        eprintln!(
            "native postgres conformance unexecuted: BUSBAR_TEST_POSTGRES_CASES_FILE is unset"
        );
        return;
    };
    let bytes = std::fs::read(path).expect("the native postgres case file is readable");
    let dsns: BTreeMap<String, String> = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| panic!("the native postgres case file maps case ids to DSN strings"));
    assert!(
        dsns.len() == CASES.len() && CASES.iter().all(|case| dsns.contains_key(*case)),
        "the native postgres fixture must provision exactly the ten Store suite cases"
    );
    let ca = std::env::var_os("BUSBAR_TEST_POSTGRES_CA_FILE")
        .expect("native postgres conformance requires BUSBAR_TEST_POSTGRES_CA_FILE");
    let roots_pem = std::fs::read_to_string(ca).expect("the test postgres CA file is readable PEM");
    let mut targets = SocketTargets::new(Limits {
        connect: Duration::from_secs(10),
        io: Duration::from_secs(30),
        live: 64,
        idle: 64,
        idle_lifetime: Duration::from_secs(30),
        read: 64 * 1024,
    })
    .unwrap();
    let mut databases = BTreeSet::new();
    let mut configs = BTreeMap::new();
    for case in CASES {
        let dsn = &dsns[case];
        let config = Config::parse(dsn)
            .unwrap_or_else(|_| panic!("native postgres case {case} has an invalid DSN"));
        assert!(
            config.ssl == SslMode::Require && config.endpoints.len() == 1,
            "native postgres case {case} must select one verified TLS endpoint"
        );
        let endpoint = &config.endpoints[0];
        assert!(!endpoint.unix, "native postgres fixtures require TCP TLS");
        let address = endpoint
            .address
            .parse::<std::net::SocketAddr>()
            .unwrap_or_else(|_| panic!("native postgres case {case} needs a numeric hostaddr"));
        let database = config
            .dbname
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| panic!("native postgres case {case} must name its empty database"));
        assert!(
            databases.insert((address, database.to_owned())),
            "native postgres cases must use distinct empty databases"
        );
        let name = format!("native-{case}");
        targets
            .allow(
                &name,
                address,
                Security::Tls(TlsProfile {
                    server_name: endpoint.name.clone(),
                    alpn: Vec::new(),
                    trust: TrustSource::Explicit {
                        roots_pem: roots_pem.clone(),
                    },
                    client: None,
                }),
            )
            .expect("the native postgres target has explicit loopback TLS trust");
        configs.insert(
            case,
            serde_json::to_vec(&serde_json::json!({ "url": dsn })).unwrap(),
        );
    }
    let needs = FakeNeeds::new()
        .with_sockets(targets)
        .expect("native postgres sockets do not overlap scripted connections");
    let host = StoreHarness::admit(&crate::PLUGIN, needs).expect("the Store image admits");
    run_suite(&host, |case| {
        StoreCase::new(
            format!("native-{case}"),
            configs
                .get(case)
                .expect("every suite case was provisioned")
                .clone(),
        )
    });
}
