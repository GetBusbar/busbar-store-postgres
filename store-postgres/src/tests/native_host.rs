// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The existing Store conformance suite through this plugin's real host I/O. The job provisions
//! one empty database per case in BUSBAR_TEST_POSTGRES_CASES_FILE (a JSON object from case id to
//! libpq DSN), plus explicit PEM roots in BUSBAR_TEST_POSTGRES_CA_FILE. No database admin driver
//! or alternate protocol/TLS implementation is embedded here.

use crate::pgwire::{Config, SslMode};
use busbar_plugin_test::sockets::{Limits, Security, SocketTargets, TlsProfile, TrustSource};
use busbar_plugin_test::store::conformance as sdk;
use busbar_plugin_test::store::{
    run_suite, Address, AttemptId, Candidate, CommitKey, Decision, Mutation, NamespaceId,
    PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan, Secret, SelfFenced, StoreCase,
    StoreHarness, CANDIDATE_VERSION,
};
use busbar_plugin_test::FakeNeeds;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

/// The Store suite's eleven cases (`run_suite`), then the native crash case (`crash_host`), each on its own
/// empty database.
const CASES: [&str; 12] = [
    "check", "info", "8.1", "8.2", "8.2b", "8.2c", "8.3", "8.4", "c13", "c20", "atomic", "crash",
];

/// The admitted store over the provisioned databases, and each case's settings bag. None: no
/// databases are provisioned (never in CI).
fn native() -> Option<(StoreHarness, BTreeMap<&'static str, Vec<u8>>)> {
    native_with(&crate::PLUGIN)
}

pub(crate) fn native_with(
    plugin: &'static busbar_plugin_abi::plugin::Plugin,
) -> Option<(StoreHarness, BTreeMap<&'static str, Vec<u8>>)> {
    let Some(path) = std::env::var_os("BUSBAR_TEST_POSTGRES_CASES_FILE") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must provision BUSBAR_TEST_POSTGRES_CASES_FILE for native Store conformance"
        );
        eprintln!(
            "native postgres conformance unexecuted: BUSBAR_TEST_POSTGRES_CASES_FILE is unset"
        );
        return None;
    };
    let bytes = std::fs::read(path).expect("the native postgres case file is readable");
    let dsns: BTreeMap<String, String> = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| panic!("the native postgres case file maps case ids to DSN strings"));
    assert!(
        dsns.len() == CASES.len() && CASES.iter().all(|case| dsns.contains_key(*case)),
        "the native postgres fixture must provision exactly the eleven Store suite cases and the crash case"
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
    let host = StoreHarness::admit(plugin, needs).expect("the Store image admits");
    Some((host, configs))
}

fn case(configs: &BTreeMap<&'static str, Vec<u8>>, case: &str) -> StoreCase {
    StoreCase::new(
        format!("native-{case}"),
        configs
            .get(case)
            .expect("every suite case was provisioned")
            .clone(),
    )
}

#[test]
fn the_store_suite_runs_against_verified_native_postgres_databases() {
    let Some((host, configs)) = native() else {
        return;
    };
    run_suite(&host, |id| case(&configs, id));
}

const NS: [u8; 16] = *b"lean.scan.v1\0\0\0\0";
const WRITER: [u8; 16] = [0xB7; 16];

/// A key longer than the scan index's head, so its order past the head is the statement's own.
fn long_key(tail: u8) -> Vec<u8> {
    let mut key = vec![b'z'; 1100];
    key.push(tail);
    key
}

/// The keys the scan case writes, in key order: three prefixes, an 0xff prefix, and keys longer
/// than the index's head that differ only after it.
fn scan_keys() -> Vec<Vec<u8>> {
    let mut keys: Vec<Vec<u8>> = (0u8..40)
        .map(|n| format!("a/{n:03}").into_bytes())
        .chain((0u8..7).map(|n| format!("b/{n:03}").into_bytes()))
        .chain([b"b".to_vec(), b"c/long-and-short".to_vec()])
        .chain([vec![0xff], vec![0xff, 0x00], vec![0xff, 0xff, 0x01]])
        .chain([long_key(1), long_key(2), long_key(3)])
        .collect();
    keys.sort();
    keys
}

async fn applied(b: &dyn PersistenceBackend, operation: u8, slot: u32, mutations: Vec<Mutation>) {
    let candidate = PreparedCandidate::new(Candidate {
        id: AttemptId {
            dataset: b.info().dataset,
            writer_epoch: 1,
            writer: WRITER,
            execution_epoch: 1,
            operation: [operation; 16],
        },
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations,
        time: None,
        result: Secret::new(Vec::new()),
    })
    .expect("a valid candidate");
    let decision = b
        .commit(candidate, sdk::slot(slot, 1))
        .await
        .expect("a definitive answer");
    assert!(
        matches!(decision, Decision::Applied(_)),
        "commit {operation} did not apply: {decision:?}"
    );
}

/// Every key under `prefix`, read in pages of `page` rows, each page continuing after the last.
async fn scanned(b: &dyn PersistenceBackend, prefix: &[u8], page: usize) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let (mut after, mut generation) = (None, None);
    loop {
        let got = b
            .scan(Arc::new(Scan {
                dataset: b.info().dataset,
                namespace: NamespaceId(NS),
                prefix: prefix.to_vec(),
                after: after.take(),
                generation,
                allow_change: false,
                max_items: page,
                max_bytes: 1 << 20,
            }))
            .await
            .expect("a scan page");
        assert!(
            got.rows.len() <= page,
            "a page holds at most what was asked"
        );
        found.extend(got.rows.into_iter().map(|(address, _)| address.key));
        generation = Some(got.generation);
        match got.next {
            Some(next) => after = Some(next),
            None => return found,
        }
    }
}

/// The scan index (store format 4): a page and a range delete walk one key range of it, and
/// answer exactly what the whole-table statements of format 3 answered. With
/// `BUSBAR_TEST_POSTGRES_REOPEN` set the case writes nothing and reads a store an earlier run
/// left (the proof that a format 3 store, opened by this build, is indexed in place and whole).
#[test]
fn scan_pages_and_range_deletes_answer_in_key_order_whatever_the_key_length() {
    let Some((host, configs)) = native() else {
        return;
    };
    let live = host
        .open(&case(&configs, "check"))
        .expect("the store opens");
    let b = &*live.backend;
    let reopened = std::env::var_os("BUSBAR_TEST_POSTGRES_REOPEN").is_some();
    host.block_on(async {
        let mut keys = scan_keys();
        if reopened {
            // What an earlier run of this case left: its two range deletes applied.
            keys.retain(|k| !(k.starts_with(b"a/") && k.len() == 5) && k.len() != 1101);
        } else {
            // An empty dataset's initialization registers the writer the slotted commits name.
            let init = sdk::initialization(b, WRITER, 1);
            let key = CommitKey::self_fenced(&SelfFenced::check(&init).expect("self-fenced"));
            let decision = b.commit(init, key).await.expect("a definitive answer");
            assert!(matches!(decision, Decision::Applied(_)), "{decision:?}");
            let put = |key: &Vec<u8>| Mutation::Put {
                address: Address {
                    namespace: NS,
                    key: key.clone(),
                },
                value: Secret::new(key.iter().rev().copied().collect()),
            };
            applied(b, 1, 0, keys.iter().map(put).collect()).await;
            // A second value for a key that exists: the upsert at the same address.
            let address = Address {
                namespace: NS,
                key: keys[0].clone(),
            };
            let replacement = b"replacement payload for the existing address".to_vec();
            applied(
                b,
                2,
                1,
                vec![Mutation::Put {
                    address: address.clone(),
                    value: Secret::new(replacement.clone()),
                }],
            )
            .await;
            let read = b
                .read(Arc::new(Read {
                    dataset: b.info().dataset,
                    addresses: vec![address],
                    time: None,
                }))
                .await
                .expect("read the upserted address");
            let ReadResult::Values { values, .. } = read else {
                panic!("an unguarded read returns values");
            };
            assert_eq!(values, vec![Some(Secret::new(replacement))]);
        }
        let with = |prefix: &[u8]| -> Vec<Vec<u8>> {
            keys.iter()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect()
        };
        let long = long_key(0);
        let prefixes: [&[u8]; 9] = [
            b"",
            b"a/",
            b"a/01",
            b"b",
            b"b/",
            b"nothing",
            &[0xff],
            &[0xff, 0xff],
            &long[..1100],
        ];
        for prefix in prefixes {
            for page in [1, 3, 1000] {
                assert_eq!(
                    scanned(b, prefix, page).await,
                    with(prefix),
                    "prefix {prefix:?}, pages of {page}"
                );
            }
        }
        if reopened {
            return;
        }
        // A range delete takes the keys of one prefix and one exact length, and no other.
        applied(
            b,
            3,
            2,
            vec![Mutation::DeleteRange {
                namespace: NamespaceId(NS),
                prefix: b"a/".to_vec(),
                exact_key_length: 5,
            }],
        )
        .await;
        let kept: Vec<Vec<u8>> = keys
            .iter()
            .filter(|k| !(k.starts_with(b"a/") && k.len() == 5))
            .cloned()
            .collect();
        assert_eq!(scanned(b, b"", 7).await, kept);
        applied(
            b,
            4,
            3,
            vec![Mutation::DeleteRange {
                namespace: NamespaceId(NS),
                prefix: long[..1100].to_vec(),
                exact_key_length: 1101,
            }],
        )
        .await;
        let kept: Vec<Vec<u8>> = kept.into_iter().filter(|k| k.len() != 1101).collect();
        assert_eq!(scanned(b, b"", 1000).await, kept);
    });
}
