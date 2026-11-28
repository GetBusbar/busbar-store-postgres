// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exact frontend trace of the real preflight and read-only observation. Synthetic dimensions
//! avoid a multi-GiB allocation here; this is not a native database no-effect boundary test.

use super::*;
use crate::pgwire::frontend;
use crate::secure::SecureVec;
use busbar_plugin_sdk::need::{egress, need_flag, ChainBytes};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{endpoint_purpose, Out, Reply, Writer};
use busbar_plugin_test::store::{Accept, StoreCase, StoreHarness};
use busbar_plugin_test::{ConnScript, FakeNeeds};

/// The instance setting the fixture's endpoint is named at (core admits an operator-infrastructure endpoint only when
/// the operator writes it at a declared endpoint setting).
const CONFIG: &[u8] =
    br#"{"url":"postgresql://fixture@capacity.test:5432/fixture?sslmode=disable"}"#;

struct Observe;

impl Open for Observe {
    async fn open(h: &'static Host, _: ChainBytes) -> Result<Self, Fail> {
        let settings = crate::ConnectionSettings::new(
            "host=capacity.test port=5432 user=fixture sslmode=disable",
        )
        .map_err(|_| Fail::failed(failed::F_INTERNAL))?;
        let mut session = Session::open(h, settings.shared())
            .await
            .map_err(|_| Fail::from(Failure::Unavailable))?;
        // These are the exact dimensions of an unrepresentable Put, but not allocated data.
        let fits = session
            .client()
            .bind_representable(
                PUT,
                &[32, 16, 1, i32::MAX as usize],
                &[
                    crate::pgtypes::Type::BYTEA,
                    crate::pgtypes::Type::BYTEA,
                    crate::pgtypes::Type::BYTEA,
                    crate::pgtypes::Type::BYTEA,
                ],
            )
            .await
            .map_err(|_| Fail::from(Failure::Unavailable))?;
        assert!(!fits);
        let observation = capacity_observation(&mut session, info()).await;
        session.close().await;
        assert_eq!(observation?, 123);
        Ok(Self)
    }
    fn check(_: &Host, _: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        ends.open(
            "capacity.test:5432",
            need_flag::TLS_NONE,
            egress::OPERATOR_INFRASTRUCTURE,
        );
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        // Core opens only a store that states FB_ATOMIC_COMMIT (BUSBAR-3180), and this fixture must open: it traces
        // `open`. It writes nothing (every data operation is refused), so no commit of it applies anything in part.
        d.facts(wire::FB_ATOMIC_COMMIT)
            .schema(r#"{"type":"object"}"#)
            .endpoint_path(endpoint_purpose::FETCH, "/url");
    }
}
/// The observation fixture only traces `open`; it serves no data operation, and says so by refusing each one.
fn observation_only() -> Fail {
    Fail::refused_because(
        busbar_plugin_sdk::fail::refused::R_INVALID,
        "the capacity observation fixture serves no data operation",
    )
}

impl busbar_plugin_sdk::Store for Observe {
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
busbar_plugin_sdk::plugin!(Store, Observe, name: "fixture-postgres-capacity-observation");

fn message(tag: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    out.extend_from_slice(&i32::try_from(body.len() + 4).unwrap().to_be_bytes());
    out.extend_from_slice(body);
}

fn prepare(name: &str, sql: &str) -> SecureVec {
    let mut bytes = SecureVec::new();
    frontend::parse(name, sql, std::iter::empty(), &mut bytes).unwrap();
    frontend::describe(b'S', name, &mut bytes).unwrap();
    frontend::sync(&mut bytes);
    bytes
}

fn prepared(types: &[u32], columns: &[(&str, u32)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    message(b'1', &[], &mut bytes);
    let mut params = Vec::new();
    params.extend_from_slice(&u16::try_from(types.len()).unwrap().to_be_bytes());
    for ty in types {
        params.extend_from_slice(&ty.to_be_bytes());
    }
    message(b't', &params, &mut bytes);
    if columns.is_empty() {
        message(b'n', &[], &mut bytes);
    } else {
        let mut body = Vec::new();
        body.extend_from_slice(&u16::try_from(columns.len()).unwrap().to_be_bytes());
        for (name, ty) in columns {
            body.extend_from_slice(name.as_bytes());
            body.push(0);
            body.extend_from_slice(&0_u32.to_be_bytes()); // table oid
            body.extend_from_slice(&0_i16.to_be_bytes()); // attribute
            body.extend_from_slice(&ty.to_be_bytes());
            body.extend_from_slice(&(-1_i16).to_be_bytes()); // variable size
            body.extend_from_slice(&(-1_i32).to_be_bytes()); // type modifier
            body.extend_from_slice(&0_i16.to_be_bytes()); // Parse description format
        }
        message(b'T', &body, &mut bytes);
    }
    message(b'Z', b"I", &mut bytes);
    bytes
}

fn script(facts: &[u8], now: i64, types: &[u32]) -> ConnScript {
    let mut startup = SecureVec::new();
    frontend::startup_message(
        [
            ("client_encoding", "UTF8"),
            ("user", "fixture"),
            ("application_name", crate::pgwire::APPLICATION_NAME),
        ],
        &mut startup,
    )
    .unwrap();
    let mut welcome = Vec::new();
    message(b'R', &0_i32.to_be_bytes(), &mut welcome);
    message(b'Z', b"I", &mut welcome);
    let mut bind = SecureVec::new();
    frontend::bind(
        "",
        "s2",
        std::iter::empty::<i16>(),
        std::iter::empty::<()>(),
        |(), _| Ok(crate::pgtypes::IsNull::No),
        std::iter::once(1_i16),
        &mut bind,
    )
    .unwrap_or_else(|_| panic!("clock Bind encodes"));
    frontend::execute("", 0, &mut bind).unwrap();
    frontend::sync(&mut bind);
    let mut result = Vec::new();
    message(b'2', &[], &mut result);
    let mut row = Vec::new();
    row.extend_from_slice(&3_i16.to_be_bytes());
    for value in [&[1_u8][..], facts, &now.to_be_bytes()[..]] {
        row.extend_from_slice(&i32::try_from(value.len()).unwrap().to_be_bytes());
        row.extend_from_slice(value);
    }
    message(b'D', &row, &mut result);
    message(b'C', b"SELECT 1\0", &mut result);
    message(b'Z', b"I", &mut result);
    // Any BEGIN, slot placeholder, mutation Bind, generation or COMMIT is an unexpected write.
    ConnScript::new()
        .expect(&startup)
        .reply(&welcome)
        .expect(&prepare("s1", PUT))
        .reply(&prepared(types, &[]))
        .expect(&prepare("s2", BOUND_CLOCK))
        .reply(&prepared(
            &[],
            &[("singleton", 16), ("facts", 17), ("now", 20)],
        ))
        .expect(&bind)
        .reply(&result)
}

#[test]
fn capacity_preflight_and_bound_clock_emit_no_begin_or_mutation() {
    for (authority, now, succeeds) in [
        ([3; 16], 123, true),
        ([5; 16], 123, false),
        ([3; 16], -1, false),
    ] {
        let mut metadata_info = info();
        metadata_info.authority = authority;
        let facts = metadata::encode(&metadata_info).unwrap();
        let mut needs = FakeNeeds::new();
        needs.conn("capacity.test:5432", script(&facts, now, &[17; 4]));
        let host = StoreHarness::admit(&PLUGIN, needs).unwrap();
        let mut case = StoreCase::new("capacity-observation", CONFIG.to_vec());
        case.limits.accept = Accept(Accept::PLAINTEXT);
        let opened = host.open(&case);
        assert_eq!(
            opened.is_ok(),
            succeeds,
            "authority {authority:?}, clock {now}: {:?}",
            opened.as_ref().err()
        );
        assert_eq!(host.needs().seen().len(), 1, "one native connection");
    }
}

#[test]
fn capacity_preflight_does_not_classify_a_changed_native_parameter_type() {
    let facts = metadata::encode(&info()).unwrap();
    let mut needs = FakeNeeds::new();
    // The locator is no longer bytea. This is a statement/schema error, not capacity.
    needs.conn("capacity.test:5432", script(&facts, 123, &[20, 17, 17, 17]));
    let host = StoreHarness::admit(&PLUGIN, needs).unwrap();
    let mut case = StoreCase::new("capacity-type-mismatch", CONFIG.to_vec());
    case.limits.accept = Accept(Accept::PLAINTEXT);
    assert!(host.open(&case).is_err());
}
