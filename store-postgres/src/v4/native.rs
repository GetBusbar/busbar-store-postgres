// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::pgwire::{Answer, Param, Row, Stmt, Transaction};
use busbar_contract::abi::sdk::store::v4::metadata;
/// Physical format: records plus one row per (writer, slot) (STORE-TRANSACTIONS §2.6).
/// A receipt-era dataset is refused at open (§2.9).
pub(super) use busbar_contract::abi::sdk::store::v4::slot::PHYSICAL_VERSION;
use busbar_contract::abi::sdk::store::v4::slot::{self as sdk_slot, Verdict};
use busbar_contract::persistence::control;
use std::collections::{BTreeMap, BTreeSet};
pub(super) const SCHEMA: &str = "CREATE SCHEMA busbar_persistence_v4;
CREATE TABLE busbar_persistence_v4.metadata (singleton boolean PRIMARY KEY CHECK(singleton), facts bytea NOT NULL);
CREATE TABLE busbar_persistence_v4.records (locator bytea PRIMARY KEY, namespace bytea NOT NULL, key bytea NOT NULL, value bytea NOT NULL);
CREATE TABLE busbar_persistence_v4.slots(writer bytea NOT NULL, slot int4 NOT NULL CHECK (slot >= 0), seq int8 NOT NULL, fp bytea NOT NULL, verdict int2 NOT NULL, observed int8 NOT NULL, PRIMARY KEY(writer, slot));";
/// Why an ordinary open failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Open {
    /// A pre-release receipt-era dataset.
    ReceiptEra,
    /// Any other admission failure.
    Failed(Failure),
}
impl From<Failure> for Open {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}
fn db(_: crate::pgwire::Error) -> Failure {
    Failure::Unavailable
}
fn exact<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], Failure> {
    bytes.try_into().map_err(|_| Failure::Corrupt)
}
/// A record's address, borrowed: the namespace and key a lookup reads, with no owned copy.
#[derive(Clone, Copy)]
struct At<'a> {
    namespace: [u8; 16],
    key: &'a [u8],
}
impl<'a> At<'a> {
    fn control(key: &'a [u8]) -> Self {
        Self {
            namespace: control::NAMESPACE.0,
            key,
        }
    }
    let mut bytes = Vec::with_capacity(n);
    bytes.extend_from_slice(&address.namespace);
    bytes.extend_from_slice(&address.key);
    busbar_contract::abi::sdk::digest::sha256(&bytes)
}
// The statements every op runs; one text each, so each is prepared once per connection.
const LOCK_EXCLUSIVE: &str = "SELECT pg_catalog.pg_advisory_xact_lock($1)";
const LOCK_SHARED: &str = "SELECT pg_catalog.pg_advisory_xact_lock_shared($1)";
const SET_DURABLE: &str =
    "SET TRANSACTION ISOLATION LEVEL READ COMMITTED; SET LOCAL synchronous_commit = on";
const DURABLE: &str = "SELECT current_setting('fsync') = 'on' AND current_setting('full_page_writes') = 'on' AND current_setting('synchronous_commit') = 'on' AND NOT pg_catalog.pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'";
const BIND: &str = "SELECT singleton,facts FROM busbar_persistence_v4.metadata";
const NOW: &str = "SELECT floor(extract(epoch FROM pg_catalog.clock_timestamp()))::bigint";
const GET: &str = "SELECT namespace,key,value FROM busbar_persistence_v4.records WHERE locator=$1";
const GET_SHARE: &str =
    "SELECT namespace,key,value FROM busbar_persistence_v4.records WHERE locator=$1 FOR SHARE";
const RECEIPT: &str = "SELECT fingerprint,epoch,observed,result FROM busbar_persistence_v4.receipts WHERE writer=$1 AND operation=$2";
const PUT: &str = "INSERT INTO busbar_persistence_v4.records(locator,namespace,key,value) VALUES($1,$2,$3,$4) ON CONFLICT(locator) DO UPDATE SET value=EXCLUDED.value WHERE records.namespace=EXCLUDED.namespace AND records.key=EXCLUDED.key";
const DELETE: &str =
    "DELETE FROM busbar_persistence_v4.records WHERE locator=$1 AND namespace=$2 AND key=$3";
const DELETE_RANGE: &str = "DELETE FROM busbar_persistence_v4.records WHERE namespace=$1 AND substring(key FROM 1 FOR octet_length($2::bytea))=$2 AND octet_length(key)::numeric=$3::text::numeric";
const WRITE_RECEIPT: &str = "INSERT INTO busbar_persistence_v4.receipts(writer,operation,fingerprint,epoch,observed,result) VALUES($1,$2,$3,$4,$5,$6)";
const SCAN: &str = "SELECT key,value FROM busbar_persistence_v4.records WHERE namespace=$1 AND substring(key FROM 1 FOR octet_length($2::bytea))=$2 AND ($3::bool=false OR key>$4) ORDER BY key LIMIT $5";
const CONTROL_KEYS: &str = "SELECT key FROM busbar_persistence_v4.records WHERE namespace=$1";

/// A pipeline's answers ([`crate::pgwire::Client::pipeline`]), read in statement order.
type Answers = std::vec::IntoIter<Answer>;
/// The next answer, as `Transaction::query`/`execute` would have returned it.
fn next(answers: &mut Answers) -> Result<(Vec<Row>, u64), Failure> {
    answers.next().ok_or(Failure::Unavailable)?.map_err(db)
}
/// The next answer's one row, as `Transaction::query_one` would have returned it.
fn one(answers: &mut Answers) -> Result<Row, Failure> {
    let (mut rows, _) = next(answers)?;
    match (rows.pop(), rows.is_empty()) {
        (Some(row), true) => Ok(row),
        _ => Err(Failure::Unavailable),
    }
}
/// The next answer's row, if one, as `Transaction::query_opt` would have returned it.
fn opt(answers: &mut Answers) -> Result<Option<Row>, Failure> {
    let (mut rows, _) = next(answers)?;
    match (rows.pop(), rows.is_empty()) {
        (row, true) => Ok(row),
        _ => Err(Failure::Unavailable),
    }
}
/// The advisory locks a plan takes, gate first, in key order.
fn lock_keys(exclusive_gate: bool, plan: &LockPlan) -> Vec<(i64, bool)> {
    let mut keys = Vec::with_capacity(plan.0.len() + 1);
    keys.push((GLOBAL_GATE, exclusive_gate));
    keys.extend(plan.0.iter().map(|(&k, &e)| (k, e)));
    keys
}
fn lock_stmt<'a>(exclusive: bool, key: &'a [Param<'a>; 1]) -> Stmt<'a> {
    Stmt::Query(
        if exclusive {
            LOCK_EXCLUSIVE
        } else {
            LOCK_SHARED
        },
        key,
    )
}
/// Every lock's answer, in order ([`locks`]).
fn locked(answers: &mut Answers, keys: &[(i64, bool)]) -> Result<(), Failure> {
    for _ in keys {
        one(answers)?;
    }
    Ok(())
}
/// Whether [`get`] asks the server for `a` (a generation key is exactly a namespace).
fn queried(a: &Address) -> bool {
    !(a.namespace == control::GENERATION_NAMESPACE.0 && a.key.len() != 16)
}
/// [`get`]'s judgement of the row the server answered for `a`.
fn fetched(row: Option<Row>, a: &Address) -> Result<Option<Secret<Vec<u8>, Own>>, Failure> {
    let Some(row) = row else {
        return Ok(None);
    };
    same_address(&row, a)?;
    Ok(Some(held(row.try_get(2).map_err(db)?)))
}
/// [`fetched`] without keeping the value: only its full address is verified.
fn verified(row: Option<Row>, a: &Address) -> Result<(), Failure> {
    let Some(row) = row else {
        return Ok(());
    };
    same_address(&row, a)?;
    row.try_get::<_, &[u8]>(2).map_err(db)?;
    Ok(())
}
fn same_address(row: &Row, a: &Address) -> Result<(), Failure> {
    let ns: &[u8] = row.try_get(0).map_err(db)?;
    let key: &[u8] = row.try_get(1).map_err(db)?;
    if ns != a.namespace || key != a.key.as_slice() {
        return Err(Failure::Corrupt);
    }
    Ok(())
}
/// The judgement of the metadata the server answered: this very dataset.
fn bound(rows: Vec<Row>, info: BackendInfo) -> Result<(), Failure> {
    if rows.len() != 1 || !rows[0].try_get::<_, bool>(0).map_err(db)? {
        return Err(Failure::Corrupt);
    }
    let facts: &[u8] = rows[0].try_get(1).map_err(db)?;
    if metadata::decode(facts).map_err(|_| Failure::Corrupt)? != info {
        return Err(Failure::Corrupt);
    }
    Ok(())
}
/// [`observation`]'s judgement of the clock the server answered.
fn observed(row: Row, info: BackendInfo) -> Result<ClockObservation, Failure> {
    let now: i64 = row.try_get(0).map_err(db)?;
    Ok(ClockObservation {
        authority: info.clock_authority,
        unix_seconds: u64::try_from(now).map_err(|_| Failure::Corrupt)?,
    })
}
// The statements every op runs; one text each, so each is prepared once per connection.
const LOCK_EXCLUSIVE: &str = "SELECT pg_catalog.pg_advisory_xact_lock($1)";
const LOCK_SHARED: &str = "SELECT pg_catalog.pg_advisory_xact_lock_shared($1)";
// `begin_sql` already sets READ COMMITTED; setting it again here was a second, idle statement.
const SET_DURABLE: &str = "SET LOCAL synchronous_commit = on";
const DURABLE: &str = "SELECT current_setting('fsync') = 'on' AND current_setting('full_page_writes') = 'on' AND current_setting('synchronous_commit') = 'on' AND NOT pg_catalog.pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'";
const BIND: &str = "SELECT singleton,facts FROM busbar_persistence_v4.metadata";
const NOW: &str = "SELECT floor(extract(epoch FROM pg_catalog.clock_timestamp()))::bigint";
const GET: &str = "SELECT namespace,key,value FROM busbar_persistence_v4.records WHERE locator=$1";
const GET_SHARE: &str =
    "SELECT namespace,key,value FROM busbar_persistence_v4.records WHERE locator=$1 FOR SHARE";
const RECEIPT: &str = "SELECT fingerprint,epoch,observed,result FROM busbar_persistence_v4.receipts WHERE writer=$1 AND operation=$2";
const PUT: &str = "INSERT INTO busbar_persistence_v4.records(locator,namespace,key,value) VALUES($1,$2,$3,$4) ON CONFLICT(locator) DO UPDATE SET value=EXCLUDED.value WHERE records.namespace=EXCLUDED.namespace AND records.key=EXCLUDED.key";
const DELETE: &str =
    "DELETE FROM busbar_persistence_v4.records WHERE locator=$1 AND namespace=$2 AND key=$3";
const DELETE_RANGE: &str = "DELETE FROM busbar_persistence_v4.records WHERE namespace=$1 AND substring(key FROM 1 FOR octet_length($2::bytea))=$2 AND octet_length(key)::numeric=$3::text::numeric";
const WRITE_RECEIPT: &str = "INSERT INTO busbar_persistence_v4.receipts(writer,operation,fingerprint,epoch,observed,result) VALUES($1,$2,$3,$4,$5,$6)";
const SCAN: &str = "SELECT key,value FROM busbar_persistence_v4.records WHERE namespace=$1 AND substring(key FROM 1 FOR octet_length($2::bytea))=$2 AND ($3::bool=false OR key>$4) ORDER BY key LIMIT $5";
const CONTROL_KEYS: &str = "SELECT key FROM busbar_persistence_v4.records WHERE namespace=$1";

/// A pipeline's answers ([`crate::pgwire::Client::pipeline`]), read in statement order.
type Answers = std::vec::IntoIter<Answer>;
/// The next answer, as `Transaction::query`/`execute` would have returned it.
fn next(answers: &mut Answers) -> Result<(Vec<Row>, u64), Failure> {
    answers.next().ok_or(Failure::Unavailable)?.map_err(db)
}
/// The next answer's one row, as `Transaction::query_one` would have returned it.
fn one(answers: &mut Answers) -> Result<Row, Failure> {
    let (mut rows, _) = next(answers)?;
    match (rows.pop(), rows.is_empty()) {
        (Some(row), true) => Ok(row),
        _ => Err(Failure::Unavailable),
    }
}
/// The next answer's row, if one, as `Transaction::query_opt` would have returned it.
fn opt(answers: &mut Answers) -> Result<Option<Row>, Failure> {
    let (mut rows, _) = next(answers)?;
    match (rows.pop(), rows.is_empty()) {
        (row, true) => Ok(row),
        _ => Err(Failure::Unavailable),
    }
}
/// The advisory locks a plan takes, gate first, in key order.
fn lock_keys(exclusive_gate: bool, plan: &LockPlan) -> Vec<(i64, bool)> {
    let mut keys = Vec::with_capacity(plan.0.len() + 1);
    keys.push((GLOBAL_GATE, exclusive_gate));
    keys.extend(plan.0.iter().map(|(&k, &e)| (k, e)));
    keys
}
/// Each lock key as its statement's one parameter ([`lock_stmt`]).
fn lock_params(keys: &[(i64, bool)]) -> Vec<[Param<'_>; 1]> {
    let mut params = Vec::with_capacity(keys.len());
    params.extend(keys.iter().map(|(k, _)| [k as Param]));
    params
}
/// Each record digest's bytes, borrowed (a `bytea` parameter is a byte slice).
fn digest_slices(digests: &[[u8; 32]]) -> Vec<&[u8]> {
    let mut slices = Vec::with_capacity(digests.len());
    slices.extend(digests.iter().map(|d| &d[..]));
    slices
}
/// Each borrowed digest as its read's one parameter.
fn digest_params<'a>(digests: &'a [&'a [u8]]) -> Vec<[Param<'a>; 1]> {
    let mut params = Vec::with_capacity(digests.len());
    params.extend(digests.iter().map(|d| [d as Param]));
    params
}
fn lock_stmt<'a>(exclusive: bool, key: &'a [Param<'a>; 1]) -> Stmt<'a> {
    Stmt::Query(
        if exclusive {
            LOCK_EXCLUSIVE
        } else {
            LOCK_SHARED
        },
        key,
    )
}
/// Every lock's answer, in order ([`locks`]).
fn locked(answers: &mut Answers, keys: &[(i64, bool)]) -> Result<(), Failure> {
    for _ in keys {
        one(answers)?;
    }
    Ok(())
}
/// Whether [`get`] asks the server for `a` (a generation key is exactly a namespace).
fn queried(a: At<'_>) -> bool {
    !(a.namespace == control::GENERATION_NAMESPACE.0 && a.key.len() != 16)
}
/// [`get`]'s judgement of the row the server answered for `a`.
fn fetched(row: Option<Row>, a: At<'_>) -> Result<Option<Secret<Vec<u8>, Own>>, Failure> {
    let Some(row) = row else {
        return Ok(None);
    };
    same_address(&row, a)?;
    Ok(Some(held(row.try_get(2).map_err(db)?)))
}
/// [`fetched`] without keeping the value: only its full address is verified.
fn verified(row: Option<Row>, a: At<'_>) -> Result<(), Failure> {
    let Some(row) = row else {
        return Ok(());
    };
    same_address(&row, a)?;
    row.try_get::<_, &[u8]>(2).map_err(db)?;
    Ok(())
}
fn same_address(row: &Row, a: At<'_>) -> Result<(), Failure> {
    let ns: &[u8] = row.try_get(0).map_err(db)?;
    let key: &[u8] = row.try_get(1).map_err(db)?;
    if ns != a.namespace || key != a.key {
        return Err(Failure::Corrupt);
    }
    Ok(())
}
/// The judgement of the metadata the server answered: this very dataset.
fn bound(rows: &[Row], info: BackendInfo) -> Result<(), Failure> {
    if rows.len() != 1 || !rows[0].try_get::<_, bool>(0).map_err(db)? {
        return Err(Failure::Corrupt);
    }
    let facts: &[u8] = rows[0].try_get(1).map_err(db)?;
    if metadata::decode(facts).map_err(|_| Failure::Corrupt)? != info {
        return Err(Failure::Corrupt);
    }
    Ok(())
}
/// [`observation`]'s judgement of the clock the server answered.
fn observed(row: &Row, info: BackendInfo) -> Result<ClockObservation, Failure> {
    let now: i64 = row.try_get(0).map_err(db)?;
    Ok(ClockObservation {
        authority: info.clock_authority,
        unix_seconds: u64::try_from(now).map_err(|_| Failure::Corrupt)?,
    })
}
/// A namespace generation from its record (none is generation 0).
fn generation_of(value: Option<Secret<Vec<u8>, Own>>) -> Result<u64, Failure> {
    match value {
        None => Ok(0),
        Some(v) => {
            let b: &[u8] = v.expose_own(&Own::here());
            let n = u64::from_le_bytes(b.try_into().map_err(|_| Failure::Corrupt)?);
            if n == 0 {
                Err(Failure::Corrupt)
            } else {
                Ok(n)
            }
        }
    }
}
/// Reads sent ahead ([`crate::pgwire::Client::pipeline`]) for the [`get`]s an op is expected to
/// make, in the order it makes them. A get that is not the next one expected runs on its own
/// (and every later get does too), so a mistaken expectation costs only time.
struct Prefetched<'a> {
    expected: std::vec::IntoIter<Expected<'a>>,
    answers: Answers,
}
/// A get a [`Prefetched`] pipeline sent ahead: an address the op holds, or a generation record.
#[derive(Clone, Copy)]
enum Expected<'a> {
    At(&'a Address),
    Generation([u8; 16]),
}
impl Expected<'_> {
    /// The address the get reads.
    fn at(&self) -> At<'_> {
        match self {
            Self::At(a) => At::from(*a),
            Self::Generation(ns) => At::generation(ns),
        }
    }
    fn is(&self, a: At<'_>) -> bool {
        let at = self.at();
        at.namespace == a.namespace && at.key == a.key
    }
}
impl Prefetched<'_> {
    /// [`get`] of `a` without share, from the pipeline when it is the next one sent ahead.
    async fn get(
        &mut self,
        tx: &mut Transaction<'_>,
        a: At<'_>,
    ) -> Result<Option<Secret<Vec<u8>, Own>>, Failure> {
        if !queried(a) {
            return Ok(None);
        }
        if self.expected.as_slice().first().is_some_and(|e| e.is(a)) {
            self.expected.next();
            return fetched(opt(&mut self.answers)?, a);
        }
        self.expected = Vec::new().into_iter();
        self.answers = Vec::new().into_iter();
        get(tx, a, false).await
    }
}
// This database-local key space is reserved for the canonical v4 adapter.
// Gate sorts before every nonnegative namespace hash. Hash collisions only add
// contention: merging duplicate keys always promotes shared to exclusive.
const GLOBAL_GATE: i64 = -1;
#[derive(Default, Debug, PartialEq, Eq)]
struct LockPlan(BTreeMap<i64, bool>);
pub(super) fn namespace_lock(namespace: [u8; 16]) -> i64 {
    let digest = busbar_contract::abi::sdk::digest::sha256(&namespace);
    i64::from_le_bytes(digest[..8].try_into().expect("digest width")) & i64::MAX
}
impl LockPlan {
    fn key(&mut self, key: i64, exclusive: bool) {
        self.0
            .entry(key)
            .and_modify(|old| *old |= exclusive)
            .or_insert(exclusive);
    }
    fn namespace(&mut self, namespace: [u8; 16], exclusive: bool) {
        self.key(namespace_lock(namespace), exclusive);
    }
    fn address(&mut self, address: &Address) {
        if address.namespace == control::GENERATION_NAMESPACE.0 {
            if let Ok(namespace) = <[u8; 16]>::try_from(address.key.as_slice()) {
                self.namespace(namespace, false);
            }
        } else {
            self.namespace(address.namespace, false);
        }
    }
    fn candidate<O>(candidate: &Candidate<O>) -> Self {
        let mut plan = Self::default();
        plan.namespace(control::NAMESPACE.0, false);
        for predicate in &candidate.predicates {
            plan.address(&predicate.address);
        }
        for mutation in &candidate.mutations {
            let namespace = match mutation {
                Mutation::Put { address, .. } | Mutation::Delete(address) => address.namespace,
                Mutation::DeleteRange { namespace, .. } => namespace.0,
            };
            plan.namespace(namespace, true);
        }
        plan
    }
}
async fn advisory(tx: &mut Transaction<'_>, key: i64, exclusive: bool) -> Result<(), Failure> {
    let sql = if exclusive {
        LOCK_EXCLUSIVE
    } else {
        LOCK_SHARED
    };
    tx.query_one(sql, &[&key]).await.map_err(db)?;
    Ok(())
}
async fn locks(
    tx: &mut Transaction<'_>,
    exclusive_gate: bool,
    plan: &LockPlan,
) -> Result<(), Failure> {
    advisory(tx, GLOBAL_GATE, exclusive_gate).await?;
    for (&key, &exclusive) in &plan.0 {
        advisory(tx, key, exclusive).await?;
    }
    Ok(())
}
/// Test-only: the round trips the last `begin` took, durability check included.
#[cfg(test)]
pub(super) static BEGIN_TURNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Begin, pin the transaction's durability, and refuse a server that would not keep a commit:
/// the three statements in one round trip.
async fn begin(s: &mut Session) -> Result<Transaction<'_>, Failure> {
    #[cfg(test)]
    let start = crate::pgwire::SENDS.load(std::sync::atomic::Ordering::Relaxed);
    let (tx, mut answers) = s
        .client()
        .transaction_then(&[Stmt::Simple(SET_DURABLE), Stmt::Query(DURABLE, &[])])
        .await
        .map_err(db)?;
    next(&mut answers)?;
    if !one(&mut answers)?.try_get::<_, bool>(0).map_err(db)? {
        return Err(Failure::Refused);
    }
    #[cfg(test)]
    BEGIN_TURNS.store(
        crate::pgwire::SENDS.load(std::sync::atomic::Ordering::Relaxed) - start,
        std::sync::atomic::Ordering::Relaxed,
    );
    Ok(tx)
}
/// Whether the database holds a receipt-era (physical_version 1) dataset. Read before any
/// admission so the refusal carries its explanation; any doubt answers false and leaves the
/// ordinary admission path to refuse.
pub(super) async fn receipt_era(s: &mut Session) -> bool {
    let present = s
        .client()
        .query_one(
            "SELECT pg_catalog.to_regclass('busbar_persistence_v4.metadata') IS NOT NULL",
            &[],
        )
        .await
        .ok()
        .and_then(|row| row.try_get::<_, bool>(0).ok())
        .unwrap_or(false);
    if !present {
        return false;
    }
    let Ok(rows) = s
        .client()
        .query("SELECT facts FROM busbar_persistence_v4.metadata", &[])
        .await
    else {
        return false;
    };
    rows.len() == 1
        && rows[0]
            .try_get::<_, Vec<u8>>(0)
            .ok()
            .and_then(|facts| metadata::decode(&facts).ok())
            .is_some_and(|info| info.physical_version == sdk_slot::RECEIPT_ERA_VERSION)
}
pub(super) async fn connect(s: &mut Session, allow_legacy: bool) -> Result<BackendInfo, Open> {
    let mut tx = begin(s).await?;
    locks(&mut tx, true, &LockPlan::default()).await?;
    let exists: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname='busbar_persistence_v4')", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
    if !exists {
        let nonempty: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE left(n.nspname,3)<>'pg_' AND n.nspname<>'information_schema' AND c.relkind IN ('r','p','v','m','f','S'))", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
        if nonempty {
            return Err(Failure::Refused.into());
        }
        tx.batch_execute(SCHEMA).await.map_err(db)?;
        let row = tx.query_one("SELECT uuid_send(gen_random_uuid()), uuid_send(gen_random_uuid()), uuid_send(gen_random_uuid())", &[]).await.map_err(db)?;
        let info = BackendInfo {
            dataset: DatasetId(exact(row.try_get(0).map_err(db)?)?),
            atomic_domain: exact(row.try_get(1).map_err(db)?)?,
            clock_authority: exact(row.try_get(2).map_err(db)?)?,
            physical_version: PHYSICAL_VERSION,
            durability: Durability::Local,
        };
        let bytes = metadata::encode(info).map_err(|_| Failure::Corrupt)?;
        tx.execute(
            "INSERT INTO busbar_persistence_v4.metadata VALUES(true,$1)",
            &[&&bytes[..]],
        )
        .await
        .map_err(db)?;
    }
    let foreign: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE left(n.nspname,3)<>'pg_' AND n.nspname NOT IN ('information_schema','busbar_persistence_v4') AND c.relkind IN ('r','p','v','m','f','S'))", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
    if foreign && !allow_legacy {
        return Err(Failure::Refused.into());
    }
    // The physical version is read before the schema check: a receipt-era dataset has a
    // different table set, and its refusal names it rather than calling it corrupt.
    let rows = tx
        .query(
            "SELECT singleton, facts FROM busbar_persistence_v4.metadata",
            &[],
        )
        .await
        .map_err(db)?;
    if rows.len() != 1 || !rows[0].try_get::<_, bool>(0).map_err(db)? {
        return Err(Failure::Corrupt.into());
    }
    let bytes: Vec<u8> = rows[0].try_get(1).map_err(db)?;
    let info = metadata::decode(&bytes).map_err(|_| Failure::Corrupt)?;
    if info.physical_version == sdk_slot::RECEIPT_ERA_VERSION {
        return Err(Open::ReceiptEra);
    }
    if info.physical_version != PHYSICAL_VERSION || info.durability != Durability::Local {
        return Err(Failure::Refused.into());
    }
    validate_schema(tx.client()).await?;
    tx.commit().await.map_err(db)?;
    super::lifecycle::establish_origin(s, info).await?;
    Ok(info)
}
pub(super) async fn validate_schema(tx: &mut crate::pgwire::Client) -> Result<(), Failure> {
    let rows = tx.query("SELECT c.relname::text,a.attname::text,t.typname::text,a.attnotnull FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid JOIN pg_catalog.pg_type t ON t.oid=a.atttypid WHERE n.nspname='busbar_persistence_v4' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum", &[]).await.map_err(db)?;
    let expected = [
        ("metadata", "singleton", "bool"),
        ("metadata", "facts", "bytea"),
        ("records", "locator", "bytea"),
        ("records", "namespace", "bytea"),
        ("records", "key", "bytea"),
        ("records", "value", "bytea"),
        ("slots", "writer", "bytea"),
        ("slots", "slot", "int4"),
        ("slots", "seq", "int8"),
        ("slots", "fp", "bytea"),
        ("slots", "verdict", "int2"),
        ("slots", "observed", "int8"),
    ];
    if rows.len() != expected.len() {
        return Err(Failure::Corrupt);
    }
    for (r, (table, column, ty)) in rows.iter().zip(expected) {
        if r.try_get::<_, String>(0).map_err(db)? != table
            || r.try_get::<_, String>(1).map_err(db)? != column
            || r.try_get::<_, String>(2).map_err(db)? != ty
            || !r.try_get::<_, bool>(3).map_err(db)?
        {
            return Err(Failure::Corrupt);
        }
    }
    let constraints = tx.query("SELECT c.relname::text,pg_catalog.pg_get_constraintdef(k.oid)::text FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4' ORDER BY c.relname,k.contype,k.conname", &[]).await.map_err(db)?;
    let expected = [
        ("metadata", "CHECK (singleton)"),
        ("metadata", "PRIMARY KEY (singleton)"),
        ("records", "PRIMARY KEY (locator)"),
        ("slots", "CHECK ((slot >= 0))"),
        ("slots", "PRIMARY KEY (writer, slot)"),
    ];
    if constraints.len() != expected.len() {
        return Err(Failure::Corrupt);
    }
    for (r, (table, def)) in constraints.iter().zip(expected) {
        if r.try_get::<_, String>(0).map_err(db)? != table
            || r.try_get::<_, String>(1).map_err(db)? != def
        {
            return Err(Failure::Corrupt);
        }
    }
    let safe: bool = tx.query_one("SELECT count(*)=3 AND bool_and(c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity AND NOT c.relhassubclass AND NOT c.relhasrules AND NOT c.relhastriggers) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4' AND c.relkind IN ('r','p','v','m','f','S')", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
    if !safe {
        return Err(Failure::Corrupt);
    }
    let indexes: bool = tx.query_one("SELECT count(*)=3 AND bool_and(i.indisprimary AND i.indisunique AND i.indisvalid AND i.indisready) FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4'", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
    let defaults: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attrdef d JOIN pg_catalog.pg_class c ON c.oid=d.adrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4')", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
    if !indexes || defaults {
        return Err(Failure::Corrupt);
    }
    Ok(())
}
async fn observation(
    tx: &mut Transaction<'_>,
    info: BackendInfo,
) -> Result<ClockObservation, Failure> {
    observed(&tx.query_one(NOW, &[]).await.map_err(db)?, info)
}
async fn get(
    tx: &mut Transaction<'_>,
    a: At<'_>,
    share: bool,
) -> Result<Option<Secret<Vec<u8>, Own>>, Failure> {
    if !queried(a) {
        return Ok(None);
    }
    let digest = locator(a);
    let sql = if share { GET_SHARE } else { GET };
    fetched(tx.query_opt(sql, &[&&digest[..]]).await.map_err(db)?, a)
}
#[cfg(test)]
fn control_address(key: &[u8]) -> Address {
    Address {
        namespace: control::NAMESPACE.0,
        key: key.to_vec(),
    }
}
#[cfg(test)]
fn generation_address(ns: [u8; 16]) -> Address {
    Address {
        namespace: control::GENERATION_NAMESPACE.0,
        key: ns.to_vec(),
    }
}
pub(super) async fn clock(
    s: &mut Session,
    info: BackendInfo,
    dataset: DatasetId,
) -> Result<ClockObservation, Failure> {
    if dataset != info.dataset {
        return Err(Failure::Refused);
    }
    let mut tx = begin(s).await?;
    // The gate, the binding and the clock: one round trip.
    let keys = lock_keys(false, &LockPlan::default());
    let key_params = lock_params(&keys);
    let mut stmts: Vec<Stmt> = Vec::with_capacity(keys.len() + 2);
    stmts.extend(
        keys.iter()
            .zip(&key_params)
            .map(|((_, e), k)| lock_stmt(*e, k)),
    );
    stmts.push(Stmt::Query(BIND, &[]));
    stmts.push(Stmt::Query(NOW, &[]));
    let mut answers = tx.pipeline(&stmts).await.into_iter();
    locked(&mut answers, &keys)?;
    bound(&next(&mut answers)?.0, info)?;
    let answer = observed(&one(&mut answers)?, info)?;
    tx.commit().await.map_err(db)?;
    Ok(answer)
}
pub(super) async fn read(
    s: &mut Session,
    info: BackendInfo,
    r: Read,
) -> Result<ReadResult<Own>, Failure> {
    if r.dataset != info.dataset {
        return Err(Failure::Refused);
    }
    let mut tx = begin(s).await?;
    let mut plan = LockPlan::default();
    for address in &r.addresses {
        plan.address(address);
    }
    let keys = lock_keys(false, &plan);
    // The locks, the binding, the clock and (with no time guard to judge first) every value:
    // one round trip. The reads take no lock, so one sent ahead of a refusal changes nothing.
    let mut digests: Vec<[u8; 32]> = Vec::with_capacity(r.addresses.len());
    digests.extend(
        r.addresses
            .iter()
            .filter(|a| queried(At::from(*a)))
            .map(locator),
    );
    let digest_values = digest_slices(&digests);
    let get_params = digest_params(&digest_values);
    let gets = || get_params.iter().map(|p| Stmt::Query(GET, p));
    let key_params = lock_params(&keys);
    let guarded = r.time.is_some();
    let mut stmts: Vec<Stmt> =
        Vec::with_capacity(keys.len() + 2 + if guarded { 0 } else { get_params.len() });
    stmts.extend(
        keys.iter()
            .zip(&key_params)
            .map(|((_, e), k)| lock_stmt(*e, k)),
    );
    stmts.push(Stmt::Query(BIND, &[]));
    stmts.push(Stmt::Query(NOW, &[]));
    if !guarded {
        stmts.extend(gets());
    }
    let mut answers = tx.pipeline(&stmts).await.into_iter();
    locked(&mut answers, &keys)?;
    bound(&next(&mut answers)?.0, info)?;
    let now = observed(&one(&mut answers)?, info)?;
    let result = if r.time.is_some_and(|t| !t.permits(now.unix_seconds)) {
        ReadResult::TimeGuardFailed { observed_at: now }
    } else {
        if guarded {
            let mut stmts: Vec<Stmt> = Vec::with_capacity(get_params.len());
            stmts.extend(gets());
            answers = tx.pipeline(&stmts).await.into_iter();
        }
        let mut values = Vec::with_capacity(r.addresses.len());
        for a in &r.addresses {
            values.push(if queried(a.into()) {
                fetched(opt(&mut answers)?, a.into())?
            } else {
                None
            })
        }
        ReadResult::Values {
            observed_at: now,
            values,
        }
    };
    tx.commit().await.map_err(db)?;
    Ok(result)
}
pub(super) async fn scan(
    s: &mut Session,
    info: BackendInfo,
    r: Scan,
) -> Result<Page<Own>, Failure> {
    if r.dataset != info.dataset || r.max_items == 0 || r.max_bytes == 0 {
        return Err(Failure::Refused);
    }
    let mut tx = begin(s).await?;
    let mut plan = LockPlan::default();
    plan.namespace(r.namespace.0, false);
    let keys = lock_keys(r.namespace == control::GENERATION_NAMESPACE, &plan);
    // The locks, the binding, the generation and the page: one round trip. The page is a read
    // that takes no lock, so one sent ahead of a stale refusal changes nothing.
    let generation_at = At::generation(&r.namespace.0);
    let generation_digest = locator(generation_at);
    let generation_digest: &[u8] = &generation_digest;
    // Raw bytea ordering, independent of the fixed-width indexed point locator.
    let row_limit = i64::try_from(r.max_items.saturating_add(1)).unwrap_or(i64::MAX);
    let namespace: &[u8] = &r.namespace.0[..];
    let prefix: &[u8] = &r.prefix[..];
    let resume = r.after.is_some();
    let after: &[u8] = r.after.as_deref().unwrap_or_default();
    let page_params: [Param; 5] = [&namespace, &prefix, &resume, &after, &row_limit];
    let key_params = lock_params(&keys);
    let generation_params: [Param; 1] = [&generation_digest];
    let mut stmts: Vec<Stmt> = Vec::with_capacity(keys.len() + 3);
    stmts.extend(
        keys.iter()
            .zip(&key_params)
            .map(|((_, e), k)| lock_stmt(*e, k)),
    );
    stmts.push(Stmt::Query(BIND, &[]));
    stmts.push(Stmt::Query(GET, &generation_params));
    stmts.push(Stmt::Query(SCAN, &page_params));
    let mut answers = tx.pipeline(&stmts).await.into_iter();
    locked(&mut answers, &keys)?;
    bound(&next(&mut answers)?.0, info)?;
    let generation = generation_of(fetched(opt(&mut answers)?, generation_at)?)?;
    if !r.allow_change && r.generation.is_some_and(|g| g != generation) {
        return Err(Failure::StaleScan);
    }
    let rows = next(&mut answers)?.0;
    let mut page = Page {
        generation,
        rows: Vec::new(),
        next: None,
    };
    let mut used = 0usize;
    for row in rows {
        let key: Vec<u8> = row.try_get(0).map_err(db)?;
        let value = held(row.try_get(1).map_err(db)?);
        let size = key
            .len()
            .checked_add(value.expose_own(&Own::here()).len())
            .ok_or(Failure::Refused)?;
        if page.rows.len() == r.max_items || used.checked_add(size).is_none_or(|n| n > r.max_bytes)
        {
            if page.rows.is_empty() {
                return Err(Failure::Refused);
            }
            page.next = page.rows.last().map(|(a, _)| a.key.clone());
            break;
        }
        used += size;
        page.rows.push((
            Address {
                namespace: r.namespace.0,
                key,
            },
            value,
        ));
    }
    tx.commit().await.map_err(db)?;
    Ok(page)
}
/// A locked slot row. A first-use placeholder has `seq == 0` and records nothing.
struct Locked {
    seq: u64,
    row: Option<sdk_slot::SlotRow>,
}
/// Step 1: read and lock the slot row.
async fn slot_row(
    tx: &mut Transaction<'_>,
    writer: [u8; 16],
    slot: i32,
) -> Result<Option<Locked>, Failure> {
    let Some(row) = tx
        .query_opt(
            "SELECT seq,fp,verdict,observed FROM busbar_persistence_v4.slots WHERE writer=$1 AND slot=$2 FOR UPDATE",
            &[&&writer[..], &slot],
        )
        .await
        .map_err(db)?
    else {
        return Ok(None);
    };
    let seq: i64 = row.try_get(0).map_err(db)?;
    let seq = u64::try_from(seq).map_err(|_| Failure::Corrupt)?;
    if seq == 0 {
        return Ok(Some(Locked { seq, row: None }));
    }
    let fp: Vec<u8> = row.try_get(1).map_err(db)?;
    let verdict: i16 = row.try_get(2).map_err(db)?;
    let observed: i64 = row.try_get(3).map_err(db)?;
    Ok(Some(Locked {
        seq,
        row: Some(sdk_slot::SlotRow {
            seq,
            fp: exact(fp)?,
            verdict: Verdict::from_u8(u8::try_from(verdict).map_err(|_| Failure::Corrupt)?)?,
            observed: u64::try_from(observed).map_err(|_| Failure::Corrupt)?,
        }),
    }))
}
/// Step 6: record an evaluated verdict in the locked slot row.
async fn record(
    tx: &mut Transaction<'_>,
    writer: [u8; 16],
    row: Option<(i32, i64)>,
    fp: &[u8; 32],
    verdict: Verdict,
    observed_at: ClockObservation,
) -> Result<(), Failure> {
    let Some((slot, seq)) = row else {
        return Ok(());
    };
    let observed = i64::try_from(observed_at.unix_seconds).map_err(|_| Failure::Corrupt)?;
    let verdict = i16::from(verdict.to_u8());
    let changed = tx
        .execute(
            "UPDATE busbar_persistence_v4.slots SET seq=$3,fp=$4,verdict=$5,observed=$6 WHERE writer=$1 AND slot=$2",
            &[&&writer[..], &slot, &seq, &&fp[..], &verdict, &observed],
        )
        .await
        .map_err(db)?;
    if changed != 1 {
        return Err(Failure::Corrupt);
    }
    Ok(())
}
/// A verdict that applied nothing: a slotted send records it and commits; a self-fenced
/// send has no row and rolls back.
async fn evaluated(
    mut tx: Transaction<'_>,
    writer: [u8; 16],
    row: Option<(i32, i64)>,
    fp: &[u8; 32],
    verdict: Verdict,
    observed_at: ClockObservation,
    decision: Decision<Own>,
) -> Result<Committed<Own>, Failure> {
    if row.is_some() {
        record(&mut tx, writer, row, fp, verdict, observed_at).await?;
        tx.commit().await.map_err(|_| Failure::Unknown)?;
    }
    Ok(Committed {
        observed_at,
        decision,
    })
}
/// The commit rule (STORE-TRANSACTIONS §2.5) in one READ COMMITTED transaction. STALE,
/// replay, OPID_CONFLICT and FENCED write nothing: their transaction is dropped, which
/// rolls it back when the session is released.
pub(super) async fn commit(
    s: &mut Session,
    info: BackendInfo,
    prepared: PreparedCandidate<Own>,
    slot: CommitSlot,
) -> Result<Committed<Own>, Failure> {
    let c = prepared.candidate();
    if c.id.dataset != info.dataset {
        return Err(Failure::Refused);
    }
    // The slot is below MAX_SLOTS, so it fits int4; a sequence beyond int8 cannot be recorded.
    let row = match slot.slot() {
        Some(index) => Some((
            i32::try_from(index).map_err(|_| Failure::Refused)?,
            i64::try_from(slot.seq()).map_err(|_| Failure::Refused)?,
        )),
        None => None,
    };
    let fp = prepared.fingerprint();
    let writer_id = c.id.writer;
    let mut tx = begin(s).await?;
    let plan = LockPlan::candidate(c);
    locks(
        &mut tx,
        control::initialization(&prepared, info.dataset),
        &plan,
    )
    .await?;
    bind(&mut tx, info).await?;
    if let Some(row)=tx.query_opt("SELECT fingerprint,epoch,observed,result FROM busbar_persistence_v4.receipts WHERE writer=$1 AND operation=$2",&[&&c.id.writer[..],&&c.id.operation[..]]).await.map_err(db)?{
        let fp=exact::<32>(row.try_get(0).map_err(db)?)?;let epoch=number(row.try_get(1).map_err(db)?)?;let observed_at=ClockObservation{authority:info.clock_authority,unix_seconds:number(row.try_get(2).map_err(db)?)?};
        let result=held(row.try_get(3).map_err(db)?);
        let decision=if fp==prepared.fingerprint() && epoch==c.id.execution_epoch{Decision::Applied(result)}else{Decision::OpIdConflict};
        tx.commit().await.map_err(db)?;return Ok(Committed{observed_at,decision})
    }
    let root = get(&mut tx, At::control(control::DATASET_KEY), true).await?;
    let initializing = if root.is_none() && control::initialization(&prepared, info.dataset) {
        tx.batch_execute("LOCK TABLE busbar_persistence_v4.records, busbar_persistence_v4.receipts IN EXCLUSIVE MODE").await.map_err(db)?;
        // The emptiness proof counts every record `control::counts_toward_empty` counts: all but the
        // import namespace R, which this store's migrate fills before admission. Receipts all count.
        let empty:bool=tx.query_one("SELECT NOT EXISTS(SELECT 1 FROM busbar_persistence_v4.records WHERE namespace<>$1) AND NOT EXISTS(SELECT 1 FROM busbar_persistence_v4.receipts)",&[&&control::IMPORT_NAMESPACE.0[..]]).await.map_err(db)?.try_get(0).map_err(db)?;
        if !empty {
            return Err(Failure::Refused);
        }
    }
    let writer_key = control::writer_key(c.id.writer);
    let root_at = At::control(control::DATASET_KEY);
    let writer_at = At::control(&writer_key);
    // The clock and every read the checks below make (predicates, replaced control records,
    // affected generations), in the order they make them. They take no lock, so one sent ahead
    // of a refusal changes nothing.
    // Only the gets [`get`] sends to the server are expected (a malformed generation key is
    // answered without one).
    let mut expected: Vec<Expected> = Vec::with_capacity(c.predicates.len() + c.mutations.len());
    expected.extend(
        c.predicates
            .iter()
            .filter(|p| queried(At::from(&p.address)))
            .map(|p| Expected::At(&p.address)),
    );
    let mut affected = BTreeSet::new();
    for m in &c.mutations {
        match m {
            Mutation::Put { address, .. } if address.namespace == control::NAMESPACE.0 => {
                if queried(At::from(address)) {
                    expected.push(Expected::At(address));
                }
                affected.insert(address.namespace);
            }
            Mutation::Put { address, .. } | Mutation::Delete(address) => {
                affected.insert(address.namespace);
            }
            Mutation::DeleteRange { namespace, .. } => {
                affected.insert(namespace.0);
            }
        }
    }
    expected.extend(affected.iter().map(|ns| Expected::Generation(*ns)));
    let mut expected_digests: Vec<[u8; 32]> = Vec::with_capacity(expected.len());
    expected_digests.extend(expected.iter().map(|e| locator(e.at())));
    let digest_values = digest_slices(&expected_digests);
    let get_params = digest_params(&digest_values);
    let reads = || {
        std::iter::once(Stmt::Query(NOW, &[])).chain(get_params.iter().map(|p| Stmt::Query(GET, p)))
    };
    let (root, writer, initializing, ahead) = if initialization {
        let root = get(&mut tx, root_at, true).await?;
        let initializing = if root.is_none() {
            tx.batch_execute("LOCK TABLE busbar_persistence_v4.records, busbar_persistence_v4.receipts IN EXCLUSIVE MODE").await.map_err(db)?;
            let empty:bool=tx.query_one("SELECT NOT EXISTS(SELECT 1 FROM busbar_persistence_v4.records) AND NOT EXISTS(SELECT 1 FROM busbar_persistence_v4.receipts)",&[]).await.map_err(db)?.try_get(0).map_err(db)?;
            if !empty {
                return Err(Failure::Refused);
            }
            true
        } else {
            false
        };
        let writer = get(&mut tx, writer_at, true).await?;
        (root, writer, initializing, None)
    } else {
        // Both control rows, share-locked in the same order, then the reads: one round trip.
        let root_digest = locator(root_at);
        let writer_digest = locator(writer_at);
        let (root_digest, writer_digest): (&[u8], &[u8]) = (&root_digest, &writer_digest);
        let (root_params, writer_params): ([Param; 1], [Param; 1]) =
            ([&root_digest], [&writer_digest]);
        let mut stmts: Vec<Stmt> = Vec::with_capacity(get_params.len() + 3);
        stmts.push(Stmt::Query(GET_SHARE, &root_params));
        stmts.push(Stmt::Query(GET_SHARE, &writer_params));
        stmts.extend(reads());
        let mut answers = tx.pipeline(&stmts).await.into_iter();
        let root = fetched(opt(&mut answers)?, root_at)?;
        let writer = fetched(opt(&mut answers)?, writer_at)?;
        (root, writer, false, Some(answers))
    };
    if !initializing {
        let admitted = match (root.as_ref(), writer.as_ref()) {
            (Some(root), Some(writer)) => {
                let root = control::Dataset::decode(root.expose_own(&Own::here()))
                    .ok_or(Failure::Corrupt)?;
                let writer = control::Writer::decode(writer.expose_own(&Own::here()))
                    .ok_or(Failure::Corrupt)?;
                if root.id != info.dataset {
                    return Err(Failure::Corrupt);
                }
                root.writer_epoch == c.id.writer_epoch && writer.admits(c.id.execution_epoch)
            }
            (root, writer) => {
                if let Some(v) = root {
                    let decoded = control::Dataset::decode(v.expose_own(&Own::here()))
                        .ok_or(Failure::Corrupt)?;
                    if decoded.id != info.dataset {
                        return Err(Failure::Corrupt);
                    }
                }
                if let Some(v) = writer {
                    control::Writer::decode(v.expose_own(&Own::here())).ok_or(Failure::Corrupt)?;
                }
                false
            }
        };
        if !admitted {
            let observed_at = match ahead {
                Some(mut answers) => observed(&one(&mut answers)?, info)?,
                None => observation(&mut tx, info).await?,
            };
            return Ok(Committed {
                observed_at,
                decision: Decision::Fenced,
            });
        }
    }
    let mut answers = match ahead {
        Some(answers) => answers,
        None => {
            let mut stmts: Vec<Stmt> = Vec::with_capacity(get_params.len() + 1);
            stmts.extend(reads());
            tx.pipeline(&stmts).await.into_iter()
        }
    };
    // Share locks survive until COMMIT. Retirement's UPDATE must wait for these
    // admitted transactions before its durable floor can establish an age proof.
    let observed_at = observed(&one(&mut answers)?, info)?;
    let mut ahead = Prefetched {
        expected: expected.into_iter(),
        answers,
    };
    if c.time.is_some_and(|t| !t.permits(observed_at.unix_seconds)) {
        return evaluated(
            tx,
            writer_id,
            row,
            &fp,
            Verdict::TimeGuard,
            observed_at,
            Decision::TimeGuardFailed { observed_at },
        )
        .await;
    }
    for p in &c.predicates {
        let value = ahead.get(&mut tx, (&p.address).into()).await?;
        let matches = match (&p.expected, value.as_ref()) {
            (ExpectedValue::Absent, None) => true,
            (ExpectedValue::Exact(expected), Some(actual)) => {
                expected.expose_own(&Own::here()) == actual.expose_own(&Own::here())
            }
            _ => false,
        };
        if !matches {
            return evaluated(
                tx,
                writer_id,
                row,
                &fp,
                Verdict::Conflict,
                observed_at,
                Decision::ConditionConflict,
            )
            .await;
        }
    }
    // Each touched namespace, and (filled below) the generation its commit advances to.
    let mut namespaces = BTreeMap::new();
    // Step 7: writers this transaction closes (retired_through == admitted_through).
    let mut closed = Vec::new();
    for m in &c.mutations {
        let namespace = match m {
            Mutation::Put { address, .. } | Mutation::Delete(address) => address.namespace,
            Mutation::DeleteRange { namespace, .. } => namespace.0,
        };
        if namespace == control::GENERATION_NAMESPACE.0 {
            return Err(Failure::Refused);
        }
        if namespace == control::NAMESPACE.0 {
            let Mutation::Put { address, value } = m else {
                return Err(Failure::Refused);
            };
            let key = control::Key::decode(&address.key).ok_or(Failure::Refused)?;
            let p = c
                .predicates
                .iter()
                .find(|p| p.address == *address)
                .ok_or(Failure::Refused)?;
            let previous = ahead.get(&mut tx, address.into()).await?;
            match (&p.expected, previous.as_ref()) {
                (ExpectedValue::Absent, None) => {}
                (ExpectedValue::Exact(e), Some(a))
                    if e.expose_own(&Own::here()) == a.expose_own(&Own::here()) => {}
                _ => return Err(Failure::Refused),
            }
            if !initializing {
                control::replacement(
                    key,
                    info.dataset,
                    previous
                        .as_ref()
                        .map(|p| p.expose_own(&Own::here()).as_slice()),
                    value.expose_own(&Own::here()),
                )?;
            }
            if let control::Key::Writer(id) = key {
                if control::Writer::decode(value.expose_own(&Own::here()))
                    .is_some_and(|w| w.retired_through == w.admitted_through)
                {
                    closed.push(id);
                }
            }
        }
        namespaces.insert(namespace, 0);
    }
    // Namespace-exclusive transaction locks stabilize predicates and ranges,
    // including absence, and protect every affected generation through COMMIT.
    for (ns, advance) in &mut namespaces {
        *advance = generation_of(ahead.get(&mut tx, At::generation(ns)).await?)?
            .checked_add(1)
            .ok_or(Failure::Refused)?;
    }
    drop(ahead);
    write_effects(&mut tx, &prepared, observed_at, &namespaces).await?;
    tx.commit().await.map_err(|_| Failure::Unknown)?;
    Ok(Committed {
        observed_at,
        decision: Decision::Applied(held(Vec::new())),
    })
}
/// One mutation statement's parameter.
enum Value<'a> {
    Bytes(&'a [u8]),
    Text(&'a str),
}
/// A key length as the text `$3::text` takes, written into a stack buffer: the buffer and how
/// much of it the text fills.
fn length_text(n: &impl std::fmt::Display) -> Result<([u8; 20], usize), Failure> {
    let mut text = [0u8; 20];
    let free = {
        let mut out = &mut text[..];
        std::io::Write::write_fmt(&mut out, format_args!("{n}")).map_err(|_| Failure::Refused)?;
        out.len()
    };
    Ok((text, 20 - free))
}
/// Every effect of an admitted candidate, in the order the candidate lists them, then the
/// generation advances and the receipt: one round trip (per [`crate::pgwire::Client::pipeline`]
/// bound). Each put and delete still verifies the full address the server holds first, and is
/// judged in order; the transaction commits only when every one passed, so a statement sent ahead
/// of a refusal is rolled back with it, and an upsert never overwrites a collision.
async fn write_effects(
    tx: &mut Transaction<'_>,
    prepared: &PreparedCandidate<Own>,
    observed_at: ClockObservation,
    advances: &BTreeMap<[u8; 16], u64>,
) -> Result<(), Failure> {
    let c = prepared.candidate();
    let mut generations: Vec<(At, [u8; 8])> = Vec::with_capacity(advances.len());
    generations.extend(
        advances
            .iter()
            .map(|(ns, g)| (At::generation(ns), g.to_le_bytes())),
    );
    let mut digests: Vec<[u8; 32]> = Vec::with_capacity(c.mutations.len() + generations.len());
    digests.extend(
        c.mutations
            .iter()
            .filter_map(|m| match m {
                Mutation::Put { address, .. } | Mutation::Delete(address) => Some(locator(address)),
                Mutation::DeleteRange { .. } => None,
            })
            .chain(generations.iter().map(|(a, _)| locator(*a))),
    );
    let mut lengths: Vec<([u8; 20], usize)> = Vec::with_capacity(c.mutations.len());
    for m in &c.mutations {
        if let Mutation::DeleteRange {
            exact_key_length, ..
        } = m
        {
            lengths.push(length_text(exact_key_length)?);
        }
    }
    let fp = prepared.fingerprint();
    let epoch = c.id.execution_epoch.to_le_bytes();
    let now = observed_at.unix_seconds.to_le_bytes();
    // Every statement's parameters, flat, and each statement's text and parameter count.
    let mut values: Vec<Value> = Vec::new();
    let mut shapes: Vec<(&str, usize)> = Vec::new();
    let mut digest = digests.iter();
    let mut length = lengths.iter();
    for m in &c.mutations {
        match m {
            Mutation::Put { address, value } => {
                let d = &digest.next().ok_or(Failure::Corrupt)?[..];
                if queried(address.into()) {
                    values.push(Value::Bytes(d));
                    shapes.push((GET, 1));
                }
                values.extend([
                    Value::Bytes(d),
                    Value::Bytes(&address.namespace[..]),
                    Value::Bytes(&address.key[..]),
                    Value::Bytes(value.expose_own(&Own::here())),
                ]);
                shapes.push((PUT, 4));
            }
            Mutation::Delete(address) => {
                let d = &digest.next().ok_or(Failure::Corrupt)?[..];
                if queried(address.into()) {
                    values.push(Value::Bytes(d));
                    shapes.push((GET, 1));
                }
                values.extend([
                    Value::Bytes(d),
                    Value::Bytes(&address.namespace[..]),
                    Value::Bytes(&address.key[..]),
                ]);
                shapes.push((DELETE, 3));
            }
            Mutation::DeleteRange {
                namespace, prefix, ..
            } => {
                values.extend([
                    Value::Bytes(&namespace.0[..]),
                    Value::Bytes(&prefix[..]),
                    Value::Text({
                        let (text, n) = length.next().ok_or(Failure::Corrupt)?;
                        std::str::from_utf8(&text[..*n]).map_err(|_| Failure::Refused)?
                    }),
                ]);
                shapes.push((DELETE_RANGE, 3));
            }
        }
    }
    for (address, generation) in &generations {
        let d = &digest.next().ok_or(Failure::Corrupt)?[..];
        if queried(*address) {
            values.push(Value::Bytes(d));
            shapes.push((GET, 1));
        }
        values.extend([
            Value::Bytes(d),
            Value::Bytes(&address.namespace[..]),
            Value::Bytes(address.key),
            Value::Bytes(&generation[..]),
        ]);
        shapes.push((PUT, 4));
    }
    values.extend([
        Value::Bytes(&c.id.writer[..]),
        Value::Bytes(&c.id.operation[..]),
        Value::Bytes(&fp[..]),
        Value::Bytes(&epoch[..]),
        Value::Bytes(&now[..]),
        Value::Bytes(c.result.expose_own(&Own::here()).as_slice()),
    ]);
    shapes.push((WRITE_RECEIPT, 6));
    let mut params: Vec<Param> = Vec::with_capacity(values.len());
    params.extend(values.iter().map(|v| match v {
        Value::Bytes(b) => b as Param,
        Value::Text(t) => t as Param,
    }));
    let mut stmts: Vec<Stmt> = Vec::with_capacity(shapes.len());
    let mut at = 0;
    for (sql, n) in &shapes {
        stmts.push(Stmt::Query(sql, &params[at..at + n]));
        at += n;
    }
    let mut answers = tx.pipeline(&stmts).await.into_iter();
    // Judge every answer in the order running each statement in turn would have.
    let put = |answers: &mut Answers, a: At<'_>| -> Result<(), Failure> {
        // Verify full address even for a digest conflict: never overwrite a collision.
        if queried(a) {
            verified(opt(answers)?, a)?;
        }
        if next(answers)?.1 != 1 {
            return Err(Failure::Corrupt);
        }
        Ok(())
    };
    for m in &c.mutations {
        match m {
            Mutation::Put { address, .. } => put(&mut answers, address.into())?,
            Mutation::Delete(address) => {
                if queried(address.into()) {
                    verified(opt(&mut answers)?, address.into())?;
                }
                next(&mut answers)?;
            }
            Mutation::DeleteRange { .. } => {
                next(&mut answers)?;
            }
        }
    }
    for (address, _) in &generations {
        put(&mut answers, *address)?;
    }
    next(&mut answers)?;
    Ok(())
}
/// Separate best-effort maintenance; its failure never changes an Applied reply.
/// Observe only floors from a fresh transaction after the effects' durable commit.
pub(super) async fn maintain(
    s: &mut Session,
    info: BackendInfo,
    horizons: &Horizons,
    now: std::time::Instant,
) -> Result<(), Failure> {
    if super::lifecycle::pin_receipts(s).await? {
        return Ok(());
    }
    let mut tx = begin(s).await?;
    let mut plan = LockPlan::default();
    plan.namespace(control::NAMESPACE.0, false);
    // The locks, the binding and the control keys: one round trip.
    let keys = lock_keys(false, &plan);
    let key_params = lock_params(&keys);
    let control_namespace: &[u8] = &control::NAMESPACE.0[..];
    let control_params: [Param; 1] = [&control_namespace];
    let mut stmts: Vec<Stmt> = Vec::with_capacity(keys.len() + 2);
    stmts.extend(
        keys.iter()
            .zip(&key_params)
            .map(|((_, e), k)| lock_stmt(*e, k)),
    );
    stmts.push(Stmt::Query(BIND, &[]));
    stmts.push(Stmt::Query(CONTROL_KEYS, &control_params));
    let mut answers = tx.pipeline(&stmts).await.into_iter();
    locked(&mut answers, &keys)?;
    bound(&next(&mut answers)?.0, info)?;
    let rows = next(&mut answers)?.0;
    drop(answers);
    for row in rows {
        let key: Vec<u8> = row.try_get(0).map_err(db)?;
        let Some(control::Key::Writer(writer)) = control::Key::decode(&key) else {
            continue;
        };
        let value = get(&mut tx, At::control(&key), true)
            .await?
            .ok_or(Failure::Corrupt)?;
        let floor = control::Writer::decode(value.expose_own(&Own::here()))
            .ok_or(Failure::Corrupt)?
            .retired_through;
        let collectible = {
            let mut cache = horizons.lock().map_err(|_| Failure::Corrupt)?;
            cache
                .entry(writer)
                .or_insert_with(|| Horizon::new(floor, now))
                .observe(floor, now)?
        };
        if collectible == 0 {
            continue;
        }
        let floor_bytes = collectible.to_le_bytes();
        // Compare unsigned little-endian epochs by bytes from most significant
        // to least significant, before LIMIT. Active epochs never hide old rows.
        let receipts=tx.query("SELECT operation,epoch FROM busbar_persistence_v4.receipts WHERE writer=$1 AND ROW(get_byte(epoch,7),get_byte(epoch,6),get_byte(epoch,5),get_byte(epoch,4),get_byte(epoch,3),get_byte(epoch,2),get_byte(epoch,1),get_byte(epoch,0)) <= ROW(get_byte($2::bytea,7),get_byte($2::bytea,6),get_byte($2::bytea,5),get_byte($2::bytea,4),get_byte($2::bytea,3),get_byte($2::bytea,2),get_byte($2::bytea,1),get_byte($2::bytea,0)) LIMIT 1000", &[&&writer[..], &&floor_bytes[..]]).await.map_err(db)?;
        for receipt in receipts {
            let operation = exact::<16>(receipt.try_get(0).map_err(db)?)?;
            let epoch = number(receipt.try_get(1).map_err(db)?)?;
            if epoch == 0 {
                return Err(Failure::Corrupt);
            }
            if epoch <= collectible {
                tx.execute(
                    "DELETE FROM busbar_persistence_v4.receipts WHERE writer=$1 AND operation=$2",
                    &[&&writer[..], &&operation[..]],
                )
                .await
                .map_err(db)?;
            }
        }
    }
    tx.commit().await.map_err(db)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lock_plan_maps_generations_and_promotes_collisions() {
        let namespace = [9; 16];
        let mut plan = LockPlan::default();
        plan.address(&generation_address(namespace));
        assert_eq!(plan.0.get(&namespace_lock(namespace)), Some(&false));
        plan.namespace(namespace, true);
        plan.namespace(namespace, false);
        // Simulate a distinct namespace hashing to the same native lock ID.
        plan.key(namespace_lock(namespace), false);
        assert_eq!(plan.0.len(), 1);
        assert_eq!(plan.0.get(&namespace_lock(namespace)), Some(&true));
        let before = plan.0.clone();
        plan.address(&Address {
            namespace: control::GENERATION_NAMESPACE.0,
            key: vec![0; 15],
        });
        plan.address(&Address {
            namespace: control::GENERATION_NAMESPACE.0,
            key: vec![0; 17],
        });
        assert_eq!(plan.0, before);
        assert!(plan.0.keys().all(|key| *key >= 0));
    }
    #[test]
    fn candidate_lock_order_is_independent_of_selector_order() {
        let address = |namespace| Address {
            namespace,
            key: vec![1],
        };
        let mut candidate = Candidate::<Own> {
            id: AttemptId {
                dataset: DatasetId([1; 16]),
                writer_epoch: 1,
                writer: [2; 16],
                execution_epoch: 1,
                operation: [3; 16],
            },
            codec: CANDIDATE_VERSION,
            time: None,
            result: held(vec![]),
            predicates: vec![
                Predicate {
                    address: generation_address([4; 16]),
                    expected: ExpectedValue::Absent,
                },
                Predicate {
                    address: address([5; 16]),
                    expected: ExpectedValue::Absent,
                },
            ],
            mutations: vec![
                Mutation::Put {
                    address: address([4; 16]),
                    value: held(vec![1]),
                },
                Mutation::DeleteRange {
                    namespace: NamespaceId([6; 16]),
                    prefix: vec![],
                    exact_key_length: 1,
                },
            ],
        };
        let first = LockPlan::candidate(&candidate);
        assert_eq!(first.0.get(&namespace_lock([4; 16])), Some(&true));
        assert_eq!(first.0.get(&namespace_lock([5; 16])), Some(&false));
        assert_eq!(first.0.get(&namespace_lock([6; 16])), Some(&true));
        assert_eq!(
            first.0.get(&namespace_lock(control::NAMESPACE.0)),
            Some(&false)
        );
        candidate.predicates.reverse();
        candidate.mutations.reverse();
        assert_eq!(first, LockPlan::candidate(&candidate));
        let keys: Vec<_> = first.0.keys().copied().collect();
        assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
        candidate.mutations.push(Mutation::Put {
            address: control_address(control::DATASET_KEY),
            value: held(vec![]),
        });
        assert_eq!(
            LockPlan::candidate(&candidate)
                .0
                .get(&namespace_lock(control::NAMESPACE.0)),
            Some(&true)
        );
    }
    #[test]
    fn locator_uses_full_binary_address() {
        let a = Address {
            namespace: [1; 16],
            key: vec![0, 255, 0],
        };
        let mut b = a.clone();
        b.key.push(0);
        assert_ne!(locator(&a), locator(&b));
        b = a.clone();
        b.namespace[0] = 2;
        assert_ne!(locator(&a), locator(&b));
        let long = Address {
            namespace: [0; 16],
            key: vec![255; 100_000],
        };
        assert_eq!(locator(&long).len(), 32);
    }
}
