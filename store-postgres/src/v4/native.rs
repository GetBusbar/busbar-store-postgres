// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::pgwire::{Converted, Param, Params, Query, Row, Sql, Stmt, Transaction};
use busbar_contract::abi::sdk::store::v4::backend::CommitSlot;
use busbar_contract::abi::sdk::store::v4::metadata;
/// Physical format: records plus one row per (writer, slot) (STORE-TRANSACTIONS §2.6).
/// A receipt-era dataset is refused at open (§2.9).
pub(super) use busbar_contract::abi::sdk::store::v4::slot::PHYSICAL_VERSION;
use busbar_contract::abi::sdk::store::v4::slot::{self as sdk_slot, Verdict};
use busbar_contract::persistence::control;
use std::collections::{BTreeMap, BTreeSet};
pub(super) const SCHEMA: &str = "CREATE SCHEMA busbar_persistence_v4;
CREATE TABLE busbar_persistence_v4.metadata (singleton boolean PRIMARY KEY CHECK(singleton), facts bytea NOT NULL, source_schema text NOT NULL);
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
    fn generation(ns: &'a [u8; 16]) -> Self {
        Self {
            namespace: control::GENERATION_NAMESPACE.0,
            key: ns,
        }
    }
}
impl<'a> From<&'a Address> for At<'a> {
    fn from(address: &'a Address) -> Self {
        Self {
            namespace: address.namespace,
            key: &address.key,
        }
    }
}
fn locator<'a>(at: impl Into<At<'a>>) -> [u8; 32] {
    thread_local! {
        /// The digest input (namespace, then key), reused by every lookup on this thread.
        static INPUT: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    let at = at.into();
    INPUT.with_borrow_mut(|bytes| {
        bytes.clear();
        bytes.extend_from_slice(&at.namespace);
        bytes.extend_from_slice(at.key);
        busbar_contract::abi::sdk::digest::sha256(bytes)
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
const SLOT_ROW: &str = "SELECT seq,fp,verdict,observed FROM busbar_persistence_v4.slots WHERE writer=$1 AND slot=$2 FOR UPDATE";
const SLOT_PLACEHOLDER: &str =
    "INSERT INTO busbar_persistence_v4.slots VALUES($1,$2,0,'\\x',0,0) ON CONFLICT DO NOTHING";
const PUT: &str = "INSERT INTO busbar_persistence_v4.records(locator,namespace,key,value) VALUES($1,$2,$3,$4) ON CONFLICT(locator) DO UPDATE SET value=EXCLUDED.value WHERE records.namespace=EXCLUDED.namespace AND records.key=EXCLUDED.key";
const DELETE: &str =
    "DELETE FROM busbar_persistence_v4.records WHERE locator=$1 AND namespace=$2 AND key=$3";
const DELETE_RANGE: &str = "DELETE FROM busbar_persistence_v4.records WHERE namespace=$1 AND substring(key FROM 1 FOR octet_length($2::bytea))=$2 AND octet_length(key)::numeric=$3::text::numeric";
const RECORD: &str = "UPDATE busbar_persistence_v4.slots SET seq=$3,fp=$4,verdict=$5,observed=$6 WHERE writer=$1 AND slot=$2";
const CLOSE_SLOTS: &str = "DELETE FROM busbar_persistence_v4.slots WHERE writer=$1";
const SCAN: &str = "SELECT key,value FROM busbar_persistence_v4.records WHERE namespace=$1 AND substring(key FROM 1 FOR octet_length($2::bytea))=$2 AND ($3::bool=false OR key>$4) ORDER BY key LIMIT $5";

/// The next answer of the op's last pipeline ([`crate::pgwire::Client::pipeline`]), as
/// `Transaction::query`/`execute` would have returned it: how many rows it carries (taken with
/// `Transaction::row`) and how many rows it affected.
fn next(tx: &mut Transaction<'_>) -> Result<(usize, u64), Failure> {
    tx.answer().ok_or(Failure::Unavailable)?.map_err(db)
}
/// The next answer's one row, as `Transaction::query_one` would have returned it.
fn one(tx: &mut Transaction<'_>) -> Result<Row, Failure> {
    match next(tx)?.0 {
        1 => tx.row().ok_or(Failure::Unavailable),
        _ => Err(Failure::Unavailable),
    }
}
/// The next answer's row, if one, as `Transaction::query_opt` would have returned it.
fn opt(tx: &mut Transaction<'_>) -> Result<Option<Row>, Failure> {
    match next(tx)?.0 {
        0 => Ok(None),
        1 => tx.row().ok_or(Failure::Unavailable).map(Some),
        _ => Err(Failure::Unavailable),
    }
}
/// A read's answer list, allocated once at its exact size (an allocation failure is overload).
fn reserve<T>(n: usize) -> Result<Vec<T>, Failure> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Failure::Overloaded)?;
    Ok(v)
}
/// One statement an op pipelines. Its parameters are the op's own data, borrowed, or made when
/// the statement is encoded (a record's locator digest, a generation's bytes), so a pipeline is
/// built lazily from the op's request and never collected.
#[derive(Clone, Copy)]
enum Q<'a> {
    /// An advisory transaction lock: exclusive or shared, and its key.
    Lock(bool, i64),
    /// The dataset binding ([`BIND`]).
    Bind,
    /// The server clock ([`NOW`]).
    Now,
    /// The record at an address, share-locked or not ([`GET`], [`GET_SHARE`]).
    Get(At<'a>, bool),
    /// A writer's slot row, locked ([`SLOT_ROW`]).
    SlotRow([u8; 16], i32),
    /// One page of a namespace ([`SCAN`]).
    Scan {
        namespace: &'a [u8],
        prefix: &'a [u8],
        resume: bool,
        after: &'a [u8],
        limit: i64,
    },
    /// An upsert of a record's value ([`PUT`]).
    Put(At<'a>, &'a [u8]),
    /// A namespace's generation record set to its advance ([`PUT`]).
    Advance(&'a [u8; 16], [u8; 8]),
    /// The removal of a record ([`DELETE`]).
    Delete(At<'a>),
    /// The removal of a key range ([`DELETE_RANGE`]): namespace, prefix, exact key length.
    DeleteRange(&'a [u8; 16], &'a [u8], u64),
    /// The Applied verdict in the locked slot row ([`RECORD`]).
    Record {
        writer: &'a [u8; 16],
        slot: i32,
        seq: i64,
        fp: &'a [u8; 32],
        verdict: i16,
        observed: i64,
    },
    /// The removal of a closed writer's slot rows ([`CLOSE_SLOTS`]).
    CloseSlots([u8; 16]),
}
impl Params for Q<'_> {
    fn count(&self) -> usize {
        match self {
            Self::Bind | Self::Now => 0,
            Self::Lock(..) | Self::Get(..) | Self::CloseSlots(_) => 1,
            Self::SlotRow(..) => 2,
            Self::Delete(_) | Self::DeleteRange(..) => 3,
            Self::Put(..) | Self::Advance(..) => 4,
            Self::Scan { .. } => 5,
            Self::Record { .. } => 6,
        }
    }
    fn put(&self, k: usize, to: &mut dyn FnMut(Param<'_>) -> Converted) -> Converted {
        match (*self, k) {
            (Self::Bind | Self::Now, _) => Ok(postgres_types::IsNull::Yes),
            (Self::Lock(_, key), _) => to(&key),
            (Self::Get(at, _) | Self::Put(at, _) | Self::Delete(at), 0) => {
                let digest = locator(at);
                to(&&digest[..])
            }
            (Self::Get(..), _) => Ok(postgres_types::IsNull::Yes),
            (Self::Put(at, _) | Self::Delete(at), 1) => to(&&at.namespace[..]),
            (Self::Put(at, _) | Self::Delete(at), 2) => to(&at.key),
            (Self::Put(_, value), _) => to(&value),
            (Self::Delete(_), _) => Ok(postgres_types::IsNull::Yes),
            (Self::Advance(ns, _), 0) => {
                let digest = locator(At::generation(ns));
                to(&&digest[..])
            }
            (Self::Advance(..), 1) => to(&&control::GENERATION_NAMESPACE.0[..]),
            (Self::Advance(ns, _), 2) => to(&&ns[..]),
            (Self::Advance(_, generation), _) => to(&&generation[..]),
            (Self::SlotRow(writer, _), 0) => to(&&writer[..]),
            (Self::SlotRow(_, slot), _) => to(&slot),
            (Self::Scan { namespace, .. }, 0) => to(&namespace),
            (Self::Scan { prefix, .. }, 1) => to(&prefix),
            (Self::Scan { resume, .. }, 2) => to(&resume),
            (Self::Scan { after, .. }, 3) => to(&after),
            (Self::Scan { limit, .. }, _) => to(&limit),
            (Self::DeleteRange(namespace, _, _), 0) => to(&&namespace[..]),
            (Self::DeleteRange(_, prefix, _), 1) => to(&prefix),
            (Self::DeleteRange(_, _, length), _) => {
                let (text, n) = length_text(&length)?;
                to(&std::str::from_utf8(&text[..n])?)
            }
            (Self::Record { writer, .. }, 0) => to(&&writer[..]),
            (Self::Record { slot, .. }, 1) => to(&slot),
            (Self::Record { seq, .. }, 2) => to(&seq),
            (Self::Record { fp, .. }, 3) => to(&&fp[..]),
            (Self::Record { verdict, .. }, 4) => to(&verdict),
            (Self::Record { observed, .. }, _) => to(&observed),
            (Self::CloseSlots(writer), _) => to(&&writer[..]),
        }
    }
}
impl Query for Q<'_> {
    fn sql(&self) -> Sql {
        Sql::Bound(match self {
            Self::Lock(true, _) => LOCK_EXCLUSIVE,
            Self::Lock(false, _) => LOCK_SHARED,
            Self::Bind => BIND,
            Self::Now => NOW,
            Self::Get(_, false) => GET,
            Self::Get(_, true) => GET_SHARE,
            Self::SlotRow(..) => SLOT_ROW,
            Self::Scan { .. } => SCAN,
            Self::Put(..) | Self::Advance(..) => PUT,
            Self::Delete(_) => DELETE,
            Self::DeleteRange(..) => DELETE_RANGE,
            Self::Record { .. } => RECORD,
            Self::CloseSlots(_) => CLOSE_SLOTS,
        })
    }
}
/// The advisory locks a plan takes, gate first, in key order.
fn lock_stmts<'a>(
    exclusive_gate: bool,
    plan: &'a LockPlan,
) -> impl Iterator<Item = Q<'a>> + Send + 'a {
    std::iter::once(Q::Lock(exclusive_gate, GLOBAL_GATE)).chain(
        plan.0
            .iter()
            .map(|(&key, &exclusive)| Q::Lock(exclusive, key)),
    )
}
/// Every lock's answer, in order ([`lock_stmts`]).
fn locked(tx: &mut Transaction<'_>, plan: &LockPlan) -> Result<(), Failure> {
    for _ in 0..=plan.0.len() {
        one(tx)?;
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
/// The judgement of the metadata the server answered (the next answer): this very dataset.
fn bound(tx: &mut Transaction<'_>, info: BackendInfo) -> Result<(), Failure> {
    if next(tx)?.0 != 1 {
        return Err(Failure::Corrupt);
    }
    let row = tx.row().ok_or(Failure::Unavailable)?;
    if !row.try_get::<_, bool>(0).map_err(db)? {
        return Err(Failure::Corrupt);
    }
    let facts: &[u8] = row.try_get(1).map_err(db)?;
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
struct Prefetched<'e, 'i> {
    expected: &'i mut (dyn Iterator<Item = At<'e>> + Send),
    /// The next get expected, taken from `expected` ahead of its turn.
    head: Option<At<'e>>,
    /// A get missed the expectation: the answers sent ahead were dropped.
    missed: bool,
}
impl<'e, 'i> Prefetched<'e, 'i> {
    fn new(expected: &'i mut (dyn Iterator<Item = At<'e>> + Send)) -> Self {
        Self {
            head: expected.next(),
            expected,
            missed: false,
        }
    }
    /// [`get`] of `a` without share, from the pipeline when it is the next one sent ahead.
    async fn get(
        &mut self,
        tx: &mut Transaction<'_>,
        a: At<'_>,
    ) -> Result<Option<Secret<Vec<u8>, Own>>, Failure> {
        if !queried(a) {
            return Ok(None);
        }
        if !self.missed && self.head.is_some_and(|e| same(e, a)) {
            self.head = self.expected.next();
            return fetched(opt(tx)?, a);
        }
        if !self.missed {
            self.missed = true;
            tx.forget_answers();
        }
        get(tx, a, false).await
    }
}
/// Whether two addresses are the same.
fn same(x: At<'_>, y: At<'_>) -> bool {
    x.namespace == y.namespace && x.key == y.key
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
    let mut tx = s
        .client()
        .transaction_then(&mut [Stmt::Simple(SET_DURABLE), Stmt::Query(DURABLE, &[])].into_iter())
        .await
        .map_err(db)?;
    next(&mut tx)?;
    if !one(&mut tx)?.try_get::<_, bool>(0).map_err(db)? {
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
        let schema: Option<String> = tx
            .query_one("SELECT current_schema()::text", &[])
            .await
            .map_err(db)?
            .try_get(0)
            .map_err(db)?;
        create(tx.client(), schema.as_deref().ok_or(Failure::Refused)?).await?;
    }
    let foreign: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE left(n.nspname,3)<>'pg_' AND n.nspname NOT IN ('information_schema','busbar_persistence_v4') AND c.relkind IN ('r','p','v','m','f','S'))", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
    if foreign && !allow_legacy {
        return Err(Failure::Refused.into());
    }
    let info = admitted(&mut tx).await?;
    tx.commit().await.map_err(db)?;
    super::lifecycle::establish_origin(s, info).await?;
    Ok(info)
}
/// The ordinary open, after the store's own data step (`crate::migrate::data`) left a native store
/// that is current and bound to this deployment's schema: the native metadata and schema checked
/// under the gate. Other applications' relations in the database are not this store's concern
/// (the data step's schema binding replaces the old "refuse any other relation" rule).
pub(super) async fn open(s: &mut Session) -> Result<BackendInfo, Open> {
    let mut tx = begin(s).await?;
    locks(&mut tx, true, &LockPlan::default()).await?;
    let info = admitted(&mut tx).await?;
    tx.commit().await.map_err(db)?;
    Ok(info)
}
/// Create the native schema and its metadata row, bound to `source_schema` (the schema this
/// deployment's url resolves to, `current_schema()`), on a connection inside the caller's
/// transaction.
pub(crate) async fn create(
    c: &mut crate::pgwire::Client,
    source_schema: &str,
) -> Result<BackendInfo, Failure> {
    c.batch_execute(SCHEMA).await.map_err(db)?;
    let row = c.query_one("SELECT uuid_send(gen_random_uuid()), uuid_send(gen_random_uuid()), uuid_send(gen_random_uuid())", &[]).await.map_err(db)?;
    let info = BackendInfo {
        dataset: DatasetId(exact(row.try_get(0).map_err(db)?)?),
        atomic_domain: exact(row.try_get(1).map_err(db)?)?,
        clock_authority: exact(row.try_get(2).map_err(db)?)?,
        physical_version: PHYSICAL_VERSION,
        durability: Durability::Local,
    };
    let bytes = metadata::encode(info).map_err(|_| Failure::Corrupt)?;
    c.execute(
        "INSERT INTO busbar_persistence_v4.metadata VALUES(true,$1,$2)",
        &[&&bytes[..], &source_schema],
    )
    .await
    .map_err(db)?;
    Ok(info)
}
/// The native metadata, judged: exactly one row, this build's physical version, durable, and the
/// native schema exactly as created.
async fn admitted(tx: &mut Transaction<'_>) -> Result<BackendInfo, Open> {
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
    Ok(info)
}
pub(super) async fn validate_schema(tx: &mut crate::pgwire::Client) -> Result<(), Failure> {
    let rows = tx.query("SELECT c.relname::text,a.attname::text,t.typname::text,a.attnotnull FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid JOIN pg_catalog.pg_type t ON t.oid=a.atttypid WHERE n.nspname='busbar_persistence_v4' AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum", &[]).await.map_err(db)?;
    let expected = [
        ("metadata", "singleton", "bool"),
        ("metadata", "facts", "bytea"),
        ("metadata", "source_schema", "text"),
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
    let plan = LockPlan::default();
    tx.pipeline(&mut lock_stmts(false, &plan).chain([Q::Bind, Q::Now]))
        .await;
    locked(&mut tx, &plan)?;
    bound(&mut tx, info)?;
    let answer = observed(&one(&mut tx)?, info)?;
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
    // The locks, the binding, the clock and (with no time guard to judge first) every value:
    // one round trip. The reads take no lock, so one sent ahead of a refusal changes nothing.
    let guarded = r.time.is_some();
    let gets = || {
        r.addresses
            .iter()
            .map(At::from)
            .filter(|a| queried(*a))
            .map(|a| Q::Get(a, false))
    };
    tx.pipeline(
        &mut lock_stmts(false, &plan)
            .chain([Q::Bind, Q::Now])
            .chain(gets().filter(|_| !guarded)),
    )
    .await;
    locked(&mut tx, &plan)?;
    bound(&mut tx, info)?;
    let now = observed(&one(&mut tx)?, info)?;
    let result = if r.time.is_some_and(|t| !t.permits(now.unix_seconds)) {
        ReadResult::TimeGuardFailed { observed_at: now }
    } else {
        if guarded {
            tx.pipeline(&mut gets()).await;
        }
        let mut values = reserve(r.addresses.len())?;
        for a in &r.addresses {
            values.push(if queried(a.into()) {
                fetched(opt(&mut tx)?, a.into())?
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
    // The locks, the binding, the generation and the page: one round trip. The page is a read
    // that takes no lock, so one sent ahead of a stale refusal changes nothing.
    let generation_at = At::generation(&r.namespace.0);
    // Raw bytea ordering, independent of the fixed-width indexed point locator.
    let page_query = Q::Scan {
        namespace: &r.namespace.0[..],
        prefix: &r.prefix[..],
        resume: r.after.is_some(),
        after: r.after.as_deref().unwrap_or_default(),
        limit: i64::try_from(r.max_items.saturating_add(1)).unwrap_or(i64::MAX),
    };
    tx.pipeline(
        &mut lock_stmts(r.namespace == control::GENERATION_NAMESPACE, &plan).chain([
            Q::Bind,
            Q::Get(generation_at, false),
            page_query,
        ]),
    )
    .await;
    locked(&mut tx, &plan)?;
    bound(&mut tx, info)?;
    let generation = generation_of(fetched(opt(&mut tx)?, generation_at)?)?;
    if !r.allow_change && r.generation.is_some_and(|g| g != generation) {
        return Err(Failure::StaleScan);
    }
    let (rows, _) = next(&mut tx)?;
    let mut page = Page {
        generation,
        rows: Vec::new(),
        next: None,
    };
    let mut used = 0usize;
    for _ in 0..rows {
        let row = tx.row().ok_or(Failure::Unavailable)?;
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
/// Step 1's judgement of the slot row the server answered (and locked).
fn locked_slot(row: Option<Row>) -> Result<Option<Locked>, Failure> {
    let Some(row) = row else {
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
/// Step 1: read and lock the slot row.
async fn slot_row(
    tx: &mut Transaction<'_>,
    writer: [u8; 16],
    slot: i32,
) -> Result<Option<Locked>, Failure> {
    locked_slot(
        tx.query_opt(SLOT_ROW, &[&&writer[..], &slot])
            .await
            .map_err(db)?,
    )
}
/// A recorded verdict's columns, as [`RECORD`] binds them after the writer and slot.
fn record_columns(verdict: Verdict, observed_at: ClockObservation) -> Result<(i16, i64), Failure> {
    let observed = i64::try_from(observed_at.unix_seconds).map_err(|_| Failure::Corrupt)?;
    Ok((i16::from(verdict.to_u8()), observed))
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
    let (verdict, observed) = record_columns(verdict, observed_at)?;
    let changed = tx
        .execute(
            RECORD,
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
    let initialization = control::initialization(&prepared, info.dataset);
    // The locks, the binding and (for a slotted send) the locked slot row: one round trip.
    tx.pipeline(
        &mut lock_stmts(initialization, &plan)
            .chain([Q::Bind])
            .chain(row.map(|(index, _)| Q::SlotRow(writer_id, index))),
    )
    .await;
    locked(&mut tx, &plan)?;
    bound(&mut tx, info)?;
    let current = if row.is_some() {
        locked_slot(opt(&mut tx)?)?
    } else {
        None
    };
    // Steps 1-3: the slot row precedes fences. A missing row counts as seq 0.
    if let Some((index, _)) = row {
        let current = match current {
            Some(current) => current,
            None => {
                // A concurrent first use blocks here on the in-progress tuple; the
                // re-select (a new statement snapshot) then sees its committed row.
                tx.execute(SLOT_PLACEHOLDER, &[&&writer_id[..], &index])
                    .await
                    .map_err(db)?;
                slot_row(&mut tx, writer_id, index)
                    .await?
                    .ok_or(Failure::Corrupt)?
            }
        };
        let seq = slot.seq();
        if seq < current.seq {
            let observed_at = observation(&mut tx, info).await?;
            return Ok(Committed {
                observed_at,
                decision: Decision::Stale,
            });
        }
        if seq == current.seq {
            let recorded = current.row.ok_or(Failure::Corrupt)?;
            if recorded.fp != fp {
                let observed_at = observation(&mut tx, info).await?;
                return Ok(Committed {
                    observed_at,
                    decision: Decision::OpIdConflict,
                });
            }
            // The in-doubt op's own retry replays its recorded verdict and observation.
            let (decision, observed_at) = recorded.replay(info.clock_authority);
            return Ok(Committed {
                observed_at,
                decision,
            });
        }
    }
    // Step 4: fence. A missing root or writer row is not admitted.
    let writer_key = control::writer_key(c.id.writer);
    let root_at = At::control(control::DATASET_KEY);
    let writer_at = At::control(&writer_key);
    // The clock and every read the checks below make (predicates, replaced control records,
    // affected generations), in the order they make them. They take no lock, so one sent ahead
    // of a refusal changes nothing.
    // Only the gets [`get`] sends to the server are expected (a malformed generation key is
    // answered without one).
    let mut affected = BTreeSet::new();
    for m in &c.mutations {
        affected.insert(match m {
            Mutation::Put { address, .. } | Mutation::Delete(address) => address.namespace,
            Mutation::DeleteRange { namespace, .. } => namespace.0,
        });
    }
    let (root, writer, initializing, ahead) = if initialization {
        let root = get(&mut tx, root_at, true).await?;
        let initializing = if root.is_none() {
            tx.batch_execute("LOCK TABLE busbar_persistence_v4.records, busbar_persistence_v4.slots IN EXCLUSIVE MODE").await.map_err(db)?;
            // The emptiness proof counts every record `control::counts_toward_empty` counts: all but
            // the import namespace R, which this store's migrate fills before admission. Slot rows
            // all count.
            let empty:bool=tx.query_one("SELECT NOT EXISTS(SELECT 1 FROM busbar_persistence_v4.records WHERE namespace<>$1) AND NOT EXISTS(SELECT 1 FROM busbar_persistence_v4.slots)",&[&&control::IMPORT_NAMESPACE.0[..]]).await.map_err(db)?.try_get(0).map_err(db)?;
            if !empty {
                // An evaluated answer, as every store gives it: this send applied nothing.
                let observed_at = observation(&mut tx, info).await?;
                return Ok(Committed {
                    observed_at,
                    decision: Decision::Fenced,
                });
            }
            true
        } else {
            false
        };
        let writer = get(&mut tx, writer_at, true).await?;
        (root, writer, initializing, false)
    } else {
        // Both control rows, share-locked in the same order, then the reads: one round trip.
        tx.pipeline(
            &mut [Q::Get(root_at, true), Q::Get(writer_at, true)]
                .into_iter()
                .chain(reads(c, &affected)),
        )
        .await;
        let root = fetched(opt(&mut tx)?, root_at)?;
        let writer = fetched(opt(&mut tx)?, writer_at)?;
        (root, writer, false, true)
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
            let observed_at = if ahead {
                observed(&one(&mut tx)?, info)?
            } else {
                observation(&mut tx, info).await?
            };
            return Ok(Committed {
                observed_at,
                decision: Decision::Fenced,
            });
        }
    }
    if !ahead {
        tx.pipeline(&mut reads(c, &affected)).await;
    }
    // Share locks survive until COMMIT. A closing writer transition must wait for these
    // admitted transactions before it deletes the writer's slot rows.
    // Step 5: time guard, then predicates; every evaluated verdict is recorded (step 6).
    let observed_at = observed(&one(&mut tx)?, info)?;
    let mut expected = expected_gets(c, &affected);
    let mut prefetched = Prefetched::new(&mut expected);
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
        let value = prefetched.get(&mut tx, (&p.address).into()).await?;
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
            let previous = prefetched.get(&mut tx, address.into()).await?;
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
        }
        namespaces.insert(namespace, 0);
    }
    // Namespace-exclusive transaction locks stabilize predicates and ranges,
    // including absence, and protect every affected generation through COMMIT.
    for (ns, advance) in &mut namespaces {
        *advance = generation_of(prefetched.get(&mut tx, At::generation(ns)).await?)?
            .checked_add(1)
            .ok_or(Failure::Refused)?;
    }
    let applied = Recorded {
        writer: writer_id,
        row,
        fp,
        observed_at,
    };
    write_effects(&mut tx, &prepared, &namespaces, &applied).await?;
    tx.commit().await.map_err(|_| Failure::Unknown)?;
    Ok(Committed {
        observed_at,
        decision: Decision::Applied(held(Vec::new())),
    })
}
/// The Applied verdict an admitted slotted send records in its locked slot row (step 6).
struct Recorded {
    writer: [u8; 16],
    row: Option<(i32, i64)>,
    fp: [u8; 32],
    observed_at: ClockObservation,
}
/// A key length as the text `$3::text` takes, written into a stack buffer: the buffer and how
/// much of it the text fills.
fn length_text(n: &impl std::fmt::Display) -> Result<([u8; 20], usize), std::io::Error> {
    let mut text = [0u8; 20];
    let free = {
        let mut out = &mut text[..];
        std::io::Write::write_fmt(&mut out, format_args!("{n}"))?;
        out.len()
    };
    Ok((text, 20 - free))
}
/// The writer a mutation closes (step 7): a control-namespace writer record whose
/// retired_through reached its admitted_through.
fn closed_writer(m: &Mutation<Own>) -> Option<[u8; 16]> {
    let Mutation::Put { address, value } = m else {
        return None;
    };
    if address.namespace != control::NAMESPACE.0 {
        return None;
    }
    let control::Key::Writer(id) = control::Key::decode(&address.key)? else {
        return None;
    };
    control::Writer::decode(value.expose_own(&Own::here()))
        .is_some_and(|w| w.retired_through == w.admitted_through)
        .then_some(id)
}
/// The gets [`commit`]'s checks make, in the order they make them: every predicate, then every
/// replaced control record (each only when [`get`] asks the server for it), then each affected
/// namespace's generation.
fn expected_gets<'a>(
    c: &'a Candidate<Own>,
    affected: &'a BTreeSet<[u8; 16]>,
) -> impl Iterator<Item = At<'a>> + Send + 'a {
    c.predicates
        .iter()
        .map(|p| At::from(&p.address))
        .chain(c.mutations.iter().filter_map(|m| match m {
            Mutation::Put { address, .. } if address.namespace == control::NAMESPACE.0 => {
                Some(At::from(address))
            }
            _ => None,
        }))
        .filter(|a| queried(*a))
        .chain(affected.iter().map(At::generation))
}
/// The clock, then every get [`commit`]'s checks make ([`expected_gets`]).
fn reads<'a>(
    c: &'a Candidate<Own>,
    affected: &'a BTreeSet<[u8; 16]>,
) -> impl Iterator<Item = Q<'a>> + Send + 'a {
    std::iter::once(Q::Now).chain(expected_gets(c, affected).map(|a| Q::Get(a, false)))
}
/// A put's answers: the full address the server holds, then the one row the upsert wrote.
fn put_answered(tx: &mut Transaction<'_>, a: At<'_>) -> Result<(), Failure> {
    // Verify full address even for a digest conflict: never overwrite a collision.
    if queried(a) {
        verified(opt(tx)?, a)?;
    }
    if next(tx)?.1 != 1 {
        return Err(Failure::Corrupt);
    }
    Ok(())
}
/// The statements [`write_effects`] pipelines, in its order: each effect (a put or delete after its
/// address check), each generation advance (likewise), `record`, then each closed writer's slot-row
/// removal.
fn effect_stmts<'a>(
    c: &'a Candidate<Own>,
    advances: &'a BTreeMap<[u8; 16], u64>,
    record: Option<Q<'a>>,
) -> impl Iterator<Item = Q<'a>> + Send + 'a {
    let effects = c.mutations.iter().flat_map(|m| {
        let (check, effect) = match m {
            Mutation::Put { address, value } => (
                Some(At::from(address)),
                Q::Put(At::from(address), value.expose_own(&Own::here())),
            ),
            Mutation::Delete(address) => (Some(At::from(address)), Q::Delete(At::from(address))),
            Mutation::DeleteRange {
                namespace,
                prefix,
                exact_key_length,
            } => (
                None,
                Q::DeleteRange(&namespace.0, prefix, *exact_key_length),
            ),
        };
        check
            .filter(|a| queried(*a))
            .map(|a| Q::Get(a, false))
            .into_iter()
            .chain(std::iter::once(effect))
    });
    let generations = advances.iter().flat_map(|(ns, generation)| {
        let at = At::generation(ns);
        queried(at)
            .then_some(Q::Get(at, false))
            .into_iter()
            .chain(std::iter::once(Q::Advance(ns, generation.to_le_bytes())))
    });
    // Closure deletes the closed writer's rows, serialized by the exclusive control-namespace
    // lock and the writer row share locks of its admitted transactions.
    let closes = c
        .mutations
        .iter()
        .filter_map(closed_writer)
        .map(Q::CloseSlots);
    effects.chain(generations).chain(record).chain(closes)
}
/// Every effect of an admitted candidate, in the order the candidate lists them, then the
/// generation advances, the slot row's Applied verdict and the closed writers' slot rows: one
/// round trip (per [`crate::pgwire::Client::pipeline`] bound). Each put and delete still verifies
/// the full address the server holds first, and is judged in order; the transaction commits only
/// when every one passed, so a statement sent ahead of a refusal is rolled back with it, and an
/// upsert never overwrites a collision.
async fn write_effects(
    tx: &mut Transaction<'_>,
    prepared: &PreparedCandidate<Own>,
    advances: &BTreeMap<[u8; 16], u64>,
    slot: &Recorded,
) -> Result<(), Failure> {
    let c = prepared.candidate();
    // Step 6: the Applied verdict in the locked slot row (a self-fenced send has none).
    let record = match slot.row {
        Some((index, seq)) => {
            let (verdict, observed) = record_columns(Verdict::Applied, slot.observed_at)?;
            Some(Q::Record {
                writer: &slot.writer,
                slot: index,
                seq,
                fp: &slot.fp,
                verdict,
                observed,
            })
        }
        None => None,
    };
    tx.pipeline(&mut effect_stmts(c, advances, record)).await;
    // Judge every answer in the order running each statement in turn would have.
    for m in &c.mutations {
        match m {
            Mutation::Put { address, .. } => put_answered(tx, address.into())?,
            Mutation::Delete(address) => {
                if queried(address.into()) {
                    verified(opt(tx)?, address.into())?;
                }
                next(tx)?;
            }
            Mutation::DeleteRange { .. } => {
                next(tx)?;
            }
        }
    }
    for ns in advances.keys() {
        put_answered(tx, At::generation(ns))?;
    }
    if slot.row.is_some() && next(tx)?.1 != 1 {
        return Err(Failure::Corrupt);
    }
    for _ in c.mutations.iter().filter_map(closed_writer) {
        next(tx)?;
    }
    Ok(())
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
