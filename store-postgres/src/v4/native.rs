// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::pgwire::Transaction;
use busbar_contract::abi::sdk::store::v4::backend::CommitSlot;
use busbar_contract::abi::sdk::store::v4::metadata;
/// Physical format: records plus one row per (writer, slot) (STORE-TRANSACTIONS §2.6).
/// A receipt-era dataset is refused at open (§2.9).
pub(super) use busbar_contract::abi::sdk::store::v4::slot::PHYSICAL_VERSION;
use busbar_contract::abi::sdk::store::v4::slot::{self as sdk_slot, Verdict};
use busbar_contract::persistence::control;
use std::collections::BTreeMap;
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
        "SELECT pg_catalog.pg_advisory_xact_lock($1)"
    } else {
        "SELECT pg_catalog.pg_advisory_xact_lock_shared($1)"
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
async fn begin(s: &mut Session) -> Result<Transaction<'_>, Failure> {
    let mut tx = s.client().transaction().await.map_err(db)?;
    tx.batch_execute(
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED; SET LOCAL synchronous_commit = on",
    )
    .await
    .map_err(db)?;
    let row = tx.query_one("SELECT current_setting('fsync') = 'on' AND current_setting('full_page_writes') = 'on' AND current_setting('synchronous_commit') = 'on' AND NOT pg_catalog.pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'", &[]).await.map_err(db)?;
    if !row.try_get::<_, bool>(0).map_err(db)? {
        return Err(Failure::Refused);
    }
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
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM pg_catalog.clock_timestamp()))::bigint",
            &[],
        )
        .await
        .map_err(db)?
        .try_get(0)
        .map_err(db)?;
    Ok(ClockObservation {
        authority: info.clock_authority,
        unix_seconds: u64::try_from(now).map_err(|_| Failure::Corrupt)?,
    })
}
async fn get(
    tx: &mut Transaction<'_>,
    a: At<'_>,
    share: bool,
) -> Result<Option<Secret<Vec<u8>, Own>>, Failure> {
    if a.namespace == control::GENERATION_NAMESPACE.0 && a.key.len() != 16 {
        return Ok(None);
    }
    let digest = locator(a);
    let sql = if share {
        "SELECT namespace,key,value FROM busbar_persistence_v4.records WHERE locator=$1 FOR SHARE"
    } else {
        "SELECT namespace,key,value FROM busbar_persistence_v4.records WHERE locator=$1"
    };
    let Some(row) = tx.query_opt(sql, &[&&digest[..]]).await.map_err(db)? else {
        return Ok(None);
    };
    let ns: Vec<u8> = row.try_get(0).map_err(db)?;
    let key: Vec<u8> = row.try_get(1).map_err(db)?;
    if ns != a.namespace || key != a.key {
        return Err(Failure::Corrupt);
    }
    Ok(Some(held(row.try_get(2).map_err(db)?)))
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
async fn generation(tx: &mut Transaction<'_>, ns: [u8; 16]) -> Result<u64, Failure> {
    match get(tx, At::generation(&ns), false).await? {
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
async fn put(tx: &mut Transaction<'_>, a: At<'_>, value: &[u8]) -> Result<(), Failure> {
    // Verify full address even for a digest conflict: never overwrite a collision.
    get(tx, a, false).await?;
    let digest = locator(a);
    let changed=tx.execute("INSERT INTO busbar_persistence_v4.records(locator,namespace,key,value) VALUES($1,$2,$3,$4) ON CONFLICT(locator) DO UPDATE SET value=EXCLUDED.value WHERE records.namespace=EXCLUDED.namespace AND records.key=EXCLUDED.key",&[&&digest[..],&&a.namespace[..],&a.key,&value]).await.map_err(db)?;
    if changed != 1 {
        return Err(Failure::Corrupt);
    }
    Ok(())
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
    locks(&mut tx, false, &LockPlan::default()).await?;
    bind(&mut tx, info).await?;
    let answer = observation(&mut tx, info).await?;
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
    locks(&mut tx, false, &plan).await?;
    bind(&mut tx, info).await?;
    let now = observation(&mut tx, info).await?;
    let result = if r.time.is_some_and(|t| !t.permits(now.unix_seconds)) {
        ReadResult::TimeGuardFailed { observed_at: now }
    } else {
        let mut values = Vec::new();
        for a in &r.addresses {
            values.push(get(&mut tx, a.into(), false).await?)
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
    locks(&mut tx, r.namespace == control::GENERATION_NAMESPACE, &plan).await?;
    bind(&mut tx, info).await?;
    let generation = generation(&mut tx, r.namespace.0).await?;
    if !r.allow_change && r.generation.is_some_and(|g| g != generation) {
        return Err(Failure::StaleScan);
    }
    // Raw bytea ordering, independent of the fixed-width indexed point locator.
    let row_limit = i64::try_from(r.max_items.saturating_add(1)).unwrap_or(i64::MAX);
    let rows=tx.query("SELECT key,value FROM busbar_persistence_v4.records WHERE namespace=$1 AND substring(key FROM 1 FOR octet_length($2::bytea))=$2 AND ($3::bool=false OR key>$4) ORDER BY key LIMIT $5",&[&&r.namespace.0[..],&&r.prefix[..],&r.after.is_some(),&r.after.as_deref().unwrap_or_default(),&row_limit]).await.map_err(db)?;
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
    locks(&mut tx, control::initialization(c, info.dataset), &plan).await?;
    bind(&mut tx, info).await?;
    // Steps 1-3: the slot row precedes fences. A missing row counts as seq 0.
    if let Some((index, _)) = row {
        let current = match slot_row(&mut tx, writer_id, index).await? {
            Some(current) => current,
            None => {
                // A concurrent first use blocks here on the in-progress tuple; the
                // re-select (a new statement snapshot) then sees its committed row.
                tx.execute(
                    "INSERT INTO busbar_persistence_v4.slots VALUES($1,$2,0,'\\x',0,0) ON CONFLICT DO NOTHING",
                    &[&&writer_id[..], &index],
                )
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
    let root = get(&mut tx, At::control(control::DATASET_KEY), true).await?;
    let initializing = if root.is_none() && control::initialization(c, info.dataset) {
        tx.batch_execute("LOCK TABLE busbar_persistence_v4.records, busbar_persistence_v4.slots IN EXCLUSIVE MODE").await.map_err(db)?;
        let empty:bool=tx.query_one("SELECT NOT EXISTS(SELECT 1 FROM busbar_persistence_v4.records) AND NOT EXISTS(SELECT 1 FROM busbar_persistence_v4.slots)",&[]).await.map_err(db)?.try_get(0).map_err(db)?;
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
    let writer = get(
        &mut tx,
        At::control(&control::writer_key(c.id.writer)),
        true,
    )
    .await?;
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
            let observed_at = observation(&mut tx, info).await?;
            return Ok(Committed {
                observed_at,
                decision: Decision::Fenced,
            });
        }
    }
    // Share locks survive until COMMIT. A closing writer transition must wait for these
    // admitted transactions before it deletes the writer's slot rows.
    // Step 5: time guard, then predicates; every evaluated verdict is recorded (step 6).
    let observed_at = observation(&mut tx, info).await?;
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
        let value = get(&mut tx, (&p.address).into(), false).await?;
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
            let previous = get(&mut tx, address.into(), false).await?;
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
        *advance = generation(&mut tx, *ns)
            .await?
            .checked_add(1)
            .ok_or(Failure::Refused)?;
    }
    for m in &c.mutations {
        match m {
            Mutation::Put { address, value } => {
                put(&mut tx, address.into(), value.expose_own(&Own::here())).await?
            }
            Mutation::Delete(address) => {
                get(&mut tx, address.into(), false).await?;
                let digest = locator(address);
                tx.execute("DELETE FROM busbar_persistence_v4.records WHERE locator=$1 AND namespace=$2 AND key=$3",&[&&digest[..],&&address.namespace[..],&&address.key[..]]).await.map_err(db)?;
            }
            Mutation::DeleteRange {
                namespace,
                prefix,
                exact_key_length,
            } => {
                // The length goes as text (`$3::text`), written into a stack buffer.
                let mut text = [0u8; 20];
                let free = {
                    let mut out = &mut text[..];
                    std::io::Write::write_fmt(&mut out, format_args!("{exact_key_length}"))
                        .map_err(|_| Failure::Refused)?;
                    out.len()
                };
                let length = std::str::from_utf8(&text[..text.len() - free])
                    .map_err(|_| Failure::Refused)?;
                tx.execute("DELETE FROM busbar_persistence_v4.records WHERE namespace=$1 AND substring(key FROM 1 FOR octet_length($2::bytea))=$2 AND octet_length(key)::numeric=$3::text::numeric",&[&&namespace.0[..],&&prefix[..],&length]).await.map_err(db)?;
            }
        }
    }
    for (ns, generation) in &namespaces {
        put(&mut tx, At::generation(ns), &generation.to_le_bytes()).await?;
    }
    record(&mut tx, writer_id, row, &fp, Verdict::Applied, observed_at).await?;
    // Closure deletes the closed writer's rows, serialized by the exclusive control-namespace
    // lock and the writer row share locks of its admitted transactions.
    for id in closed {
        tx.execute(
            "DELETE FROM busbar_persistence_v4.slots WHERE writer=$1",
            &[&&id[..]],
        )
        .await
        .map_err(db)?;
    }
    tx.commit().await.map_err(|_| Failure::Unknown)?;
    Ok(Committed {
        observed_at,
        decision: Decision::Applied(held(Vec::new())),
    })
}

async fn bind(tx: &mut Transaction<'_>, info: BackendInfo) -> Result<(), Failure> {
    let rows = tx
        .query(
            "SELECT singleton,facts FROM busbar_persistence_v4.metadata",
            &[],
        )
        .await
        .map_err(db)?;
    if rows.len() != 1 || !rows[0].try_get::<_, bool>(0).map_err(db)? {
        return Err(Failure::Corrupt);
    }
    let facts: Vec<u8> = rows[0].try_get(1).map_err(db)?;
    if metadata::decode(&facts).map_err(|_| Failure::Corrupt)? != info {
        return Err(Failure::Corrupt);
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
