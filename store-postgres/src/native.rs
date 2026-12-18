// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE NATIVE STATEMENTS (IF §8.1, STORE-TRANSACTIONS §2.5 M1 and §2.6 postgres): read, scan, commit and
//! clock over PostgreSQL. A store is a driver: it runs M1 and reports facts. It decodes no control record and
//! knows no writer, epoch or closure; core fences, judges and retries.
//!
//! Physical format (`physical_version` 4): records keyed by a SHA-256 point locator (the full address is
//! verified on every read and write, so a digest collision is refused, never overwritten), one row per
//! (writer, slot) for the slot record (G1), one generation record per mutated namespace in
//! `GENERATION_NS` (G2, written only here), and the index a scan page and a range delete walk
//! ([`INDEX`]; format 3 had none, so each read the whole table: `crate::migrate` adds it at open).
//!
//! The advisory locks a request takes are the SDK's `prelude_order` over its addresses and nothing else (N12):
//! each namespace once, exclusive if mutated, else shared. A scan locks its namespace shared; a clock locks
//! nothing. A scan page is one READ COMMITTED `SELECT`, a consistent statement snapshot.
//!
//! With prepared statements, a read, scan page or clock fits one round trip when its pipeline
//! fits one wire batch. Larger pipelines take one trip per batch. Reads group up to 128 locators
//! per lookup and send COMMIT behind the lookups. A commit has separate pipelines for checks
//! and effects, then COMMIT. A slot's first use adds a pipeline.

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
use busbar_plugin_sdk::typed::store::plumbing::{
    self as slot, CommitSlot, Judgement, SlotRow, Use, Verdict,
};
use busbar_plugin_sdk::typed::store::{self as wire, room};
use busbar_plugin_sdk::typed::Ctx;

use crate::pgtypes::IsNull;
use crate::pgwire::{Converted, Param, Params, Query, ReadBudget, Row, Sql, Transaction};
use crate::Session;
use busbar_plugin_sdk::secure::SecureVec as Held;

/// The store's physical format: STORE-TRANSACTIONS r39's records plus one row per (writer, slot), no
/// epoch rows (format 3), and the scan index (format 4). Format 3 is brought to 4 at open
/// (`crate::migrate`); a receipt-era dataset is refused there (M4).
pub(crate) const PHYSICAL_VERSION: u32 = 4;
/// The format this build indexes in place.
pub(crate) const UNINDEXED_VERSION: u32 = 3;

/// How much of a key the scan index holds: well inside a B-tree entry's limit whatever the key's
/// length, and longer than any key core writes today, so the index orders them exactly.
const KEY_HEAD: usize = 1024;

/// The scan index: a namespace's keys in key order, by their first [`KEY_HEAD`] bytes.
pub(crate) const INDEX: &str = "CREATE INDEX records_by_key ON busbar_persistence_v4.records (namespace, substr(key, 1, 1024))";

pub(crate) const SCHEMA: &str = "CREATE SCHEMA busbar_persistence_v4;
CREATE TABLE busbar_persistence_v4.metadata (singleton boolean PRIMARY KEY CHECK(singleton), facts bytea NOT NULL, source_schema text NOT NULL);
CREATE TABLE busbar_persistence_v4.records (locator bytea PRIMARY KEY, namespace bytea NOT NULL, key bytea NOT NULL, value bytea NOT NULL);
CREATE TABLE busbar_persistence_v4.slots(writer bytea NOT NULL, slot int4 NOT NULL CHECK (slot >= 0), seq int8 NOT NULL, fp bytea NOT NULL, verdict int2 NOT NULL, observed int8 NOT NULL, PRIMARY KEY(writer, slot));";

/// Why an operation did not run to an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The server failed or the connection did: unevaluated or unknown (core resolves by readback).
    Unavailable,
    /// The request cannot be run: a definite refusal, nothing written.
    Invalid(&'static str),
    /// Stored state is not what this store wrote.
    Corrupt,
    /// An allocation or a size limit.
    Overloaded,
    /// The dataset is of another physical version (M4): refused, nothing written.
    Version(&'static str),
    /// The server answered a statement with an `ErrorResponse` naming this SQLSTATE: the statement and its
    /// transaction did not apply. The code is kept so the operator can tell a permanent server refusal (a
    /// read-only standby, a revoked grant, a full disk) from a lost connection.
    Server(SqlCode),
    /// The host's crypto refused or failed this store's SHA-256: the host's own class, not the server's.
    Crypto(CryptoErr),
}

/// A server failure's SQLSTATE: the five ASCII characters `pgwire` checks before it keeps an
/// `ErrorResponse`. It is never server text, so a failure may carry it to the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SqlCode([u8; 5]);

impl SqlCode {
    /// The SQLSTATE of a server failure; `None` for any other driver error.
    pub(crate) fn of(e: &crate::pgwire::Error) -> Option<Self> {
        let code: [u8; 5] = e.code()?.code().as_bytes().try_into().ok()?;
        Some(Self(code))
    }

    /// The five characters.
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("?????")
    }
}

/// The Fail an `ErrorResponse` maps to, by its SQLSTATE class. A server that refuses the store's role
/// (28: invalid authorization; 42501: insufficient privilege), refuses a write in its current state (25: an
/// invalid transaction state, e.g. 25006 on a read-only standby) or is out of resources (53: disk, memory,
/// connections) answers the same on every retry, so none of them is reported as a lost connection. Every
/// other class (a serialization failure, a lock timeout, an administrator's shutdown) stays unavailable,
/// with its SQLSTATE named.
#[cold]
#[inline(never)]
pub(crate) fn server_fail(code: SqlCode, diagnostic: Option<String>) -> Fail {
    let text = code.as_str();
    let message = |fallback: &str| {
        diagnostic
            .unwrap_or_else(|| crate::cold::rendered(&format_args!("{fallback} (SQLSTATE {text})")))
    };
    match code.0 {
        [b'2', b'8', ..] | [b'4', b'2', b'5', b'0', b'1'] => Fail::refused_because(
            refused::R_DENIED,
            message("postgres denied the store's role"),
        ),
        [b'2', b'5', ..] => Fail::refused_because(
            refused::R_CONFLICT,
            message(
                "postgres refused the transaction in its current state, e.g. a read-only standby",
            ),
        ),
        [b'5', b'3', ..] => {
            Fail::failed_because(failed::F_UPSTREAM, message("postgres is out of resources"))
        }
        _ => Fail::failed_because(
            failed::F_UNAVAILABLE,
            message("postgres connection unavailable"),
        ),
    }
}

impl From<Failure> for Fail {
    fn from(f: Failure) -> Self {
        match f {
            Failure::Unavailable => {
                Fail::failed_because(failed::F_UNAVAILABLE, "postgres connection unavailable")
            }
            Failure::Invalid(text) => Fail::refused_because(refused::R_INVALID, text),
            Failure::Corrupt => Fail::failed_because(
                failed::F_INTERNAL,
                "the postgres store's records are not what this store wrote",
            ),
            Failure::Overloaded => Fail::failed(failed::F_LIMIT),
            Failure::Version(text) => Fail::refused_because(refused::R_VERSION, text),
            Failure::Server(code) => server_fail(code, None),
            Failure::Crypto(e) => Fail::from(e),
        }
    }
}

/// A driver error: a server's `ErrorResponse` keeps its SQLSTATE ([`Failure::Server`]); a lost
/// connection, or an answer this store cannot read, is unavailable.
fn db(e: crate::pgwire::Error) -> Failure {
    SqlCode::of(&e).map_or(Failure::Unavailable, Failure::Server)
}

fn exact<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Failure> {
    bytes.try_into().map_err(|_| Failure::Corrupt)
}

/// The facts one opened dataset carries: its identity, its atomicity domain and the clock authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Info {
    pub(crate) dataset: [u8; 16],
    pub(crate) atomic_domain: [u8; 16],
    pub(crate) authority: [u8; 16],
}

impl Info {
    /// The `info` answer's record (IF §8.1): this store is durable on its server's own storage.
    pub(crate) fn rec(&self) -> wire::InfoRec {
        wire::InfoRec {
            dataset: self.dataset,
            atomic_domain: self.atomic_domain,
            clock_authority: self.authority,
            physical_version: PHYSICAL_VERSION,
            durability: wire::DUR_LOCAL,
        }
    }
}

/// The metadata row's `facts` bytes: a fixed 64, versioned prefix, the three identities, the physical
/// version and the durability byte (0 ephemeral, 1 local, 2 quorum on disk; this store writes 1).
pub(crate) mod metadata {
    use super::{Info, PHYSICAL_VERSION};

    pub(crate) const ENCODED_SIZE: usize = 64;
    const PREFIX: [u8; 8] = [b'B', b'S', b'P', b'4', 1, 0, 0, 0];
    const LOCAL: u8 = 1;

    /// What a row decodes to.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Facts {
        pub(crate) info: Info,
        pub(crate) physical_version: u32,
        pub(crate) local: bool,
    }

    pub(crate) fn encode(info: &Info) -> Option<[u8; ENCODED_SIZE]> {
        if info.dataset == [0; 16] || info.atomic_domain == [0; 16] || info.authority == [0; 16] {
            return None;
        }
        let mut bytes = [0; ENCODED_SIZE];
        bytes[..8].copy_from_slice(&PREFIX);
        bytes[8..24].copy_from_slice(&info.dataset);
        bytes[24..40].copy_from_slice(&info.atomic_domain);
        bytes[40..56].copy_from_slice(&info.authority);
        bytes[56..60].copy_from_slice(&PHYSICAL_VERSION.to_le_bytes());
        bytes[60] = LOCAL;
        Some(bytes)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Facts> {
        let bytes: &[u8; ENCODED_SIZE] = bytes.try_into().ok()?;
        if bytes[..8] != PREFIX || bytes[61..] != [0; 3] {
            return None;
        }
        let info = Info {
            dataset: bytes[8..24].try_into().ok()?,
            atomic_domain: bytes[24..40].try_into().ok()?,
            authority: bytes[40..56].try_into().ok()?,
        };
        let physical_version = u32::from_le_bytes(bytes[56..60].try_into().ok()?);
        if info.dataset == [0; 16]
            || info.atomic_domain == [0; 16]
            || info.authority == [0; 16]
            || physical_version == 0
            || bytes[60] > 2
        {
            return None;
        }
        Some(Facts {
            info,
            physical_version,
            local: bytes[60] == LOCAL,
        })
    }
}

/// A record's address, borrowed, with its point locator.
#[derive(Clone, Copy)]
struct At<'a> {
    namespace: [u8; 16],
    key: &'a [u8],
    locator: [u8; 32],
}

impl<'a> At<'a> {
    fn new(h: Ctx<'_>, namespace: [u8; 16], key: &'a [u8]) -> Result<Self, Failure> {
        Ok(Self {
            namespace,
            key,
            locator: locator(h, &namespace, key)?,
        })
    }

    /// The generation record of namespace `ns`: the record at key `ns` in `GENERATION_NS`.
    fn generation(h: Ctx<'_>, ns: &'a [u8; 16]) -> Result<Self, Failure> {
        Self::new(h, wire::GENERATION_NS, ns)
    }
}

/// SHA-256 of the namespace then the key, by the host's crypto.
fn locator(h: Ctx<'_>, namespace: &[u8; 16], key: &[u8]) -> Result<[u8; 32], Failure> {
    let size = namespace
        .len()
        .checked_add(key.len())
        .ok_or(Failure::Overloaded)?;
    let mut bytes = Held::with_capacity(size).map_err(|_| Failure::Overloaded)?;
    bytes.extend(namespace).map_err(|_| Failure::Overloaded)?;
    bytes.extend(key).map_err(|_| Failure::Overloaded)?;
    let mut digest = Digest::empty();
    h.services()
        .digest_into(Hash::Sha256, bytes.as_slice(), &mut digest)
        .map_err(Failure::Crypto)?;
    <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| Failure::Corrupt)
}

/// The native advisory-lock key of a namespace: 63 bits of its SHA-256. The hash is only the native key,
/// never an order; a 63-bit collision between two transactions can form a cycle, which PostgreSQL detects
/// (40P01), rolling back with nothing written, and `db` answers `Unavailable`, which core resends.
fn namespace_lock(h: Ctx<'_>, namespace: &[u8; 16]) -> Result<i64, Failure> {
    let mut digest = Digest::empty();
    h.services()
        .digest_into(Hash::Sha256, namespace, &mut digest)
        .map_err(Failure::Crypto)?;
    // A digest of any other length is refused, never sliced past its end.
    let digest = <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| Failure::Corrupt)?;
    let (head, _) = digest.split_first_chunk::<8>().ok_or(Failure::Corrupt)?;
    Ok(i64::from_le_bytes(*head) & i64::MAX)
}

/// Each namespace's native advisory-lock key, kept by the instance so the host's SHA-256 of a namespace
/// runs once per namespace, not once per op. Bounded: past `NS_LOCKS_KEPT` namespaces the rest are
/// hashed on each ask, exactly.
#[derive(Default)]
pub(crate) struct NsLocks {
    kept: std::sync::Mutex<Vec<([u8; 16], i64)>>,
}

/// How many namespaces' keys an instance keeps.
const NS_LOCKS_KEPT: usize = 16;

impl NsLocks {
    /// `namespace`'s lock key: `compute` runs only when the key is not kept. A failed `compute` keeps nothing.
    pub(crate) fn get(
        &self,
        namespace: &[u8; 16],
        compute: impl Fn() -> Result<i64, Failure>,
    ) -> Result<i64, Failure> {
        {
            let kept = self
                .kept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((_, key)) = kept.iter().find(|(ns, _)| ns == namespace) {
                return Ok(*key);
            }
        }
        let key = compute()?;
        let mut kept = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if kept.len() < NS_LOCKS_KEPT && !kept.iter().any(|(ns, _)| ns == namespace) {
            kept.push((*namespace, key));
        }
        Ok(key)
    }
}

/// Whether a lookup of `a` asks the server (a generation key is exactly a namespace, so any other
/// length names nothing).
fn queried(a: At<'_>) -> bool {
    !(a.namespace == wire::GENERATION_NS && a.key.len() != 16)
}

// The statements every op runs; one text each, so each is prepared once per connection.
const LOCK_EXCLUSIVE: &str = "SELECT pg_catalog.pg_advisory_xact_lock($1)";
const LOCK_SHARED: &str = "SELECT pg_catalog.pg_advisory_xact_lock_shared($1)";
// The transaction's `BEGIN` already set READ COMMITTED and synchronous commit (`pgwire`).
// Two columns: the server's configuration, then its current state (judged by [`durable_verdict`]).
pub(crate) const DURABLE: &str = "SELECT current_setting('fsync') = 'on' AND current_setting('full_page_writes') = 'on' AND current_setting('synchronous_commit') = 'on', NOT pg_catalog.pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'";
pub(crate) const NOT_DURABLE: &str = "the postgres server would not keep a commit durably (fsync, full_page_writes or synchronous_commit)";

/// [`DURABLE`]'s answer: a configuration that can lose commits is refused as invalid; a standby or
/// a read-only session is the server's current state, refused as its own 25006 would be (R_CONFLICT).
pub(crate) fn durable_verdict(configured: bool, writable: bool) -> Result<(), Failure> {
    if !configured {
        return Err(Failure::Invalid(NOT_DURABLE));
    }
    if !writable {
        return Err(Failure::Server(SqlCode(*b"25006")));
    }
    Ok(())
}
const BIND: &str = "SELECT singleton,facts FROM busbar_persistence_v4.metadata";
const NOW: &str = "SELECT floor(extract(epoch FROM pg_catalog.clock_timestamp()))::bigint";
const BOUND_CLOCK: &str = "SELECT singleton,facts,floor(extract(epoch FROM pg_catalog.clock_timestamp()))::bigint FROM busbar_persistence_v4.metadata";
// A locator takes 36 bytes in bytea[]. Keep each group comfortably inside an 8 KiB batch.
// Ordinality and the outer join give one row per input, including duplicates and misses.
const READ_GROUP: usize = 128;
const GET_MANY: &str = "SELECT r.namespace,r.key,r.value FROM \
    pg_catalog.unnest($1::bytea[]) WITH ORDINALITY AS q(locator,ord) \
    LEFT JOIN busbar_persistence_v4.records r ON r.locator=q.locator ORDER BY q.ord";
const GET: &str = "SELECT namespace,key,value FROM busbar_persistence_v4.records WHERE locator=$1";
// The address a locator holds, without its value: a delete's collision check and an absence
// condition read nothing more.
const ADDRESS: &str = "SELECT namespace,key FROM busbar_persistence_v4.records WHERE locator=$1";
// An exact condition's record: its value only when its length is the expected one ($2), so a check
// never holds more stored bytes than its request carried.
const MATCH: &str = "SELECT namespace,key,CASE WHEN octet_length(value)=$2::int4 THEN value END FROM busbar_persistence_v4.records WHERE locator=$1";
const SLOT_ROW: &str = "SELECT seq,fp,verdict,observed FROM busbar_persistence_v4.slots WHERE writer=$1 AND slot=$2 FOR UPDATE";
const SLOT_PLACEHOLDER: &str =
    "INSERT INTO busbar_persistence_v4.slots VALUES($1,$2,0,'\\x',0,0) ON CONFLICT DO NOTHING";
// The upsert never overwrites a digest collision: it changes a row only at the same full address,
// so a collision changes no row, which its caller refuses as corrupt.
const PUT: &str = "INSERT INTO busbar_persistence_v4.records(locator,namespace,key,value) VALUES($1,$2,$3,$4) ON CONFLICT(locator) DO UPDATE SET value=EXCLUDED.value WHERE records.namespace=EXCLUDED.namespace AND records.key=EXCLUDED.key";
const DELETE: &str =
    "DELETE FROM busbar_persistence_v4.records WHERE locator=$1 AND namespace=$2 AND key=$3";
// A prefix's keys are one range of the scan index: from the prefix's head ($2) to that head filled
// out with 0xff ($3). The exact prefix ($4) and the rest of each condition are judged on that range.
const DELETE_RANGE: &str = "DELETE FROM busbar_persistence_v4.records WHERE namespace=$1 AND substr(key, 1, 1024)>=$2 AND substr(key, 1, 1024)<=$3 AND substring(key FROM 1 FOR octet_length($4::bytea))=$4 AND octet_length(key)::numeric=$5::text::numeric";
const RECORD: &str = "UPDATE busbar_persistence_v4.slots SET seq=$3,fp=$4,verdict=$5,observed=$6 WHERE writer=$1 AND slot=$2";
const CLOSE_SLOTS: &str = "DELETE FROM busbar_persistence_v4.slots WHERE writer=$1";
// A page starts at the head of the key it continues after ($2, else the prefix's) and reads the
// index in order; ordering by head then key is key order, and a head is its whole key up to 1024 bytes.
// The page walks the index one row at a time (each step one index probe, `LIMIT 1`), carrying the
// row's position and its running key and value bytes, and takes the next row only while the row it
// is on fits both bounds (fewer than $7 rows, at most $8 bytes). So the server visits the rows the
// page returns plus one, never every candidate up to the row bound, and the namespace's shared lock
// is held that long. The one row past either bound is the masked sentinel; no rejected key or value
// reaches the client's buffered result. The bound: the index orders only a key's first 1,024 bytes,
// so each step reads and sorts every key that shares its row's head; keys up to 1,024 bytes are their
// own head (a run of one), and only a run of longer keys sharing their first 1,024 bytes costs a page
// that run once per row it returns.
const SCAN: &str = "WITH RECURSIVE walk(key, value, position, total) AS ((
        SELECT key, value, 1::bigint,
            (octet_length(key)::bigint+octet_length(value)::bigint)::numeric
        FROM busbar_persistence_v4.records
        WHERE namespace=$1 AND substr(key, 1, 1024)>=$2 AND substr(key, 1, 1024)<=$3
            AND substring(key FROM 1 FOR octet_length($4::bytea))=$4 AND ($5::bool=false OR key>$6)
        ORDER BY substr(key, 1, 1024), key LIMIT 1
    ) UNION ALL
        SELECT step.key, step.value, w.position+1,
            w.total+(octet_length(step.key)::bigint+octet_length(step.value)::bigint)
        FROM walk w CROSS JOIN LATERAL (
            SELECT r.key, r.value FROM busbar_persistence_v4.records r
            WHERE r.namespace=$1 AND substr(r.key, 1, 1024)>=substr(w.key, 1, 1024)
                AND substr(r.key, 1, 1024)<=$3
                AND substring(r.key FROM 1 FOR octet_length($4::bytea))=$4
                AND (substr(r.key, 1, 1024), r.key)>(substr(w.key, 1, 1024), w.key)
            ORDER BY substr(r.key, 1, 1024), r.key LIMIT 1
        ) step
        WHERE w.position<$7 AND w.total<=$8::text::numeric
)
SELECT CASE WHEN fits THEN key END, CASE WHEN fits THEN value END FROM (
    SELECT key, value, position, position<$7 AND total<=$8::text::numeric AS fits FROM walk
) page ORDER BY position";
const COMMIT: &str = "COMMIT";

/// The part of a key stored in the scan index.
fn key_head(key: &[u8]) -> &[u8] {
    &key[..key.len().min(KEY_HEAD)]
}

/// The greatest indexed head that can have this prefix.
fn upper_head(prefix: &[u8]) -> [u8; KEY_HEAD] {
    let head = key_head(prefix);
    let mut upper = [0xff; KEY_HEAD];
    upper[..head.len()].copy_from_slice(head);
    upper
}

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

/// One statement an op pipelines. Its parameters are the op's own data, borrowed.
#[derive(Clone, Copy)]
enum Q<'a> {
    /// Whether the server keeps a commit ([`DURABLE`]).
    Durable,
    /// An advisory transaction lock: exclusive or shared, and its key.
    Lock(bool, i64),
    /// The dataset binding ([`BIND`]).
    Bind,
    /// The server clock ([`NOW`]).
    Now,
    /// The record at an address ([`GET`]).
    Get(At<'a>),
    /// A bounded group of point lookups in request order ([`GET_MANY`]).
    GetMany(&'a [&'a [u8]]),
    /// The address a locator holds ([`ADDRESS`]).
    Address(At<'a>),
    /// An exact condition's record, its value only at the expected length ([`MATCH`]).
    Match(At<'a>, i32),
    /// A writer's slot row, locked ([`SLOT_ROW`]).
    SlotRow([u8; 16], i32),
    /// A writer's first use of a slot ([`SLOT_PLACEHOLDER`]).
    Placeholder([u8; 16], i32),
    /// One page of a namespace ([`SCAN`]): the index range's lower bound (the head of the key it
    /// continues after, else the prefix's), then the request.
    Scan {
        namespace: &'a [u8],
        lower: &'a [u8],
        prefix: &'a [u8],
        resume: bool,
        after: &'a [u8],
        limit: i64,
        max_bytes: usize,
    },
    /// An upsert of a record's value ([`PUT`]).
    Put(At<'a>, &'a [u8]),
    /// A namespace's generation record set to its advance ([`PUT`]): the record's address, the namespace
    /// it names and its next value.
    Advance(At<'a>, &'a [u8; 16], [u8; 8]),
    /// The removal of a record ([`DELETE`]).
    Delete(At<'a>),
    /// The removal of a key range ([`DELETE_RANGE`]): namespace, prefix, exact key length.
    DeleteRange(&'a [u8; 16], &'a [u8], u64),
    /// The end of a transaction that wrote nothing, behind its statements ([`COMMIT`]).
    Commit,
    /// The evaluated verdict in the locked slot row ([`RECORD`]).
    Record {
        writer: &'a [u8; 16],
        slot: i32,
        seq: i64,
        fp: &'a [u8; 32],
        verdict: i16,
        observed: i64,
    },
    /// G1: the removal of a writer's slot rows ([`CLOSE_SLOTS`]).
    CloseSlots([u8; 16]),
}

impl Params for Q<'_> {
    fn count(&self) -> usize {
        match self {
            Self::Durable | Self::Bind | Self::Now | Self::Commit => 0,
            Self::Lock(..)
            | Self::Get(..)
            | Self::GetMany(..)
            | Self::Address(..)
            | Self::CloseSlots(_) => 1,
            Self::SlotRow(..) | Self::Placeholder(..) | Self::Match(..) => 2,
            Self::Delete(_) => 3,
            Self::Put(..) | Self::Advance(..) => 4,
            Self::DeleteRange(..) => 5,
            Self::Record { .. } => 6,
            Self::Scan { .. } => 8,
        }
    }
    fn put(&self, k: usize, to: &mut dyn FnMut(Param<'_>) -> Converted) -> Converted {
        match (*self, k) {
            (Self::Durable | Self::Bind | Self::Now | Self::Commit, _) => Ok(IsNull::Yes),
            (Self::Lock(_, key), _) => to(&key),
            (Self::GetMany(locators), _) => to(&locators),
            (
                Self::Get(at)
                | Self::Address(at)
                | Self::Match(at, _)
                | Self::Put(at, _)
                | Self::Delete(at),
                0,
            ) => to(&&at.locator[..]),
            (Self::Get(..) | Self::Address(..), _) => Ok(IsNull::Yes),
            (Self::Match(_, length), _) => to(&length),
            (Self::Put(at, _) | Self::Delete(at), 1) => to(&&at.namespace[..]),
            (Self::Put(at, _) | Self::Delete(at), 2) => to(&at.key),
            (Self::Put(_, value), _) => to(&value),
            (Self::Delete(_), _) => Ok(IsNull::Yes),
            (Self::Advance(at, _, _), 0) => to(&&at.locator[..]),
            (Self::Advance(..), 1) => to(&&wire::GENERATION_NS[..]),
            (Self::Advance(_, ns, _), 2) => to(&&ns[..]),
            (Self::Advance(_, _, generation), _) => to(&&generation[..]),
            (Self::SlotRow(writer, _) | Self::Placeholder(writer, _), 0) => to(&&writer[..]),
            (Self::SlotRow(_, slot) | Self::Placeholder(_, slot), _) => to(&slot),
            (Self::Scan { namespace, .. }, 0) => to(&namespace),
            (Self::Scan { lower, .. }, 1) => to(&lower),
            (Self::Scan { prefix, .. }, 2) => to(&&upper_head(prefix)[..]),
            (Self::Scan { prefix, .. }, 3) => to(&prefix),
            (Self::Scan { resume, .. }, 4) => to(&resume),
            (Self::Scan { after, .. }, 5) => to(&after),
            (Self::Scan { limit, .. }, 6) => to(&limit),
            (Self::Scan { max_bytes, .. }, _) => {
                let (text, n) = length_text(&max_bytes)?;
                to(&std::str::from_utf8(&text[..n])?)
            }
            (Self::DeleteRange(namespace, _, _), 0) => to(&&namespace[..]),
            (Self::DeleteRange(_, prefix, _), 1) => to(&key_head(prefix)),
            (Self::DeleteRange(_, prefix, _), 2) => to(&&upper_head(prefix)[..]),
            (Self::DeleteRange(_, prefix, _), 3) => to(&prefix),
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
            Self::Commit => return Sql::Simple(COMMIT),
            Self::Durable => DURABLE,
            Self::Lock(true, _) => LOCK_EXCLUSIVE,
            Self::Lock(false, _) => LOCK_SHARED,
            Self::Bind => BIND,
            Self::Now => NOW,
            Self::Get(_) => GET,
            Self::GetMany(_) => GET_MANY,
            Self::Address(_) => ADDRESS,
            Self::Match(..) => MATCH,
            Self::SlotRow(..) => SLOT_ROW,
            Self::Placeholder(..) => SLOT_PLACEHOLDER,
            Self::Scan { .. } => SCAN,
            Self::Put(..) | Self::Advance(..) => PUT,
            Self::Delete(_) => DELETE,
            Self::DeleteRange(..) => DELETE_RANGE,
            Self::Record { .. } => RECORD,
            Self::CloseSlots(_) => CLOSE_SLOTS,
        })
    }
}

/// A length as the `::text::numeric` parameters take it (`DELETE_RANGE` $5, `SCAN` $8), written into a
/// stack buffer: the buffer and how much of it the text fills.
fn length_text(n: &impl std::fmt::Display) -> Result<([u8; 20], usize), std::io::Error> {
    let mut text = [0u8; 20];
    let free = {
        let mut out = &mut text[..];
        std::io::Write::write_fmt(&mut out, format_args!("{n}"))?;
        out.len()
    };
    Ok((text, 20 - free))
}

/// The locks of a plan, in `prelude_order`, as statements.
fn lock_stmts(plan: &[(i64, bool)]) -> impl Iterator<Item = Q<'_>> + Send + '_ {
    plan.iter().map(|&(key, exclusive)| Q::Lock(exclusive, key))
}

/// The plan's native keys: the SDK's order, each namespace's hash as its key.
fn plan_of(
    locks: &NsLocks,
    h: Ctx<'_>,
    order: &[([u8; 16], bool)],
) -> Result<Vec<(i64, bool)>, Failure> {
    order
        .iter()
        .map(|(ns, exclusive)| Ok((locks.get(ns, || namespace_lock(h, ns))?, *exclusive)))
        .collect()
}

/// Every lock's answer, in order ([`lock_stmts`]).
fn locked(tx: &mut Transaction<'_>, plan: &[(i64, bool)]) -> Result<(), Failure> {
    for _ in plan {
        one(tx)?;
    }
    Ok(())
}

/// Begin, refuse a server that would not keep a commit, and run the op's `first` statements
/// behind them in the same pipeline. `first` is locks and reads, which a refusal rolls back or ignores.
async fn begin<'s>(
    s: &'s mut Session,
    first: &mut (dyn Iterator<Item = Q<'_>> + Send),
) -> Result<Transaction<'s>, Failure> {
    begin_budgeted(s, first, None).await
}

async fn begin_budgeted<'s>(
    s: &'s mut Session,
    first: &mut (dyn Iterator<Item = Q<'_>> + Send),
    budget: Option<ReadBudget>,
) -> Result<Transaction<'s>, Failure> {
    let mut tx = s
        .client()
        .transaction_then_budgeted(&mut std::iter::once(Q::Durable).chain(first), budget)
        .await
        .map_err(db)?;
    let row = one(&mut tx)?;
    durable_verdict(row.try_get(0).map_err(db)?, row.try_get(1).map_err(db)?)?;
    Ok(tx)
}

/// The ordinary open, after the store's own data step (`crate::migrate::data`) left a native store that is
/// current and bound to this deployment's schema: the native metadata and schema checked. Other
/// applications' relations in the database are not this store's concern.
pub(crate) async fn open(s: &mut Session) -> Result<Info, Failure> {
    let mut tx = begin(s, &mut std::iter::empty()).await?;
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
) -> Result<Info, Failure> {
    c.batch_execute(SCHEMA).await.map_err(db)?;
    c.batch_execute(INDEX).await.map_err(db)?;
    let row = c.query_one("SELECT uuid_send(gen_random_uuid()), uuid_send(gen_random_uuid()), uuid_send(gen_random_uuid())", &[]).await.map_err(db)?;
    let info = Info {
        dataset: exact(row.try_get(0).map_err(db)?)?,
        atomic_domain: exact(row.try_get(1).map_err(db)?)?,
        authority: exact(row.try_get(2).map_err(db)?)?,
    };
    let bytes = metadata::encode(&info).ok_or(Failure::Corrupt)?;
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
async fn admitted(tx: &mut Transaction<'_>) -> Result<Info, Failure> {
    // The physical version is read before the schema check: an earlier dataset has a different table
    // set, and its refusal names it rather than calling it corrupt (M4).
    let rows = tx.query(BIND, &[]).await.map_err(db)?;
    if rows.len() != 1 || !rows[0].try_get::<_, bool>(0).map_err(db)? {
        return Err(Failure::Corrupt);
    }
    let bytes: &[u8] = rows[0].try_get(1).map_err(db)?;
    let facts = metadata::decode(bytes).ok_or(Failure::Corrupt)?;
    // This store writes only a local marker: any other durability is not its own, whatever its version.
    if !facts.local {
        return Err(Failure::Corrupt);
    }
    if facts.physical_version < PHYSICAL_VERSION {
        return Err(Failure::Version(slot::RECEIPT_ERA_REFUSAL));
    }
    if facts.physical_version != PHYSICAL_VERSION {
        return Err(Failure::Version(
            "NEWER: this store was written by a newer busbar store format",
        ));
    }
    validate_schema(tx.client()).await?;
    Ok(facts.info)
}

pub(crate) async fn validate_schema(tx: &mut crate::pgwire::Client) -> Result<(), Failure> {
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
        if r.try_get::<_, &str>(0).map_err(db)? != table
            || r.try_get::<_, &str>(1).map_err(db)? != column
            || r.try_get::<_, &str>(2).map_err(db)? != ty
            || !r.try_get::<_, bool>(3).map_err(db)?
        {
            return Err(Failure::Corrupt);
        }
    }
    // Keep pg_get_constraintdef's spelling independent of the role's identifier quoting.
    tx.batch_execute("SET LOCAL quote_all_identifiers = off")
        .await
        .map_err(db)?;
    // PostgreSQL 18 also lists each column's NOT NULL here (contype 'n'); those are judged above through
    // `attnotnull`, so only an unvalidated one (`NOT NULL NOT VALID`) counts as an extra constraint.
    let constraints = tx.query("SELECT c.relname::text,pg_catalog.pg_get_constraintdef(k.oid)::text FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4' AND (k.contype<>'n' OR NOT k.convalidated) ORDER BY c.relname,k.contype,k.conname", &[]).await.map_err(db)?;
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
        if r.try_get::<_, &str>(0).map_err(db)? != table
            || r.try_get::<_, &str>(1).map_err(db)? != def
        {
            return Err(Failure::Corrupt);
        }
    }
    let safe: bool = tx.query_one("SELECT count(*)=3 AND bool_and(c.relpersistence='p' AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity AND NOT c.relhassubclass AND NOT c.relhasrules AND NOT c.relhastriggers) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4' AND c.relkind IN ('r','p','v','m','f','S')", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
    if !safe {
        return Err(Failure::Corrupt);
    }
    // The three primary keys and the scan index (two columns of `records`, whole, not unique), each
    // valid and ready. The index only speeds a scan: what it holds is not judged.
    let indexes: bool = tx.query_one("SELECT count(*)=4 AND bool_and(i.indisvalid AND i.indisready) AND count(*) FILTER (WHERE i.indisprimary AND i.indisunique)=3 AND count(*) FILTER (WHERE NOT i.indisprimary AND NOT i.indisunique AND i.indpred IS NULL AND i.indnatts=2 AND x.relname='records_by_key' AND c.relname='records')=1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid JOIN pg_catalog.pg_class x ON x.oid=i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4'", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
    let defaults: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_attrdef d JOIN pg_catalog.pg_class c ON c.oid=d.adrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='busbar_persistence_v4')", &[]).await.map_err(db)?.try_get(0).map_err(db)?;
    if !indexes || defaults {
        return Err(Failure::Corrupt);
    }
    Ok(())
}

/// The judgement of the metadata the server answered (the next answer): this very dataset.
fn bound(tx: &mut Transaction<'_>, info: Info) -> Result<(), Failure> {
    if next(tx)?.0 != 1 {
        return Err(Failure::Corrupt);
    }
    let row = tx.row().ok_or(Failure::Unavailable)?;
    bound_row(&row, info)
}

fn bound_row(row: &Row, info: Info) -> Result<(), Failure> {
    if !row.try_get::<_, bool>(0).map_err(db)? {
        return Err(Failure::Corrupt);
    }
    bound_facts(row.try_get(1).map_err(db)?, info)
}

/// The metadata bytes name this dataset, this format and local durability, as open admitted it.
fn bound_facts(facts: &[u8], info: Info) -> Result<(), Failure> {
    match metadata::decode(facts) {
        Some(f) if f.info == info && f.physical_version == PHYSICAL_VERSION && f.local => Ok(()),
        _ => Err(Failure::Corrupt),
    }
}

/// Observe this opened dataset and its server clock in one read-only statement. In
/// particular this does not call `begin`, create a slot placeholder or take write locks.
async fn capacity_observation(s: &mut Session, info: Info) -> Result<u64, Failure> {
    let row = s.client().query_one(BOUND_CLOCK, &[]).await.map_err(db)?;
    bound_row(&row, info)?;
    let now: i64 = row.try_get(2).map_err(db)?;
    u64::try_from(now).map_err(|_| Failure::Corrupt)
}

/// The clock the server answered, in Unix seconds.
fn observed(row: &Row) -> Result<u64, Failure> {
    let now: i64 = row.try_get(0).map_err(db)?;
    u64::try_from(now).map_err(|_| Failure::Corrupt)
}

/// The record the server answered for `a` (the next answer), with its full address verified: a
/// digest collision is corrupt, never a value. An address that names nothing asked no server.
fn fetched<T>(
    tx: &mut Transaction<'_>,
    a: At<'_>,
    decode: impl FnOnce(Option<&[u8]>) -> Result<T, Failure>,
) -> Result<T, Failure> {
    if !queried(a) {
        return decode(None);
    }
    let Some(row) = opt(tx)? else {
        return decode(None);
    };
    same_address(&row, a)?;
    decode(Some(row.try_get(2).map_err(db)?))
}

/// Pass over the answers to the reads of `ats`, unjudged.
fn skip(tx: &mut Transaction<'_>, ats: &[At<'_>]) -> Result<(), Failure> {
    for a in ats {
        if queried(*a) {
            next(tx)?;
        }
    }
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

fn held(bytes: &[u8]) -> Result<Held, Failure> {
    let mut value = Held::with_capacity(bytes.len()).map_err(|_| Failure::Overloaded)?;
    value.extend(bytes).map_err(|_| Failure::Overloaded)?;
    Ok(value)
}

/// A namespace generation from its record (none is generation 0).
fn generation_of(value: Option<&[u8]>) -> Result<u64, Failure> {
    match value {
        None => Ok(0),
        Some(v) => {
            let n = u64::from_le_bytes(v.try_into().map_err(|_| Failure::Corrupt)?);
            if n == 0 {
                Err(Failure::Corrupt)
            } else {
                Ok(n)
            }
        }
    }
}

/// A fresh answer's record with the store's own authority.
fn committed(code: u32, observed_at: u64, info: &Info) -> wire::Committed {
    wire::Committed {
        code,
        _r: 0,
        observed_at,
        authority: info.authority,
    }
}

pub(crate) async fn clock(
    s: &mut Session,
    info: Info,
    dataset: [u8; 16],
) -> Result<wire::ClockRec, Failure> {
    if dataset != info.dataset {
        return Err(Failure::Invalid(
            "request names a dataset this instance did not open",
        ));
    }
    // The binding and the clock, no lock: one round trip.
    let mut tx = begin(s, &mut [Q::Bind, Q::Now, Q::Commit].into_iter()).await?;
    bound(&mut tx, info)?;
    let now = observed(&one(&mut tx)?)?;
    tx.committed().map_err(db)?;
    Ok(wire::ClockRec {
        observed_at: now,
        authority: info.authority,
    })
}

/// Whether the observation satisfies the guard; flags outside the two bounds are a malformed request.
pub(crate) fn permits(guard: &wire::TimeGuard, now: u64) -> Result<bool, Failure> {
    if guard.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(Failure::Invalid(
            "a time guard carries a flag outside the two bounds",
        ));
    }
    let lower = guard.flags & wire::TIME_NOT_BEFORE == 0 || now >= guard.not_before;
    let upper = guard.flags & wire::TIME_BEFORE == 0 || now < guard.before;
    Ok(lower && upper)
}

fn limit() -> Fail {
    Fail::failed(failed::F_LIMIT)
}

/// A read, copied out of its request view (the view lives only inside `with`; the connection awaits).
pub(crate) struct ReadReq {
    dataset: [u8; 16],
    guard: wire::TimeGuard,
    addresses: Vec<([u8; 16], Held)>,
}

impl ReadReq {
    pub(crate) fn of(r: &wire::Read<'_>) -> Result<Self, Fail> {
        let mut addresses = Vec::new();
        for (namespace, key) in r.addresses() {
            addresses.try_reserve(1).map_err(|_| limit())?;
            addresses.push((namespace, held(key).map_err(|_| limit())?));
        }
        Ok(Self {
            dataset: r.dataset,
            guard: r.guard,
            addresses,
        })
    }

    /// Step 0's lock order over a read's addresses (all shared).
    fn lock_order(&self) -> Vec<([u8; 16], bool)> {
        slot::prelude_order(
            self.addresses
                .iter()
                .map(|(ns, key)| (ns, key.as_slice(), Use::Read)),
        )
    }
}

/// One ordered namespace page, copied out of its request view.
pub(crate) struct ScanReq {
    dataset: [u8; 16],
    namespace: [u8; 16],
    prefix: Held,
    after: Option<Held>,
    /// The generation the scan is pinned to (`SCAN_FLAG_GENERATION`).
    pinned: Option<u64>,
    allow_change: bool,
    max_rows: usize,
    max_bytes: usize,
}

impl ScanReq {
    pub(crate) fn of(s: &wire::Scan<'_>) -> Result<Self, Fail> {
        Ok(Self {
            dataset: s.dataset,
            namespace: s.namespace,
            prefix: held(s.prefix).map_err(|_| limit())?,
            after: s.after.map(|a| held(a).map_err(|_| limit())).transpose()?,
            pinned: s.pinned.then_some(s.generation),
            allow_change: s.allow_change,
            max_rows: usize::try_from(s.max_rows).unwrap_or(usize::MAX),
            max_bytes: usize::try_from(s.max_bytes).unwrap_or(usize::MAX),
        })
    }
}

/// Step 0's lock set and order (N12) for a commit: every FENCE, PREDICATE and MUTATION address, each namespace
/// once in byte order, exclusive when mutated.
pub(crate) fn lock_plan(c: &slot::Commit<'_>) -> Result<Vec<([u8; 16], bool)>, Fail> {
    slot::try_prelude_order(
        c.head
            .fences
            .iter()
            .chain(&c.predicates)
            .map(|c| (&c.namespace, c.key, Use::Condition))
            .chain(
                c.mutations
                    .iter()
                    .map(|m| (&m.namespace, m.key, Use::Mutation)),
            ),
    )
    .map_err(|_| limit())
}

/// A read's answer.
pub(crate) enum Read {
    /// The time guard failed at this observation.
    GuardFailed { observed_at: u64 },
    /// One value per address, in request order.
    Values {
        observed_at: u64,
        values: Vec<Option<Held>>,
    },
}

pub(crate) async fn read(
    s: &mut Session,
    h: Ctx<'static>,
    info: Info,
    r: ReadReq,
) -> Result<Read, Failure> {
    if r.dataset != info.dataset {
        return Err(Failure::Invalid(
            "request names a dataset this instance did not open",
        ));
    }
    let plan = plan_of(&s.ns_locks, h, &r.lock_order())?;
    let ats = r
        .addresses
        .iter()
        .map(|(namespace, key)| At::new(h, *namespace, key))
        .collect::<Result<Vec<_>, _>>()?;
    // Pipeline the locks, binding, clock and grouped lookups. The values are read
    // behind the clock a time guard is judged at; a failed guard answers none of them.
    // Charge retained value rows and answer framing as frames arrive so oversized READs stop
    // retaining rows before exhausting memory.
    let skip = 4usize.saturating_add(plan.len());
    let mut answer_start = Some(sized(std::mem::size_of::<wire::ReadDone>()));
    let mut locators = Vec::new();
    locators
        .try_reserve_exact(ats.len())
        .map_err(|_| Failure::Overloaded)?;
    let mut total_key_bytes = 0usize;
    for a in &ats {
        if queried(*a) {
            locators.push(a.locator.as_slice());
            total_key_bytes = total_key_bytes.saturating_add(a.key.len());
        } else {
            answer_start = answer_start.and_then(|used| read_admits(used, 0));
        }
    }
    let retained_limit = ANSWER_MAX
        .saturating_add(total_key_bytes)
        .saturating_add(locators.len().saturating_mul(32));
    let budget = ReadBudget::new(
        skip,
        answer_start,
        ANSWER_MAX,
        std::mem::size_of::<wire::ValueRec>(),
        retained_limit,
    );
    let mut tx = begin_budgeted(
        s,
        &mut lock_stmts(&plan)
            .chain([Q::Bind, Q::Now])
            .chain(locators.chunks(READ_GROUP).map(Q::GetMany))
            .chain([Q::Commit]),
        Some(budget),
    )
    .await?;
    locked(&mut tx, &plan)?;
    bound(&mut tx, info)?;
    let now = observed(&one(&mut tx)?)?;
    if !permits(&r.guard, now)? {
        if tx.budget_overflowed() {
            tx.drain_answers().map_err(db)?;
        } else {
            tx.committed().map_err(db)?;
        }
        return Ok(Read::GuardFailed { observed_at: now });
    }
    if tx.budget_overflowed() {
        tx.drain_answers().map_err(db)?;
        return Err(Failure::Overloaded);
    }
    let mut room_used = sized(std::mem::size_of::<wire::ReadDone>());
    let mut values = Vec::new();
    values
        .try_reserve_exact(ats.len())
        .map_err(|_| Failure::Overloaded)?;
    let mut index = 0usize;
    for &a in &ats {
        let value = if queried(a) {
            if index.is_multiple_of(READ_GROUP)
                && next(&mut tx)?.0 != (locators.len() - index).min(READ_GROUP)
            {
                return Err(Failure::Corrupt);
            }
            index += 1;
            let row = tx.row().ok_or(Failure::Unavailable)?;
            match row.try_get::<_, Option<&[u8]>>(2).map_err(db)? {
                Some(bytes) => {
                    same_address(&row, a)?;
                    Some(held(bytes)?)
                }
                None if row.try_get::<_, Option<&[u8]>>(0).map_err(db)?.is_none()
                    && row.try_get::<_, Option<&[u8]>>(1).map_err(db)?.is_none() =>
                {
                    None
                }
                None => return Err(Failure::Corrupt),
            }
        } else {
            None
        };
        room_used = read_admits(room_used, value.as_ref().map_or(0, Held::len))
            .ok_or(Failure::Overloaded)?;
        values.push(value);
    }
    tx.committed().map_err(db)?;
    Ok(Read::Values {
        observed_at: now,
        values,
    })
}

/// The answer's own bound, `describe`'s `max_out`: one `read` answer or `scan` page, framing included,
/// holds at most this many bytes (the SDK `Reply`'s ceiling, 16 MiB). A scan page stops short of it.
pub(crate) const ANSWER_MAX: usize = 16 << 20;

/// The refusal of a scan whose first row no page can carry.
const TOO_LARGE: &str =
    "one row is larger than the scan's max_bytes or the reply limit, so no page can hold it";

/// What a record with a `body`-byte body costs the answer (past the address space: more than any answer).
fn sized(body: usize) -> usize {
    room(body)
}

/// What one ROW (`RowRec`, then the key and the value, `size` bytes together) costs the answer.
fn row_room(size: usize) -> usize {
    sized(std::mem::size_of::<wire::RowRec>().saturating_add(size))
}

/// What the store itself holds for one scan row before the answer is written, past its key and value
/// bytes: the received row (its `Row`, its body and that allocation's header) and the two wiping copies
/// kept for the answer (each a `Held` and its allocation's header), with room for the queue's slot.
const RETAINED_ROW: usize =
    std::mem::size_of::<Row>() + 2 * std::mem::size_of::<Held>() + 3 * ALLOCATION_OVERHEAD + 64;
/// An allocation's bookkeeping and rounding, as the store counts it.
const ALLOCATION_OVERHEAD: usize = 32;

/// The most rows one scan page asks the server for: no more than core's `max_rows`, and few enough that
/// the store's own memory for them (each row's framing in the answer plus [`RETAINED_ROW`]) stays within
/// [`ANSWER_MAX`], so a page of tiny rows cannot hold many times the answer in the host's heap.
fn page_row_cap(max_rows: usize) -> usize {
    max_rows.min(ANSWER_MAX / (row_room(0) + RETAINED_ROW))
}

/// The room in a read answer once a `ValueRec` holding `value_len` bytes is added, or `None` when
/// it exceeds [`ANSWER_MAX`].
fn read_admits(room_used: usize, value_len: usize) -> Option<usize> {
    let rec = std::mem::size_of::<wire::ValueRec>().checked_add(value_len)?;
    room_used
        .checked_add(sized(rec))
        .filter(|&total| total <= ANSWER_MAX)
}

/// The answer's room once a row of `size` key and value bytes is added to `room`, or `None` when the
/// answer cannot carry it.
fn answer_admits(room: usize, size: usize) -> Option<usize> {
    room.checked_add(row_room(size))
        .filter(|total| *total <= ANSWER_MAX)
}

/// Whether a single `(key, value)` row fits in a one-row scan page with continuation space.
pub(crate) fn scan_row_fits(key_len: usize, value_len: usize) -> bool {
    if key_len > ANSWER_MAX || value_len > ANSWER_MAX || u32::try_from(key_len).is_err() {
        return false;
    }
    let Some(size) = key_len.checked_add(value_len) else {
        return false;
    };
    let done = sized(std::mem::size_of::<wire::ScanDone>());
    let Some(with_row) = answer_admits(done, size) else {
        return false;
    };
    with_row
        .checked_add(sized(key_len))
        .is_some_and(|total| total <= ANSWER_MAX)
}

/// When rows remain, NEXT (the page's last key) must fit the answer too: give back the page's last rows
/// until it does. Giving back a row with a short key can leave one with a longer key last, so this loops.
/// A page that gives back every row is refused as no page can hold its first row.
fn give_back(rows: &mut Vec<(Held, Held)>, mut room: usize) -> Result<(), Failure> {
    while let Some((key, value)) = rows.last() {
        let (key, value) = (key.as_slice().len(), value.as_slice().len());
        if room
            .checked_add(sized(key))
            .is_some_and(|total| total <= ANSWER_MAX)
        {
            return Ok(());
        }
        room = room.saturating_sub(row_room(key.saturating_add(value)));
        rows.pop();
    }
    Err(Failure::Invalid(TOO_LARGE))
}

/// One scan page.
pub(crate) enum Page {
    /// The pinned generation moved: no rows.
    Stale { generation: u64 },
    Rows {
        generation: u64,
        rows: Vec<(Held, Held)>,
        /// More rows follow: continue after the last key.
        more: bool,
    },
}

pub(crate) async fn scan(
    s: &mut Session,
    h: Ctx<'static>,
    info: Info,
    r: ScanReq,
) -> Result<Page, Failure> {
    if r.dataset != info.dataset {
        return Err(Failure::Invalid(
            "request names a dataset this instance did not open",
        ));
    }
    // One shared lock on the scanned namespace (N12), even for `GENERATION_NS`: its own generation never
    // changes (G2), so the page's statements cannot disagree.
    let plan = [(
        s.ns_locks
            .get(&r.namespace, || namespace_lock(h, &r.namespace))?,
        false,
    )];
    let generation_at = At::generation(h, &r.namespace)?;
    // The lock, the binding, the generation and the page: one round trip. The page is a read that
    // takes no lock, so one sent ahead of a stale answer changes nothing.
    // Raw bytea ordering, on the scan index: the page starts at the key it continues after.
    // No page carries more than the answer holds (core may ask for more than [`ANSWER_MAX`]): no more
    // key and value bytes, and no more rows than the store can hold for one answer, so the server
    // sends no more.
    let page_bytes = r.max_bytes.min(ANSWER_MAX);
    let page_rows = page_row_cap(r.max_rows);
    let after = r.after.as_deref().unwrap_or_default();
    let page_query = Q::Scan {
        namespace: &r.namespace[..],
        lower: key_head(after.max(&r.prefix[..])),
        prefix: &r.prefix[..],
        resume: r.after.is_some(),
        after,
        limit: i64::try_from(page_rows.saturating_add(1)).unwrap_or(i64::MAX),
        max_bytes: page_bytes,
    };
    let mut tx = begin(
        s,
        &mut lock_stmts(&plan).chain([Q::Bind, Q::Get(generation_at), page_query, Q::Commit]),
    )
    .await?;
    locked(&mut tx, &plan)?;
    bound(&mut tx, info)?;
    let generation = fetched(&mut tx, generation_at, generation_of)?;
    if !r.allow_change && r.pinned.is_some_and(|g| g != generation) {
        return Ok(Page::Stale { generation });
    }
    let (count, _) = next(&mut tx)?;
    let mut rows: Vec<(Held, Held)> = Vec::new();
    let mut more = false;
    let mut used = 0usize;
    // What the answer holds so far: SCAN_DONE, then one ROW per kept row.
    let mut room = sized(std::mem::size_of::<wire::ScanDone>());
    for _ in 0..count {
        let row = tx.row().ok_or(Failure::Unavailable)?;
        // Stored keys are NOT NULL; SQL masks both columns on the single overrun sentinel.
        let key: Option<&[u8]> = row.try_get(0).map_err(db)?;
        let value: Option<&[u8]> = row.try_get(1).map_err(db)?;
        let (key, value) = match (key, value) {
            (Some(key), Some(value)) => (key, value),
            (None, None) => {
                if rows.is_empty() {
                    return Err(Failure::Invalid(TOO_LARGE));
                }
                more = true;
                break;
            }
            _ => return Err(Failure::Corrupt),
        };
        let size = key
            .len()
            .checked_add(value.len())
            .ok_or(Failure::Overloaded)?;
        // Also enforce the public page bounds independently of the SQL projection, and the answer's.
        let admitted = answer_admits(room, size);
        if rows.len() == page_rows
            || used.checked_add(size).is_none_or(|n| n > page_bytes)
            || admitted.is_none()
        {
            if rows.is_empty() {
                return Err(Failure::Invalid(TOO_LARGE));
            }
            more = true;
            break;
        }
        used += size;
        room = admitted.unwrap_or(ANSWER_MAX);
        rows.try_reserve(1).map_err(|_| Failure::Overloaded)?;
        rows.push((held(key)?, held(value)?));
    }
    tx.committed().map_err(db)?;
    if more {
        give_back(&mut rows, room)?;
    }
    Ok(Page::Rows {
        generation,
        rows,
        more,
    })
}

/// A locked slot row. A first-use placeholder has `seq == 0` and records nothing.
struct Locked {
    row: Option<SlotRow>,
}

/// Step 2's judgement of the slot row the server answered (and locked).
fn locked_slot(row: Option<Row>) -> Result<Option<Locked>, Failure> {
    let Some(row) = row else {
        return Ok(None);
    };
    let seq: i64 = row.try_get(0).map_err(db)?;
    let seq = u64::try_from(seq).map_err(|_| Failure::Corrupt)?;
    if seq == 0 {
        return Ok(Some(Locked { row: None }));
    }
    let fp: &[u8] = row.try_get(1).map_err(db)?;
    let verdict: i16 = row.try_get(2).map_err(db)?;
    let observed: i64 = row.try_get(3).map_err(db)?;
    Ok(Some(Locked {
        row: Some(SlotRow {
            seq,
            fp: exact(fp)?,
            verdict: Verdict::from_u8(u8::try_from(verdict).map_err(|_| Failure::Corrupt)?)
                .map_err(|_| Failure::Corrupt)?,
            observed: u64::try_from(observed).map_err(|_| Failure::Corrupt)?,
        }),
    }))
}

/// A recorded verdict's columns, as [`RECORD`] binds them after the writer and slot.
fn record_columns(verdict: Verdict, observed_at: u64) -> Result<(i16, i64), Failure> {
    let observed = i64::try_from(observed_at).map_err(|_| Failure::Corrupt)?;
    Ok((i16::from(verdict.to_u8()), observed))
}

/// The slot a slotted send holds: its index and sequence as the columns bind them.
type Row3 = (i32, i64);

/// A send's slot as its columns bind it, refused before any read when it cannot be recorded: the
/// slot is below MAX_SLOTS, so it fits int4; a sequence beyond int8 does not.
fn slot_columns(slot: CommitSlot) -> Result<Option<Row3>, Failure> {
    Ok(match slot {
        CommitSlot::Slotted { slot, seq } => Some((
            i32::try_from(slot).map_err(|_| Failure::Invalid("slot beyond int4"))?,
            i64::try_from(seq).map_err(|_| Failure::Invalid("sequence beyond int8"))?,
        )),
        CommitSlot::SelfFenced => None,
    })
}

/// Record an evaluated verdict in the locked slot row (a self-fenced send has none).
async fn record(
    tx: &mut Transaction<'_>,
    writer: [u8; 16],
    row: Option<Row3>,
    fp: &[u8; 32],
    verdict: Verdict,
    observed_at: u64,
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

/// An evaluated verdict that applied nothing: a slotted send records it and commits; a self-fenced
/// send has no row and rolls back.
async fn evaluated(
    mut tx: Transaction<'_>,
    writer: [u8; 16],
    row: Option<Row3>,
    fp: &[u8; 32],
    verdict: Verdict,
    observed_at: u64,
    info: &Info,
) -> Result<wire::Committed, Failure> {
    // A later check may already have aborted the transaction. Preserve its original SQLSTATE
    // before any attempt to record the verdict can replace it with 25P02.
    tx.drain_answers().map_err(db)?;
    if row.is_some() {
        record(&mut tx, writer, row, fp, verdict, observed_at).await?;
        tx.commit().await.map_err(db)?;
    }
    Ok(committed(verdict.code(), observed_at, info))
}

/// The addresses of a commit's FENCEs or PREDICATEs, in their order.
fn ats_of<'a>(h: Ctx<'_>, conds: &[slot::Cond<'a>]) -> Result<Vec<At<'a>>, Failure> {
    conds
        .iter()
        .map(|c| At::new(h, c.namespace, c.key))
        .collect()
}

/// The read a FENCE or PREDICATE needs: an exact one its value at the expected length
/// ([`MATCH`]), any other only the address ([`ADDRESS`]).
fn cond_q<'a>(c: &slot::Cond<'_>, at: At<'a>) -> Q<'a> {
    match i32::try_from(c.expected.len()) {
        Ok(length) if c.tag == wire::PREDICATE_EXACT => Q::Match(at, length),
        _ => Q::Address(at),
    }
}

/// The reads of `conds` (at `ats`) that ask the server, in order.
fn cond_reads<'a, 'b>(
    conds: &'b [slot::Cond<'a>],
    ats: &'b [At<'a>],
) -> impl Iterator<Item = Q<'a>> + Send + 'b {
    conds
        .iter()
        .zip(ats)
        .filter(|(_, a)| queried(**a))
        .map(|(c, a)| cond_q(c, *a))
}

/// Whether a FENCE or PREDICATE holds against the record the server answered for it (the next
/// answer, read by [`cond_q`]).
fn holds(tx: &mut Transaction<'_>, c: &slot::Cond<'_>, at: At<'_>) -> Result<bool, Failure> {
    if !queried(at) {
        return Ok(slot::holds(c.tag, c.expected, None));
    }
    let Some(row) = opt(tx)? else {
        return Ok(slot::holds(c.tag, c.expected, None));
    };
    same_address(&row, at)?;
    match cond_q(c, at) {
        // A value of another length is answered NULL: present, and not the expected value.
        Q::Match(..) => {
            let value: Option<&[u8]> = row.try_get(2).map_err(db)?;
            Ok(value.is_some_and(|v| slot::holds(c.tag, c.expected, Some(v))))
        }
        // Only an absence reads the address alone, and a present record fails it.
        _ => Ok(false),
    }
}

/// Exact binary parameter lengths of the statements that carry candidate-sized data.
/// Point conditions bind only their fixed SHA-256 locator and an int4 length; expected values
/// are compared locally. Locks, metadata, clocks, slots and generation advances use fixed-width
/// parameters (at most six, with at most 32 bytes each), so their Bind frames fit even
/// the longest generated statement name. SQL texts and the other frontend frames are
/// fixed and representable. A transaction is a sequence of frames, not one sized frame.
fn mutation_bind(m: &slot::Mut<'_>) -> Result<(&'static str, [usize; 5], usize), Failure> {
    Ok(match m.tag {
        wire::MUTATION_PUT => (PUT, [32, 16, m.key.len(), m.value.len(), 0], 4),
        wire::MUTATION_DELETE => (DELETE, [32, 16, m.key.len(), 0, 0], 3),
        wire::MUTATION_DELETE_RANGE if m.namespace == wire::SLOT_NS => {
            if m.key.len() != 16 {
                return Err(Failure::Invalid("slot delete_range key must be 16 bytes"));
            }
            (CLOSE_SLOTS, [16, 0, 0, 0, 0], 1)
        }
        wire::MUTATION_DELETE_RANGE => {
            let (_, length) = length_text(&m.exact_length).map_err(|_| Failure::Unavailable)?;
            (
                DELETE_RANGE,
                [16, key_head(m.key).len(), KEY_HEAD, m.key.len(), length],
                5,
            )
        }
        _ => return Err(Failure::Invalid("unknown mutation")),
    })
}

/// Whether a scan page continued past the record a PUT stores can carry it (with its key as NEXT):
/// one that cannot would stop every scan of its namespace there, so it is never stored.
fn scannable(m: &slot::Mut<'_>) -> bool {
    m.tag != wire::MUTATION_PUT || scan_row_fits(m.key.len(), m.value.len())
}

/// A refusal is specific to this immutable candidate's outgoing representation. Nothing
/// has begun and no mutation, slot, or generation work has been sent. Passing this check
/// must never reclassify errors from the later transaction as permanent capacity.
async fn candidate_representable(s: &mut Session, c: &slot::Commit<'_>) -> Result<bool, Failure> {
    use crate::pgtypes::Type;

    for m in &c.mutations {
        if !scannable(m) {
            return Ok(false);
        }
        let (sql, lengths, count) = mutation_bind(m)?;
        let types = [
            Type::BYTEA,
            Type::BYTEA,
            Type::BYTEA,
            Type::BYTEA,
            if sql == DELETE_RANGE {
                Type::TEXT
            } else {
                Type::BYTEA
            },
        ];
        if !s
            .client()
            .bind_representable(sql, &lengths[..count], &types[..count])
            .await
            .map_err(db)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Crash injection for the native conformance subject (M17, `Subject::interrupt_next_commit`): a test arms the NEXT
/// commit on one dataset to be cut after a number of its native writes (the statements `write_effects` pipelines,
/// then COMMIT), as a lost connection cuts it. A cut before COMMIT returns with the transaction uncommitted and the
/// session rolls it back, as the server does when the connection is lost; a cut after COMMIT loses only the
/// answer. Outside `cfg(test)` nothing can arm one and every commit runs whole.
pub(crate) struct Cut(Option<usize>);

impl Cut {
    /// The cut armed for this dataset's next commit; taking it disarms it.
    pub(crate) fn take(dataset: [u8; 16]) -> Self {
        #[cfg(test)]
        let armed = cut::take(dataset);
        #[cfg(not(test))]
        let armed = {
            let _ = dataset;
            None
        };
        Self(armed)
    }

    /// The commit is about to make its next native write (after COMMIT: to answer). Unavailable when it is cut
    /// here, every write the cut was armed with having been made.
    pub(crate) fn at(&mut self) -> Result<(), Failure> {
        match self.writes(1) {
            1 => Ok(()),
            _ => Err(Failure::Unavailable),
        }
    }

    /// Whether a cut is armed for this commit: never outside `cfg(test)`.
    pub(crate) fn armed(&self) -> bool {
        self.0.is_some()
    }

    /// Of the next `n` native writes, how many are made before the cut (all `n` when none is armed or it falls
    /// later).
    pub(crate) fn writes(&mut self, n: usize) -> usize {
        match &mut self.0 {
            Some(left) => {
                let made = n.min(*left);
                *left -= made;
                made
            }
            None => n,
        }
    }
}

/// The armed cuts, per dataset (tests only).
#[cfg(test)]
pub(crate) mod cut {
    use std::sync::{Mutex, PoisonError};

    static ARMED: Mutex<Vec<([u8; 16], usize)>> = Mutex::new(Vec::new());

    /// Arms `dataset`'s next commit to be cut after `writes` of its native writes.
    pub(crate) fn arm(dataset: [u8; 16], writes: usize) {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        armed.retain(|(at, _)| *at != dataset);
        armed.push((dataset, writes));
    }

    pub(super) fn take(dataset: [u8; 16]) -> Option<usize> {
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        let at = armed.iter().position(|(at, _)| *at == dataset)?;
        Some(armed.swap_remove(at).1)
    }

    /// The injection point's own contract (the live crash case moved out with busbar-plugin-test): an armed cut is
    /// taken once per dataset and disarms, a re-arm replaces the earlier one, and a taken cut lets exactly its
    /// number of native writes through, then answers unavailable.
    #[test]
    fn an_armed_cut_is_taken_once_per_dataset_and_lets_only_its_writes_through() {
        use super::Cut;
        let (a, b) = ([0xA1; 16], [0xB2; 16]);
        arm(a, 5);
        arm(a, 2);
        arm(b, 0);
        assert_eq!(take(a), Some(2), "a re-arm replaces the earlier cut");
        assert_eq!(take(a), None, "taking disarms");
        assert_eq!(take(b), Some(0));
        arm(a, 2);
        let mut cut = Cut::take(a);
        assert!(cut.armed());
        assert_eq!(cut.writes(1), 1);
        assert!(cut.at().is_ok(), "the second write is made");
        assert!(cut.at().is_err(), "the third is cut");
        let mut none = Cut::take(a);
        assert!(!none.armed());
        assert_eq!(none.writes(4), 4, "a commit with no armed cut runs whole");
        assert!(none.at().is_ok());
    }
}

/// The commit rule (STORE-TRANSACTIONS §2.5 M1) in one READ COMMITTED transaction. STALE, replay,
/// OPID_CONFLICT and FENCED write nothing: their transaction is dropped, which rolls it back when the
/// session is released. `fp` is the candidate's fingerprint (the digest of the request bytes).
pub(crate) async fn commit(
    s: &mut Session,
    h: Ctx<'static>,
    info: Info,
    fp: [u8; 32],
    c: &slot::Commit<'_>,
    order: &[([u8; 16], bool)],
) -> Result<wire::Committed, Failure> {
    // Step 1: bind to the opened dataset (the slot fields were validated by the decode, N1).
    if c.head.id.dataset != info.dataset {
        return Err(Failure::Invalid(
            "request names a dataset this instance did not open",
        ));
    }
    // The native conformance subject's crash injection (tests only): see [`Cut`].
    let mut cut = Cut::take(info.dataset);
    let row = slot_columns(c.head.slot)?;
    if !candidate_representable(s, c).await? {
        let observed_at = capacity_observation(s, info).await?;
        return Ok(committed(wire::COMMIT_CAPACITY_REFUSED, observed_at, &info));
    }
    let writer = c.head.id.writer;
    // Step 0: the locks, in `prelude_order`.
    let plan = plan_of(&s.ns_locks, h, order)?;
    // Every record the checks read, each address made once: the fences, the predicates, and the
    // generation of each namespace the candidate mutates.
    let fences = ats_of(h, &c.head.fences)?;
    let predicates = ats_of(h, &c.predicates)?;
    let generations = order
        .iter()
        .filter_map(|(ns, exclusive)| exclusive.then_some(ns))
        .map(|ns| Ok((At::generation(h, ns)?, ns)))
        .collect::<Result<Vec<_>, Failure>>()?;
    // The checks, in the order the rule judges them: the fences, the clock, the predicates, the
    // generations. They are reads under the locks already taken; one sent ahead of a refusal
    // changes nothing.
    let checks = || {
        cond_reads(&c.head.fences, &fences)
            .chain([Q::Now])
            .chain(cond_reads(&c.predicates, &predicates))
            .chain(generations.iter().map(|(at, _)| Q::Get(*at)))
    };
    // The locks, the binding, the locked slot row (a slotted send) and the checks: one round trip.
    let mut tx = begin(
        s,
        &mut lock_stmts(&plan)
            .chain([Q::Bind])
            .chain(row.map(|(index, _)| Q::SlotRow(writer, index)))
            .chain(checks()),
    )
    .await?;
    locked(&mut tx, &plan)?;
    bound(&mut tx, info)?;
    // Step 2: the slot record. A missing row counts as seq 0.
    if let (Some((index, _)), CommitSlot::Slotted { seq, .. }) = (row, c.head.slot) {
        let current = match locked_slot(opt(&mut tx)?)? {
            Some(current) => current,
            None => {
                // A concurrent first use blocks here on the in-progress tuple; the re-select (a new
                // statement snapshot) then sees its committed row. The checks are read again behind
                // it: their first answers are from before that wait, but a failure among them is
                // the transaction's real cause, so it is answered before the second pipeline.
                tx.drain_answers().map_err(db)?;
                tx.pipeline(
                    &mut [Q::Placeholder(writer, index), Q::SlotRow(writer, index)]
                        .into_iter()
                        .chain(checks()),
                )
                .await;
                next(&mut tx)?;
                locked_slot(opt(&mut tx)?)?.ok_or(Failure::Corrupt)?
            }
        };
        // A placeholder (seq 0) has no recorded evaluation (`row` is none): any sequence is later than it.
        let refusal = match slot::judge(current.row.as_ref(), seq, &fp) {
            Judgement::Fresh => None,
            Judgement::Stale => Some(wire::COMMIT_STALE),
            Judgement::OpIdConflict => Some(wire::COMMIT_OPID_CONFLICT),
            Judgement::Replay => {
                // The in-doubt op's own retry replays its recorded verdict and observation.
                let recorded = current.row.ok_or(Failure::Corrupt)?;
                return Ok(recorded.replay(info.authority));
            }
        };
        if let Some(code) = refusal {
            skip(&mut tx, &fences)?;
            return Ok(committed(code, observed(&one(&mut tx)?)?, &info));
        }
    }
    // Step 3: fences. Any failure answers FENCED and writes nothing, not even the slot record.
    let mut fenced = false;
    for (k, fence) in c.head.fences.iter().enumerate() {
        if !holds(&mut tx, fence, fences[k])? {
            skip(&mut tx, &fences[k + 1..])?;
            fenced = true;
            break;
        }
    }
    // Step 4: the time guard, then the predicates, are the verdict; every evaluated verdict is recorded.
    let observed_at = observed(&one(&mut tx)?)?;
    if fenced {
        return Ok(committed(wire::COMMIT_FENCED, observed_at, &info));
    }
    let guard_ok = permits(&c.head.guard, observed_at)?;
    if !guard_ok {
        return evaluated(tx, writer, row, &fp, Verdict::TimeGuard, observed_at, &info).await;
    }
    for (p, at) in c.predicates.iter().zip(&predicates) {
        if !holds(&mut tx, p, *at)? {
            return evaluated(tx, writer, row, &fp, Verdict::Conflict, observed_at, &info).await;
        }
    }
    // Step 5: apply. Each touched namespace (the slot namespace included, like any mutated namespace)
    // advances its generation; the namespace-exclusive locks stabilize predicates and ranges, including
    // absence, and protect every affected generation through COMMIT.
    let mut advances = Vec::new();
    advances
        .try_reserve_exact(generations.len())
        .map_err(|_| Failure::Overloaded)?;
    for (at, ns) in &generations {
        let advance =
            fetched(&mut tx, *at, generation_of)?
                .checked_add(1)
                .ok_or(Failure::Invalid(
                    "a namespace's generation counter is exhausted",
                ))?;
        advances.push((*at, *ns, advance));
    }
    let applied = Recorded {
        writer,
        row,
        fp,
        observed_at,
    };
    write_effects(&mut tx, h, &c.mutations, &advances, &applied, &mut cut).await?;
    cut.at()?;
    tx.commit().await.map_err(db)?;
    cut.at()?;
    Ok(committed(wire::COMMIT_APPLIED, observed_at, &info))
}

/// The Applied verdict an admitted slotted send records in its locked slot row.
struct Recorded {
    writer: [u8; 16],
    row: Option<Row3>,
    fp: [u8; 32],
    observed_at: u64,
}

/// One mutation with the addresses its statements need.
struct Effect<'a> {
    m: &'a slot::Mut<'a>,
    /// The record a put or delete touches; none for a range.
    at: Option<At<'a>>,
    /// The writer id when closing a writer's slot rows (`SLOT_NS`).
    writer: Option<[u8; 16]>,
}

/// The statements [`write_effects`] pipelines, in its order: each effect (a put, a delete after its
/// address check, a range, or G1's per-writer slot delete), each generation advance, then the slot
/// row's Applied verdict.
fn effect_stmts<'a>(
    effects: &'a [Effect<'a>],
    advances: &'a [(At<'a>, &'a [u8; 16], u64)],
    record: Option<Q<'a>>,
) -> impl Iterator<Item = Q<'a>> + Send + 'a {
    let writes = effects.iter().flat_map(|e| {
        let (check, effect) = match (e.m.tag, e.at, e.writer) {
            (wire::MUTATION_PUT, Some(at), _) => (None, Q::Put(at, e.m.value)),
            (wire::MUTATION_DELETE, Some(at), _) => (Some(at), Q::Delete(at)),
            (wire::MUTATION_DELETE_RANGE, _, Some(writer)) if e.m.namespace == wire::SLOT_NS => {
                (None, Q::CloseSlots(writer))
            }
            _ => (
                None,
                Q::DeleteRange(&e.m.namespace, e.m.key, e.m.exact_length),
            ),
        };
        check
            .filter(|a| queried(*a))
            .map(Q::Address)
            .into_iter()
            .chain(std::iter::once(effect))
    });
    let generations = advances
        .iter()
        .map(|(at, ns, generation)| Q::Advance(*at, ns, generation.to_le_bytes()));
    writes.chain(generations).chain(record)
}

/// A put's answer: the one row the upsert wrote. It wrote none at a digest collision ([`PUT`]),
/// which is corrupt and never overwritten.
fn put_answered(tx: &mut Transaction<'_>) -> Result<(), Failure> {
    if next(tx)?.1 != 1 {
        return Err(Failure::Corrupt);
    }
    Ok(())
}

/// Every effect of an admitted candidate, in the order the candidate lists them, then the generation
/// advances and the slot row's Applied verdict: one round trip (per [`crate::pgwire::Client::pipeline`]
/// bound). Each is judged in order: a put by the row its guarded upsert wrote, a delete after the
/// full address the server holds. The transaction commits only when every one passed, so a
/// statement sent ahead of a refusal is rolled back with it.
async fn write_effects(
    tx: &mut Transaction<'_>,
    h: Ctx<'static>,
    mutations: &[slot::Mut<'_>],
    advances: &[(At<'_>, &[u8; 16], u64)],
    slot: &Recorded,
    cut: &mut Cut,
) -> Result<(), Failure> {
    let effects = mutations
        .iter()
        .map(|m| {
            let (at, writer) = match m.tag {
                wire::MUTATION_PUT | wire::MUTATION_DELETE => {
                    (Some(At::new(h, m.namespace, m.key)?), None)
                }
                wire::MUTATION_DELETE_RANGE if m.namespace == wire::SLOT_NS => {
                    let writer = <[u8; 16]>::try_from(m.key)
                        .map_err(|_| Failure::Invalid("slot delete_range key must be 16 bytes"))?;
                    (None, Some(writer))
                }
                wire::MUTATION_DELETE_RANGE => (None, None),
                _ => return Err(Failure::Invalid("unknown mutation")),
            };
            Ok(Effect { m, at, writer })
        })
        .collect::<Result<Vec<_>, Failure>>()?;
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
    // A cut armed for this commit falls after the statements it lets run; they ran in this transaction, which is
    // never committed. Only an armed cut (tests only) counts the statements: a production commit builds each once.
    if cut.armed() {
        let statements = effect_stmts(&effects, advances, record).count();
        let made = cut.writes(statements);
        if made < statements {
            tx.pipeline(&mut effect_stmts(&effects, advances, record).take(made))
                .await;
            return Err(Failure::Unavailable);
        }
    }
    tx.pipeline(&mut effect_stmts(&effects, advances, record))
        .await;
    // Judge every answer in the order running each statement in turn would have.
    for e in &effects {
        match e.at {
            Some(_) if e.m.tag == wire::MUTATION_PUT => put_answered(tx)?,
            Some(at) => {
                if queried(at) {
                    if let Some(row) = opt(tx)? {
                        same_address(&row, at)?;
                    }
                }
                next(tx)?;
            }
            None => {
                next(tx)?;
            }
        }
    }
    for _ in advances {
        put_answered(tx)?;
    }
    if slot.row.is_some() && next(tx)?.1 != 1 {
        return Err(Failure::Corrupt);
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/native_tests.rs"]
mod tests;
