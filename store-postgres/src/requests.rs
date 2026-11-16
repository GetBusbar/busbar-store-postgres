// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REQUESTS, decoded (IF §8.1): a read, a scan page and a commit candidate, from the records core wrote
//! into owned values the PostgreSQL statements then run on. Host-free: nothing here touches a connection.
//! The decode of a commit is the SDK's (`plumbing::decode_commit`: slot validation N1, G1, G2), so the store
//! decodes no control record and knows no writer, epoch or closure (STORE-TRANSACTIONS §2.5).

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::kinds::store::plumbing::{self as slot, CommitErr, CommitSlot, Use};
use busbar_plugin_abi::records::{tag, Rec, RecErr, Records};
use busbar_plugin_abi::store as wire;
use zeroize::Zeroizing;

/// Bytes the store holds of a caller's data: wiped when dropped.
pub(crate) type Held = Zeroizing<Vec<u8>>;

fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

fn held(bytes: &[u8]) -> Held {
    Zeroizing::new(bytes.to_vec())
}

/// The next record, skipping the generic `METRIC` records any request may carry.
fn next<'a>(recs: &mut Records<'a>) -> Result<Option<Rec<'a>>, Fail> {
    loop {
        match recs.next_rec() {
            None => return Ok(None),
            Some(Err(e)) => return Err(e.into()),
            Some(Ok(rec)) if rec.tag == tag::METRIC => {}
            Some(Ok(rec)) => return Ok(Some(rec)),
        }
    }
}

/// The next record, which must carry `want`.
fn one<'a>(recs: &mut Records<'a>, want: u16) -> Result<Rec<'a>, Fail> {
    let rec = next(recs)?.ok_or(RecErr::Truncated)?;
    if rec.tag == want {
        Ok(rec)
    } else {
        Err(RecErr::Unknown(rec.tag).into())
    }
}

/// Whether the observation satisfies the guard; flags outside the two bounds are a malformed request.
pub(crate) fn permits(guard: &wire::TimeGuard, now: u64) -> Result<bool, Fail> {
    if guard.flags & !(wire::TIME_NOT_BEFORE | wire::TIME_BEFORE) != 0 {
        return Err(RecErr::Size.into());
    }
    let lower = guard.flags & wire::TIME_NOT_BEFORE == 0 || now >= guard.not_before;
    let upper = guard.flags & wire::TIME_BEFORE == 0 || now < guard.before;
    Ok(lower && upper)
}

/// One namespace and key.
pub(crate) struct Address {
    pub(crate) namespace: [u8; 16],
    pub(crate) key: Vec<u8>,
}

/// A coherent multi-address read.
pub(crate) struct ReadReq {
    pub(crate) dataset: [u8; 16],
    pub(crate) guard: wire::TimeGuard,
    pub(crate) addresses: Vec<Address>,
}

pub(crate) fn decode_read(req: &[u8]) -> Result<ReadReq, Fail> {
    let mut recs = Records::new(req);
    let head = one(&mut recs, wire::tag::READ_HEAD)?.pod::<wire::ReadHead>()?;
    let mut addresses = Vec::new();
    while let Some(rec) = next(&mut recs)? {
        if rec.tag != wire::tag::ADDRESS {
            return Err(RecErr::Unknown(rec.tag).into());
        }
        let (address, key) = rec.pod_tail::<wire::AddressRec>()?;
        addresses.push(Address {
            namespace: address.namespace,
            key: key.to_vec(),
        });
    }
    Ok(ReadReq {
        dataset: head.dataset,
        guard: head.guard,
        addresses,
    })
}

/// One ordered namespace page.
pub(crate) struct ScanReq {
    pub(crate) dataset: [u8; 16],
    pub(crate) namespace: [u8; 16],
    pub(crate) prefix: Vec<u8>,
    pub(crate) after: Option<Vec<u8>>,
    /// The generation the scan is pinned to (`SCAN_FLAG_GENERATION`).
    pub(crate) pinned: Option<u64>,
    pub(crate) allow_change: bool,
    pub(crate) max_rows: usize,
    pub(crate) max_bytes: usize,
}

pub(crate) fn decode_scan(req: &[u8]) -> Result<ScanReq, Fail> {
    let mut recs = Records::new(req);
    let head = one(&mut recs, wire::tag::SCAN_HEAD)?.pod::<wire::ScanHead>()?;
    let prefix = one(&mut recs, wire::tag::SCAN_PREFIX)?.body.to_vec();
    let after = if head.flags & wire::SCAN_FLAG_AFTER != 0 {
        Some(one(&mut recs, wire::tag::SCAN_AFTER)?.body.to_vec())
    } else {
        None
    };
    if let Some(rec) = next(&mut recs)? {
        return Err(RecErr::Unknown(rec.tag).into());
    }
    if head.flags
        & !(wire::SCAN_FLAG_AFTER | wire::SCAN_FLAG_GENERATION | wire::SCAN_FLAG_ALLOW_CHANGE)
        != 0
    {
        return Err(RecErr::Size.into());
    }
    let allow_change = head.flags & wire::SCAN_FLAG_ALLOW_CHANGE != 0;
    let pinned = head.flags & wire::SCAN_FLAG_GENERATION != 0;
    let max_rows = usize::try_from(head.max_rows).unwrap_or(usize::MAX);
    let max_bytes = usize::try_from(head.max_bytes).unwrap_or(usize::MAX);
    if max_rows == 0 || max_bytes == 0 || (!allow_change && after.is_some() && !pinned) {
        return Err(invalid(
            "a scan needs a nonzero page and, when continued, the generation it started at",
        ));
    }
    Ok(ScanReq {
        dataset: head.dataset,
        namespace: head.namespace,
        prefix,
        after,
        pinned: pinned.then_some(head.generation),
        allow_change,
        max_rows,
        max_bytes,
    })
}

/// One FENCE or PREDICATE.
pub(crate) struct Cond {
    pub(crate) namespace: [u8; 16],
    pub(crate) tag: u32,
    pub(crate) key: Vec<u8>,
    /// Empty for `PREDICATE_ABSENT`.
    pub(crate) expected: Held,
}

/// One MUTATION (a `DeleteRange`'s key is the prefix and `exact_length` the matched key length).
pub(crate) struct Mutation {
    pub(crate) namespace: [u8; 16],
    pub(crate) tag: u32,
    pub(crate) key: Vec<u8>,
    pub(crate) value: Held,
    pub(crate) exact_length: u64,
}

/// A commit candidate, owned.
pub(crate) struct CommitReq {
    pub(crate) id: wire::AttemptId,
    pub(crate) guard: wire::TimeGuard,
    pub(crate) slot: CommitSlot,
    pub(crate) fences: Vec<Cond>,
    pub(crate) predicates: Vec<Cond>,
    pub(crate) mutations: Vec<Mutation>,
}

fn owned_cond(c: &slot::Cond<'_>) -> Cond {
    Cond {
        namespace: c.namespace,
        tag: c.tag,
        key: c.key.to_vec(),
        expected: held(c.expected),
    }
}

pub(crate) fn decode_commit(req: &[u8]) -> Result<CommitReq, Fail> {
    let c = slot::decode_commit(Records::new(req)).map_err(|e| match e {
        CommitErr::Fault(e) => Fail::from(e),
        CommitErr::Refused => invalid(
            "a commit names a slot below 65,536 with a sequence of 1 or more, or the self-fenced \
             slot with 0",
        ),
    })?;
    Ok(CommitReq {
        id: c.head.id,
        guard: c.head.guard,
        slot: c.head.slot,
        fences: c.head.fences.iter().map(owned_cond).collect(),
        predicates: c.predicates.iter().map(owned_cond).collect(),
        mutations: c
            .mutations
            .iter()
            .map(|m| Mutation {
                namespace: m.namespace,
                tag: m.tag,
                key: m.key.to_vec(),
                value: held(m.value),
                exact_length: m.exact_length,
            })
            .collect(),
    })
}

impl CommitReq {
    /// Step 0's lock set and order (N12): every FENCE, PREDICATE and MUTATION address, each namespace
    /// once in byte order, exclusive when mutated (the SDK's `prelude_order`).
    pub(crate) fn lock_order(&self) -> Vec<([u8; 16], bool)> {
        slot::prelude_order(
            self.fences
                .iter()
                .chain(&self.predicates)
                .map(|c| (&c.namespace, c.key.as_slice(), Use::Condition))
                .chain(
                    self.mutations
                        .iter()
                        .map(|m| (&m.namespace, m.key.as_slice(), Use::Mutation)),
                ),
        )
    }
}

impl ReadReq {
    /// The same order over a read's addresses (all shared).
    pub(crate) fn lock_order(&self) -> Vec<([u8; 16], bool)> {
        slot::prelude_order(
            self.addresses
                .iter()
                .map(|a| (&a.namespace, a.key.as_slice(), Use::Read)),
        )
    }
}

#[cfg(test)]
#[path = "tests/requests_tests.rs"]
mod tests;
