// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared crossing and NEED_RES helpers for plugin tests.

use busbar_plugin_sdk::ffi::host::OutLease;
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::need::need_status;
use busbar_plugin_sdk::records::tag;
use busbar_plugin_sdk::types::Status;

pub const MAX_OUT: usize = 16 << 20;

// Active entry owner required for host `random` and `crypto`.
const SLOT: u32 = 1;

pub fn need_res(out: &mut Vec<u8>, op: u32, a: u64, b: u64, data0: &[u8], data1: &[u8]) {
    let len = u32::try_from(40 + data0.len() + data1.len()).expect("a result under 4 GiB");
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&op.to_ne_bytes());
    out.extend_from_slice(&need_status::OK.to_ne_bytes());
    out.extend_from_slice(&a.to_ne_bytes());
    out.extend_from_slice(&b.to_ne_bytes());
    out.extend_from_slice(&u32::try_from(data0.len()).expect("small").to_ne_bytes());
    out.extend_from_slice(&u32::try_from(data1.len()).expect("small").to_ne_bytes());
    out.extend_from_slice(&0_u64.to_ne_bytes());
    out.extend_from_slice(data0);
    out.extend_from_slice(data1);
    out.resize(out.len().next_multiple_of(8), 0);
}

pub fn cross(entry_index: u8, f: impl FnOnce(&mut OutLease) -> Status) -> (Status, Vec<u8>) {
    let mut block = vec![0; MAX_OUT];
    entry::guard_fixed(SLOT, entry_index, &mut block, |lease| {
        let status = f(lease);
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("the entry guard ran")
}
