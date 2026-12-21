// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wire golden recorder driving the linked store over a deterministic host (`<label> <status> <hex>`).

use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{OpenAnswer, OutLease, Resumed};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::watch::{ENTRY_DESCRIBE, ENTRY_OPEN, ENTRY_RESUME};
use busbar_plugin_sdk::types::Status;

const MAX_OUT: usize = 16 << 20;

// Active entry owner required for host `random` and `crypto`.
const SLOT: u32 = 1;

fn method(slot: usize) -> u8 {
    u8::try_from(slot).expect("a method slot below 56")
}

fn cross(
    log: &mut String,
    label: &str,
    entry_index: u8,
    f: impl FnOnce(&mut OutLease) -> Status,
) -> Vec<u8> {
    let mut block = vec![0; MAX_OUT];
    let (status, bytes) = entry::guard_fixed(SLOT, entry_index, &mut block, |lease| {
        let status = f(lease);
        (status, lease.with_answer(<[u8]>::to_vec))
    })
    .expect("the entry guard ran");
    let _ = write!(log, "{label} {} ", status.0);
    for b in &recorded(label, &bytes) {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}

// Zeroes the per-run INSTANCE heap handle in `open` answers so transcripts are deterministic.
fn recorded(label: &str, answer: &[u8]) -> Vec<u8> {
    let mut bytes = answer.to_vec();
    if label != "open" && !label.starts_with("open.") {
        return bytes;
    }
    let mut at = 0;
    while let Some((rec_tag, len)) = record_head(&bytes, at) {
        let body = at + 8;
        if rec_tag == busbar_plugin_sdk::records::tag::INSTANCE && len == 8 {
            if let Some(inst) = bytes.get_mut(body..body + 8) {
                inst.fill(0);
            }
        }
        at = body + len.next_multiple_of(8);
    }
    bytes
}

fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}
#[path = "../common/det.rs"]
pub mod det;

/// Records describe, check, open (with `open.<n>` NEED steps), and info over [`det`].
pub fn store(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    use busbar_plugin_sdk::store as kind;
    det::reset();
    let host: &'static Host = &det::HOST;
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", ENTRY_DESCRIBE, |lease| {
        image.describe(host, lease)
    });
    cross(&mut log, "check", ENTRY_OPEN, |lease| {
        match image.open::<kind::Marker>(host, settings.to_vec(), OPEN_DRY_RUN, lease) {
            OpenAnswer::Done(status, _) => status,
            OpenAnswer::Chain(_) => Status::FAULT,
        }
    });
    let mut inst = None;
    let mut chain = None;
    let mut need = cross(&mut log, "open", ENTRY_OPEN, |lease| {
        match image.open::<kind::Marker>(host, settings.to_vec(), 0, lease) {
            OpenAnswer::Done(status, opened) => {
                inst = opened;
                status
            }
            OpenAnswer::Chain(c) => {
                chain = Some(c);
                Status::NEED
            }
        }
    });
    for step in 1..=64 {
        let Some(c) = chain.as_mut() else { break };
        let results = answer(&need);
        let mut done = false;
        need = cross(
            &mut log,
            &format!("open.{step}"),
            ENTRY_RESUME,
            |lease| match c.resume(results, lease) {
                Resumed::Need => Status::NEED,
                Resumed::Done(status, opened) => {
                    done = true;
                    inst = opened;
                    status
                }
            },
        );
        if done {
            chain = None;
        }
    }
    let Some(inst) = inst else { return log };
    cross(&mut log, "info", method(kind::slot::info), |lease| {
        kind::pack::info(0, |call| inst.call(kind::slot::info, call, lease))
    });
    log
}

/// Answers an open NEED step as unreachable: first NEED gets UNAVAILABLE, the rest SKIPPED.
pub fn unreachable(need: &[u8]) -> Vec<u8> {
    use busbar_plugin_sdk::need::need_status;
    use busbar_plugin_sdk::records::{tag, Records};
    let mut out = Vec::new();
    let needs = Records::new(need)
        .map(|rec| rec.expect("a framed NEED answer"))
        .filter(|rec| rec.tag == tag::NEED);
    for (n, rec) in needs.enumerate() {
        let op = rec.body.first_chunk::<4>().expect("a NeedRec op");
        let status = if n == 0 {
            need_status::UNAVAILABLE
        } else {
            need_status::SKIPPED
        };
        out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&40_u32.to_ne_bytes());
        out.extend_from_slice(op);
        out.extend_from_slice(&status.to_ne_bytes());
        out.extend_from_slice(&[0; 32]);
    }
    out
}
