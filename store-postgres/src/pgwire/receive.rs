// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Receive allocations stay owned until the last parsed message slice is dropped.

use std::io;
use std::ops::Deref;

use super::backend::Message;
use bytes::Bytes;

/// Wipe bytes this buffer still owns: one fill (a memset, not a byte-by-byte volatile loop), kept
/// observable so the optimiser cannot drop it as a dead store, as the wiping secure types do.
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(&*bytes);
}

#[derive(Default)]
struct Allocation {
    bytes: Vec<u8>,
    #[cfg(test)]
    erasures: Option<std::sync::Arc<std::sync::Mutex<Vec<Erasure>>>>,
}

impl Allocation {
    fn replacement(&self, capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            #[cfg(test)]
            erasures: self.erasures.clone(),
        }
    }

    /// Tests log each erasure: how long the allocation was, and that it ended all zero.
    #[cfg(test)]
    fn log_erasure(&self) {
        if let Some(log) = &self.erasures {
            if !self.bytes.is_empty() {
                log.lock().unwrap().push(Erasure {
                    length: self.bytes.len(),
                    zero: self.bytes.iter().all(|b| *b == 0),
                });
            }
        }
    }
}

impl Drop for Allocation {
    fn drop(&mut self) {
        // Retain the initialized length through erasure. No operation drains or
        // truncates live plaintext, so spare capacity never contains older secrets.
        wipe(self.bytes.as_mut_slice());
        #[cfg(test)]
        self.log_erasure();
    }
}

struct Frame {
    allocation: Allocation,
    start: usize,
}

impl AsRef<[u8]> for Frame {
    fn as_ref(&self) -> &[u8] {
        &self.allocation.bytes[self.start..]
    }
}

#[derive(Default)]
pub(super) struct ReceiveBuffer {
    allocation: Allocation,
    start: usize,
}

impl Deref for ReceiveBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.allocation.bytes[self.start..]
    }
}

impl ReceiveBuffer {
    pub(super) fn append(&mut self, input: &[u8]) {
        let end = self
            .allocation
            .bytes
            .len()
            .checked_add(input.len())
            .expect("receive buffer length");
        let capacity = self.allocation.bytes.capacity();
        if end > capacity {
            let live = self.len();
            let needed = live
                .checked_add(input.len())
                .expect("receive buffer length");
            if needed <= capacity && live <= capacity / 2 {
                // Compact in place: move the live tail to the front, then erase every byte past
                // it (the consumed prefix was erased by `consume`; the vacated tail still holds
                // a copy of moved bytes) before shortening, so spare capacity holds no plaintext.
                let (start, len) = (self.start, self.allocation.bytes.len());
                self.allocation.bytes.copy_within(start..len, 0);
                wipe(&mut self.allocation.bytes[live..len]);
                self.allocation.bytes.truncate(live);
                self.start = 0;
            } else {
                // Size from the live bytes, not the old capacity: the consumed prefix is dropped
                // here, so doubling the old capacity would grow with total traffic.
                let mut next = self.allocation.replacement(needed.saturating_mul(2));
                next.bytes.extend_from_slice(self);
                // Replacing the owner erases the complete previous initialized
                // allocation before releasing it, including its consumed prefix.
                self.allocation = next;
                self.start = 0;
            }
        }
        self.allocation.bytes.extend_from_slice(input);
    }

    pub(super) fn consume(&mut self, count: usize) {
        assert!(count <= self.len());
        let end = self.start + count;
        wipe(&mut self.allocation.bytes[self.start..end]);
        self.start = end;
        if self.start == self.allocation.bytes.len() {
            // Every initialized byte was erased before its length is reset.
            self.allocation.bytes.clear();
            self.start = 0;
        }
    }

    fn frame(&mut self, length: usize) -> Bytes {
        assert!(length <= self.len());
        if length == self.len() && self.allocation.bytes.capacity() <= length.saturating_mul(2) {
            let replacement = self.allocation.replacement(0);
            let allocation = std::mem::replace(&mut self.allocation, replacement);
            let start = std::mem::take(&mut self.start);
            return Bytes::from_owner(Frame { allocation, start });
        }
        let mut allocation = self.allocation.replacement(length);
        allocation.bytes.extend_from_slice(&self[..length]);
        self.consume(length);
        Bytes::from_owner(Frame {
            allocation,
            start: 0,
        })
    }

    pub(super) fn message(&mut self) -> io::Result<Option<Message>> {
        if self.len() < 5 {
            return Ok(None);
        }
        let length = u32::from_be_bytes(self[1..5].try_into().unwrap());
        if length < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid message length: parsing u32",
            ));
        }
        let length = usize::try_from(length)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "message length exceeds address space",
                )
            })?;
        if self.len() < length {
            return Ok(None);
        }
        if let Some(fixed) = fixed(&self[..length]) {
            // The same bytes, parsed from a static copy: no allocation is handed out, and the
            // received bytes are erased here as a frame's owner would erase them.
            self.consume(length);
            return parse_frame(Bytes::from_static(fixed)).map(Some);
        }
        parse_frame(self.frame(length)).map(Some)
    }
}

/// Whole frames that carry nothing secret and recur on every statement (completions, the
/// common command tags, `ReadyForQuery`): parsed from these static copies instead of an owned
/// allocation each.
const FIXED: [&[u8]; 18] = [
    b"1\0\0\0\x04",
    b"2\0\0\0\x04",
    b"3\0\0\0\x04",
    b"n\0\0\0\x04",
    b"I\0\0\0\x04",
    b"Z\0\0\0\x05I",
    b"Z\0\0\0\x05T",
    b"Z\0\0\0\x05E",
    b"C\0\0\0\x0dSELECT 0\0",
    b"C\0\0\0\x0dSELECT 1\0",
    b"C\0\0\0\x0fINSERT 0 1\0",
    b"C\0\0\0\x0dDELETE 0\0",
    b"C\0\0\0\x0dDELETE 1\0",
    b"C\0\0\0\x0dUPDATE 1\0",
    b"C\0\0\0\x0aBEGIN\0",
    b"C\0\0\0\x08SET\0",
    b"C\0\0\0\x0bCOMMIT\0",
    b"C\0\0\0\x0dROLLBACK\0",
];

/// The static copy of `frame`, when it is one of [`FIXED`].
fn fixed(frame: &[u8]) -> Option<&'static [u8]> {
    if frame.len() > 16 || !matches!(frame[0], b'1' | b'2' | b'3' | b'n' | b'I' | b'Z' | b'C') {
        return None;
    }
    FIXED.iter().copied().find(|f| *f == frame)
}

fn parse_frame(bytes: Bytes) -> io::Result<Message> {
    Message::parse_owned(bytes)
}

#[cfg(test)]
#[derive(Debug)]
struct Erasure {
    length: usize,
    zero: bool,
}

#[cfg(test)]
#[path = "../tests/receive.rs"]
mod tests;
