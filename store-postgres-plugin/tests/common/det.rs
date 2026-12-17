// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A deterministic host: a fixed clock, a counter for randomness (reset per transcript), a stable mix for every
//! digest, MAC and key derivation, each answered at its algorithm's own output length (MD5 16 bytes). A store
//! transcript then depends only on the image and the requests.

use std::cell::Cell;

use busbar_plugin_sdk::ffi::{Ctx, HostFns};
use busbar_plugin_sdk::host::{alg, Host};
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};

/// The clock every crossing reads: 2026-01-01T00:00:00Z, in nanoseconds.
const NOW_NS: u64 = 1_767_225_600_000_000_000;

std::thread_local! {
    static DRAWS: Cell<u64> = const { Cell::new(0) };
}

/// Restart the random counter (each transcript starts at the same draw).
pub fn reset() {
    DRAWS.set(0);
}

/// Every digest, MAC and key derivation this host answers: a stable mix of the algorithm, key and data.
pub fn mix(alg: u32, key: &[u8], data: &[u8], out: &mut [u8]) {
    for (lane, chunk) in out.chunks_mut(8).enumerate() {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ lane as u64;
        for byte in alg
            .to_le_bytes()
            .iter()
            .chain(key)
            .chain(&[0xff])
            .chain(data)
        {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        chunk.copy_from_slice(&hash.to_le_bytes()[..chunk.len()]);
    }
}

fn out_len(number: u32) -> usize {
    match number {
        alg::MD5 => 16,
        alg::SHA1 | alg::HMAC_SHA1 => 20,
        alg::SHA384 | alg::HMAC_SHA384 => 48,
        alg::SHA512 | alg::HMAC_SHA512 => 64,
        _ => 32,
    }
}

pub struct Det;

impl HostCrypto for Det {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        CryptoOut::written(out_len(r.alg), |out| {
            mix(r.alg, r.key, r.data, out);
            Ok(())
        })
    }
    fn random(out: &mut [u8]) -> Result<(), u32> {
        let draw = DRAWS.get() + 1;
        DRAWS.set(draw);
        mix(0, &draw.to_le_bytes(), b"random", out);
        Ok(())
    }
    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        let mut out = [0; 32];
        mix(alg::HMAC_SHA256, key, &parts.concat(), &mut out);
        Ok(out)
    }
    fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(1)
    }
}

extern "C" fn now(_: Ctx<'_>) -> u64 {
    NOW_NS
}

const BASE: Host = host::<Det>();

/// The host table: `host::<Det>()` with the fixed clock.
pub static HOST: Host = Host::new(
    0,
    HostFns {
        now: Some(now),
        mono: Some(now),
        random: BASE.fns().random,
        crypto: BASE.fns().crypto,
        log: BASE.fns().log,
        log_level: BASE.fns().log_level,
        grow: BASE.fns().grow,
        deployment: BASE.fns().deployment,
        service: BASE.fns().service,
    },
);
