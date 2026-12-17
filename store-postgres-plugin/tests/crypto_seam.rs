// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CRYPTO SEAM (core #289, busbar-store-postgres#11): the store hashes, MACs and draws random
//! numbers only through the host (busbar-crypto, by way of busbar-plugin-sdk). No crate this
//! repository resolves takes a hash, MAC or RNG crate of its own: SHA-2 and HMAC have no dependent
//! at all, and MD5 and `rand` are reached only from busbar-crypto's own backend (the Q9a legacy
//! MD5 exception, and the DTLS stack's RNG) or core's metrics. `deny.toml` bans the same set over
//! the shipped graph; this test reads the whole lock, test-only crates included.

/// Each crate the seam keeps out, and the only crates that may depend on it.
const SEAM: [(&str, &[&str]); 4] = [
    ("sha2", &[]),
    ("hmac", &[]),
    ("md-5", &["busbar-crypto-backend"]),
    ("rand", &["dimpl", "metrics-util"]),
];

/// Hash, MAC, RNG and crypto crates no crate of this workspace may depend on directly, whatever else reaches
/// them: a store that drew its own random numbers or took its own digest would pass [`SEAM`] by naming a crate
/// it does not list (`getrandom` is already in the lock, so adding it would add only the store's edge).
const DIRECT: [&str; 13] = [
    "getrandom",
    "rand",
    "rand_core",
    "md5",
    "md-5",
    "sha1",
    "sha-1",
    "sha2",
    "sha3",
    "hmac",
    "blake3",
    "ring",
    "aws-lc-rs",
];

/// Every (dependent, dependency) edge of a Cargo.lock, by crate name.
fn edges(lock: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut package = "";
    let mut in_dependencies = false;
    for line in lock.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            package = "";
            in_dependencies = false;
        } else if let Some(name) = line.strip_prefix("name = ") {
            package = name.trim_matches('"');
        } else if line == "dependencies = [" {
            in_dependencies = true;
        } else if in_dependencies && line == "]" {
            in_dependencies = false;
        } else if in_dependencies {
            // `"name"`, `"name version"` or `"name version (source)"`.
            let entry = line.trim_end_matches(',').trim_matches('"');
            let name = entry.split(' ').next().unwrap_or(entry);
            out.push((package, name));
        }
    }
    out
}

#[test]
fn the_store_links_no_hash_mac_or_rng_outside_the_crypto_facade() {
    let lock = include_str!("../../Cargo.lock");
    let edges = edges(lock);
    assert!(
        edges
            .iter()
            .any(|(from, to)| *from == "busbar-store-postgres" && *to == "busbar-plugin-sdk"),
        "the lock reads as a lock (the store's own edge to the SDK is found)"
    );
    let outside: Vec<String> = edges
        .iter()
        .filter(|(from, to)| {
            SEAM.iter()
                .any(|(banned, allowed)| to == banned && !allowed.contains(from))
        })
        .map(|(from, to)| format!("{from} -> {to}"))
        .collect();
    assert!(
        outside.is_empty(),
        "crypto crates linked outside the busbar-crypto facade: {outside:?}"
    );
}

#[test]
fn no_crate_of_this_workspace_takes_a_hash_mac_or_rng_crate_directly() {
    let lock = include_str!("../../Cargo.lock");
    let edges = edges(lock);
    assert!(
        edges
            .iter()
            .any(|(from, to)| *from == "busbar-store-postgres-plugin"
                && *to == "busbar-store-postgres"),
        "the lock reads as a lock (the plugin's own edge to the store is found)"
    );
    let direct: Vec<String> = edges
        .iter()
        .filter(|(from, to)| from.starts_with("busbar-store-postgres") && DIRECT.contains(to))
        .map(|(from, to)| format!("{from} -> {to}"))
        .collect();
    assert!(
        direct.is_empty(),
        "a workspace crate takes a crypto crate of its own instead of the host's: {direct:?}"
    );
}
