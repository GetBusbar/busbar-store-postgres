// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CRYPTO SEAM (core #289, busbar-store-postgres#11): the store hashes, MACs and draws random
//! numbers only through the host (busbar-crypto, by way of busbar-plugin-abi). No crate this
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
            .any(|(from, to)| *from == "busbar-store-postgres" && *to == "busbar-plugin-abi"),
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
