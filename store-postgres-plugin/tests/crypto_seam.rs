// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces that the store only performs hashing, MACs, and RNG through the host crypto facade.
//! Checks the full `Cargo.lock` graph (including dev-dependencies), complementing `deny.toml`.

const SEAM: [(&str, &[&str]); 4] = [
    ("sha2", &[]),
    ("hmac", &[]),
    ("md-5", &["busbar-crypto-backend"]),
    ("rand", &["dimpl", "metrics-util"]),
];

// Direct deps banned on workspace crates even when already present transitively in Cargo.lock.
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
