// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies the engine pin, and that no `deny.toml` range rejects a version the workspace requires.

// The fleet contract: a plugin follows this engine tag, and CI resolves it to one commit per pipeline.
const ENGINE_TAG: &str = "engine-green";

fn read(rel: &str) -> String {
    let path = format!("{}/../{rel}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn is_commit(text: &str) -> bool {
    text.len() == 40 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

// CI may render the resolved commit over the tag name; no other name is a pin.
fn is_pin(name: &str) -> bool {
    name == ENGINE_TAG || is_commit(name)
}

fn quoted<'a>(row: &'a str, key: &str) -> Option<&'a str> {
    let at = row.find(&format!("{key} = \""))?;
    row[at..].split('"').nth(1)
}

#[test]
fn the_engine_pin_is_the_green_tag_and_the_lock_holds_its_commit() {
    let reference = read(".busbar-ref");
    assert!(is_pin(reference.trim()), ".busbar-ref names {reference:?}");

    let manifest = read("Cargo.toml");
    let row = manifest
        .lines()
        .find(|l| l.starts_with("busbar-plugin-sdk = "))
        .expect("the busbar-plugin-sdk row");
    let named = quoted(row, "tag").or_else(|| quoted(row, "rev"));
    assert!(named.is_some_and(is_pin), "Cargo.toml: {row}");

    let lock = read("Cargo.lock");
    let mut engine_crates = 0;
    for source in lock
        .lines()
        .filter(|l| l.starts_with("source = ") && l.contains("/GetBusbar/busbar.git?"))
    {
        let commit = source.trim_end_matches('"').rsplit('#').next();
        assert!(commit.is_some_and(is_commit), "Cargo.lock: {source}");
        engine_crates += 1;
    }
    assert!(engine_crates > 0, "no engine crate in Cargo.lock");
}

#[test]
fn the_docs_describe_the_engine_pin_as_the_tag_it_is() {
    let tag = format!("`{ENGINE_TAG}`");
    let manifest = read("Cargo.toml");
    let (header, _) = manifest
        .split_once("\n[workspace]\n")
        .expect("the workspace table");
    assert!(header.contains(&tag), "the Cargo.toml header omits {tag}");
    assert!(
        !header.contains("by git rev"),
        "the Cargo.toml header claims a rev pin"
    );
    let guide = read("CONTRIBUTING.md");
    assert!(guide.contains(&tag), "CONTRIBUTING.md omits {tag}");
    assert!(
        !guide.contains("the commit in `.busbar-ref`"),
        "CONTRIBUTING.md claims `.busbar-ref` holds a commit"
    );
}

type Version = (u64, u64, u64);

fn version(text: &str) -> Version {
    let mut parts = text
        .trim()
        .split(['.', '-', '+'])
        .map(|p| p.parse::<u64>().unwrap_or(0));
    let mut next = || parts.next().unwrap_or(0);
    (next(), next(), next())
}

fn within(range: &str, at: Version) -> bool {
    range.split(',').map(str::trim).all(|bound| {
        if let Some(v) = bound.strip_prefix(">=") {
            at >= version(v)
        } else if let Some(v) = bound.strip_prefix('<') {
            at < version(v)
        } else {
            panic!("unsupported bound `{bound}` in deny.toml")
        }
    })
}

// A `name = "=x.y.z"` or `name = { version = "=x.y.z", .. }` row.
fn exact_pin(row: &str) -> Option<(&str, Version)> {
    let (name, spec) = row.split_once('=')?;
    let (_, exact) = spec.split_once("\"=")?;
    let exact = exact.split('"').next()?;
    Some((name.trim().trim_matches('"'), version(exact)))
}

#[test]
fn no_ban_rejects_a_version_the_workspace_pins_exactly() {
    let manifest = read("Cargo.toml");
    let (_, table) = manifest
        .split_once("\n[workspace.dependencies]\n")
        .expect("the workspace dependency table");
    let pins: Vec<(&str, Version)> = table
        .lines()
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.starts_with('#'))
        .filter_map(exact_pin)
        .collect();

    let deny = read("deny.toml");
    let mut judged = 0;
    let mut rejected = Vec::new();
    for spec in deny.lines().filter_map(|l| quoted(l, "crate")) {
        let Some((name, range)) = spec.split_once(':') else {
            continue;
        };
        for (_, at) in pins.iter().filter(|(pin, _)| *pin == name) {
            judged += 1;
            if within(range, *at) {
                rejected.push(format!("`{spec}` rejects the pinned {name} {at:?}"));
            }
        }
    }
    assert!(judged > 0, "no ban names an exactly pinned crate");
    assert!(rejected.is_empty(), "deny.toml: {rejected:?}");
}
