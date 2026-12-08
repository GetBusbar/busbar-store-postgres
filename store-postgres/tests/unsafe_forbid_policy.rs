//! Unsafe lock (LR-168, LR-187): no package of this repository may compile `unsafe` code.
//!
//! The workspace forbids `unsafe_code` for every target of every member (`[workspace.lints.rust]`),
//! every member inherits that table (`[lints] workspace = true`), and every crate root opens with
//! `#![forbid(unsafe_code)]` (a lib root also forbids it in its doctests).

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// The lines of the `[name]` table in a manifest, without comments or blank lines.
fn table<'a>(manifest: &'a str, name: &str) -> Vec<&'a str> {
    let header = format!("[{name}]");
    let mut lines = manifest.lines().map(str::trim);
    if !lines.any(|l| l == header) {
        return Vec::new();
    }
    lines
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn compact(line: &str) -> String {
    line.chars().filter(|c| !c.is_whitespace()).collect()
}

/// The workspace members named in the root manifest.
fn members(root_manifest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in root_manifest.lines().map(str::trim) {
        if line.starts_with("members") {
            inside = true;
        }
        if !inside {
            continue;
        }
        let code = line.split('#').next().unwrap_or("");
        for part in code.split('"').skip(1).step_by(2) {
            out.push(part.to_string());
        }
        if code.contains(']') {
            break;
        }
    }
    out
}

#[test]
fn the_workspace_forbids_unsafe_code() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let manifest = read(&format!("{root}/Cargo.toml"));
    let rust = table(&manifest, "workspace.lints.rust");
    assert!(
        rust.iter().any(|l| compact(l) == "unsafe_code=\"forbid\""),
        "Cargo.toml: [workspace.lints.rust] must set unsafe_code = \"forbid\" (found {rust:?})"
    );
    assert_members_inherit();
}

/// Every member inherits the workspace lints: without it the workspace level binds nothing.
fn assert_members_inherit() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let members = members(&read(&format!("{root}/Cargo.toml")));
    assert!(!members.is_empty(), "no workspace members found");
    for member in &members {
        let manifest = read(&format!("{root}/{member}/Cargo.toml"));
        let lints = table(&manifest, "lints");
        assert!(
            lints.iter().any(|l| compact(l) == "workspace=true"),
            "{member}/Cargo.toml: [lints] must set workspace = true"
        );
    }
}

#[test]
fn every_crate_root_opens_with_forbid_unsafe_code() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let members = members(&read(&format!("{root}/Cargo.toml")));
    let mut roots = 0;
    for member in &members {
        for (file, lib) in [("src/lib.rs", true), ("src/main.rs", false)] {
            let path = format!("{root}/{member}/{file}");
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            roots += 1;
            let attrs: Vec<&str> = text
                .lines()
                .map(str::trim)
                .filter(|l| l.starts_with("#!["))
                .collect();
            assert_eq!(
                attrs.first().copied(),
                Some("#![forbid(unsafe_code)]"),
                "{member}/{file}: the first crate attribute must be #![forbid(unsafe_code)]"
            );
            if lib {
                assert!(
                    attrs.contains(&"#![doc(test(attr(forbid(unsafe_code))))]"),
                    "{member}/{file}: a lib root must forbid unsafe_code in its doctests"
                );
            }
        }
    }
    assert!(roots >= members.len(), "a member has no crate root");
}
