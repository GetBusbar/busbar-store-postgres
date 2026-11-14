// SPDX-License-Identifier: Apache-2.0

use busbar_contract::yaml::ValueExt as _;

#[test]
fn former_store_module_names_are_converted_without_runtime_alias_admission() {
    install();
    let raw = "store: {module: busbar-store-postgres-plugin}\n";
    let out = busbar_migrations::config::normalize_authored(
        raw,
        &busbar_migrations::config::migrate_plugins::NoPlugins,
    )
    .expect("structural conversion");
    let doc: busbar_contract::yaml::Value = busbar_contract::yaml::from_str(&out.yaml).unwrap();
    assert_eq!(doc.at("store").at("module").as_str(), Some("postgres"));
}
