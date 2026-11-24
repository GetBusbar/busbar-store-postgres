// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[test]
fn settings_schema_matches_lifecycle_shapes() {
    let schema: serde_json::Value =
        serde_json::from_slice(include_bytes!("settings.schema.json")).expect("schema JSON");
    let validator = jsonschema::validator_for(&schema).expect("valid settings schema");
    let cases: &[(&str, bool)] = &[
        (r#"{"url":"postgres://schema_user@localhost/busbar"}"#, true),
        (
            r#"{"url":"host=localhost user=schema_user dbname=busbar"}"#,
            true,
        ),
        (r#"{}"#, false),
        (r#"null"#, false),
        (r#"[]"#, false),
        (r#"{"url":null}"#, false),
        (r#"{"url":1}"#, false),
        (r#"{"url":" "}"#, false),
        (
            r#"{"url":"postgres://schema_user@localhost/busbar","unknown":0}"#,
            true,
        ),
    ];
    for &(text, accepted) in cases {
        let value: serde_json::Value = serde_json::from_str(text).expect("case JSON");
        assert_eq!(validator.is_valid(&value), accepted, "schema: {text}");
        assert_eq!(
            crate::settings::parse(text.as_bytes()).is_ok(),
            accepted,
            "lifecycle: {text}"
        );
    }
    assert!(crate::settings::parse(b"").is_err());
    // The schema describes the settings shape; the lifecycle also judges libpq semantics.
    for settings in [
        &br#"{"url":"postgres://localhost/busbar"}"#[..],
        &br#"{"url":"host=localhost dbname=busbar"}"#[..],
        &br#"{"url":"postgres://schema_user@localhost/busbar?sslmode=bogus"}"#[..],
        &br#"{"url":"not a connection string"}"#[..],
    ] {
        assert!(crate::settings::parse(settings).is_err());
    }
}

#[test]
fn settings_schema_marks_the_url_write_only_without_a_default() {
    let schema: serde_json::Value =
        serde_json::from_slice(include_bytes!("settings.schema.json")).unwrap();
    let field = &schema["properties"]["url"];
    assert_eq!(field["writeOnly"], true);
    assert!(field.get("default").is_none());
}

#[test]
fn escaped_url_scalars_round_trip_through_canonical_settings() {
    let bag = br#"{"extra":0,"u\u0072l":"host=db user=u password='A\u00e9\ud83d\ude03\u002fZ'"}"#;
    let parsed = crate::settings::parse(bag).unwrap();
    let canonical = parsed.canonical.unwrap();
    let expected = "{\"url\":\"host=db user=u password='Aé😃/Z'\"}";
    assert_eq!(canonical.as_slice(), expected.as_bytes());
    for invalid in [
        br#"{"url":"host=db user=u password='\udc00'"}"#.as_slice(),
        br#"{"url":"host=db user=u password='\ud83d\u0041'"}"#,
    ] {
        let err = crate::settings::parse(invalid).err().unwrap();
        assert_eq!(
            err,
            "invalid postgres plugin config: settings: the bag is not valid JSON"
        );
    }
}
