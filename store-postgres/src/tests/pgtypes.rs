// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Value conversions and the built-in type table (`pgtypes.rs`): the encodings and refusals the
//! store's parameters and columns had under postgres-types.

use super::*;

#[test]
fn the_builtin_table_is_ascending_and_names_the_named_types() {
    assert!(BUILTIN.windows(2).all(|w| w[0].0 < w[1].0));
    for ty in [
        Type::BOOL,
        Type::BYTEA,
        Type::NAME,
        Type::INT8,
        Type::INT2,
        Type::INT4,
        Type::TEXT,
        Type::UNKNOWN,
        Type::BPCHAR,
        Type::VARCHAR,
    ] {
        assert_eq!(Type::from_oid(ty.oid), ty);
    }
    let bytea_array = Type::from_oid(1001);
    assert_eq!(bytea_array.to_string(), "_bytea");
    assert_eq!(bytea_array.member(), Some(Type::BYTEA));
    assert_eq!(Type::from_oid(16_385).to_string(), "16385");
}

#[test]
fn parameters_encode_as_binary_values_of_their_type() {
    let mut out = SecureVec::new();
    assert!(matches!(
        7_i64.to_sql_checked(&Type::INT8, &mut out),
        Ok(IsNull::No)
    ));
    assert!(matches!(
        true.to_sql_checked(&Type::BOOL, &mut out),
        Ok(IsNull::No)
    ));
    assert!(matches!(
        (&b"ab"[..]).to_sql_checked(&Type::BYTEA, &mut out),
        Ok(IsNull::No)
    ));
    assert!(matches!(
        "cd".to_sql_checked(&Type::TEXT, &mut out),
        Ok(IsNull::No)
    ));
    assert!(matches!(
        None::<i64>.to_sql_checked(&Type::INT8, &mut out),
        Ok(IsNull::Yes)
    ));
    assert_eq!(&out[..], b"\0\0\0\0\0\0\0\x07\x01abcd");
}

#[test]
fn a_bytea_array_parameter_is_one_dimension_of_bytea_elements() {
    let mut out = SecureVec::new();
    let values: Vec<Vec<u8>> = vec![b"x".to_vec(), Vec::new()];
    assert!(matches!(
        values.to_sql_checked(&Type::from_oid(1001), &mut out),
        Ok(IsNull::No)
    ));
    let mut expected = Vec::new();
    expected.extend_from_slice(&1_i32.to_be_bytes()); // dimensions
    expected.extend_from_slice(&0_i32.to_be_bytes()); // no NULL element
    expected.extend_from_slice(&17_u32.to_be_bytes()); // element type: bytea
    expected.extend_from_slice(&2_i32.to_be_bytes()); // length
    expected.extend_from_slice(&1_i32.to_be_bytes()); // lower bound
    expected.extend_from_slice(&1_i32.to_be_bytes());
    expected.push(b'x');
    expected.extend_from_slice(&0_i32.to_be_bytes());
    assert_eq!(&out[..], &expected[..]);
}

#[test]
fn a_parameter_of_the_wrong_type_is_refused_by_name() {
    let mut out = SecureVec::new();
    let e = match 7_i64.to_sql_checked(&Type::TEXT, &mut out) {
        Err(e) => e.to_string(),
        Ok(_) => panic!("an int8 value is not text"),
    };
    assert_eq!(
        e,
        "cannot convert between the Rust type `i64` and the Postgres type `text`"
    );
    assert!(out.is_empty());
}

#[test]
fn columns_read_as_their_type_and_null_only_as_an_option() {
    assert!(<i64 as FromSql>::accepts(&Type::INT8));
    assert!(!<i64 as FromSql>::accepts(&Type::INT4));
    assert!(<&str as FromSql>::accepts(&Type::VARCHAR));
    assert!(<String as FromSql>::accepts(&Type::NAME));
    assert!(!<&str as FromSql>::accepts(&Type::BYTEA));
    assert!(<Option<Vec<u8>> as FromSql>::accepts(&Type::BYTEA));

    assert_eq!(
        i64::from_sql_nullable(Some(&7_i64.to_be_bytes())).unwrap(),
        7
    );
    assert_eq!(i16::from_sql_nullable(Some(&[0, 3])).unwrap(), 3);
    assert!(bool::from_sql_nullable(Some(&[1])).unwrap());
    assert_eq!(<&str>::from_sql_nullable(Some(b"ab")).unwrap(), "ab");
    assert_eq!(
        Option::<i64>::from_sql_nullable(None).unwrap(),
        None,
        "NULL reads as None"
    );
    assert_eq!(
        i64::from_sql_nullable(None).unwrap_err().to_string(),
        "a Postgres value was `NULL`"
    );
    assert_eq!(
        i32::from_sql_nullable(Some(&[0; 3]))
            .unwrap_err()
            .to_string(),
        "invalid buffer size"
    );
    assert!(<&str>::from_sql_nullable(Some(&[0xff])).is_err());
}

#[test]
fn nullable_and_empty_bytea_arrays_and_scalar_roundtrips() {
    let bytea_array = Type::from_oid(1001);
    let mut out = SecureVec::new();
    let values: [Option<Vec<u8>>; 2] = [Some(b"x".to_vec()), None];
    assert!(matches!(
        (&values[..]).to_sql_checked(&bytea_array, &mut out),
        Ok(IsNull::No)
    ));
    let mut expected = Vec::new();
    expected.extend_from_slice(&1_i32.to_be_bytes());
    expected.extend_from_slice(&1_i32.to_be_bytes()); // has_nulls = 1
    expected.extend_from_slice(&17_u32.to_be_bytes());
    expected.extend_from_slice(&2_i32.to_be_bytes());
    expected.extend_from_slice(&1_i32.to_be_bytes());
    expected.extend_from_slice(&1_i32.to_be_bytes());
    expected.push(b'x');
    expected.extend_from_slice(&(-1_i32).to_be_bytes());
    assert_eq!(&out[..], &expected[..]);

    let mut empty_out = SecureVec::new();
    let empty: [Vec<u8>; 0] = [];
    assert!(matches!(
        (&empty[..]).to_sql_checked(&bytea_array, &mut empty_out),
        Ok(IsNull::No)
    ));
    let mut empty_expected = Vec::new();
    empty_expected.extend_from_slice(&1_i32.to_be_bytes());
    empty_expected.extend_from_slice(&0_i32.to_be_bytes());
    empty_expected.extend_from_slice(&17_u32.to_be_bytes());
    empty_expected.extend_from_slice(&0_i32.to_be_bytes());
    empty_expected.extend_from_slice(&1_i32.to_be_bytes());
    assert_eq!(&empty_out[..], &empty_expected[..]);

    let wrong_elems = [1_i32];
    assert!((&wrong_elems[..])
        .to_sql_checked(&bytea_array, &mut SecureVec::new())
        .is_err());
    let bytea_elems = [b"x".to_vec()];
    assert!((&bytea_elems[..])
        .to_sql_checked(&Type::BYTEA, &mut SecureVec::new())
        .is_err());
    assert!((&bytea_elems[..])
        .to_sql(&Type::BYTEA, &mut SecureVec::new())
        .is_err());

    assert!(!bool::from_sql_nullable(Some(&[0])).unwrap());
    for bad in [&[][..], &[0, 1][..]] {
        assert_eq!(
            bool::from_sql_nullable(Some(bad)).unwrap_err().to_string(),
            "invalid buffer size"
        );
    }
    assert_eq!(
        i16::from_sql_nullable(Some(&[0])).unwrap_err().to_string(),
        "invalid buffer size"
    );
    assert_eq!(
        i64::from_sql_nullable(Some(&[0; 7]))
            .unwrap_err()
            .to_string(),
        "invalid buffer size"
    );

    let mut int_buf = SecureVec::new();
    42_i32.to_sql_checked(&Type::INT4, &mut int_buf).unwrap();
    assert_eq!(i32::from_sql_nullable(Some(&int_buf)).unwrap(), 42);

    let mut bytes_buf = SecureVec::new();
    (&b"hi"[..])
        .to_sql_checked(&Type::BYTEA, &mut bytes_buf)
        .unwrap();
    assert_eq!(<&[u8]>::from_sql_nullable(Some(&bytes_buf)).unwrap(), b"hi");
    assert_eq!(
        Vec::<u8>::from_sql_nullable(Some(&bytes_buf)).unwrap(),
        b"hi"
    );

    let mut secure_buf = SecureVec::new();
    SecureVec::from(&b"sec"[..])
        .to_sql_checked(&Type::BYTEA, &mut secure_buf)
        .unwrap();
    assert_eq!(
        <&[u8]>::from_sql_nullable(Some(&secure_buf)).unwrap(),
        b"sec"
    );

    let mut text_buf = SecureVec::new();
    String::from("hello")
        .to_sql_checked(&Type::TEXT, &mut text_buf)
        .unwrap();
    assert_eq!(String::from_sql_nullable(Some(&text_buf)).unwrap(), "hello");
}
