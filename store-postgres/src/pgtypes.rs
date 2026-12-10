// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
// Derived from rust-postgres' postgres-types 0.2 and postgres-protocol 0.6 (MIT OR Apache-2.0,
// Copyright (c) 2016 Steven Fackler): the conversions this store binds and reads, and the
// built-in type table (postgres-types' type_gen.rs).

//! VALUE CONVERSIONS between Rust values and Postgres binary values: what a parameter writes
//! ([`ToSql`]) and what a column reads as ([`FromSql`]), each checked against the Postgres type the
//! server named for it. A sibling of the request-path `pgwire` module, outside its marker: the
//! owned conversions (`String`, `Vec<u8>`) serve the catalog checks and the 1.5.5 data step; the
//! request path binds and reads integers, booleans and borrowed bytes, which allocate nothing.
//!
//! The store's own copy, so it links no crypto crate of its own: the protocol crates it replaces
//! carried SCRAM, MD5 and an RNG, while the store authenticates through the host
//! (`credentials`).

use std::error::Error;
use std::fmt;
use std::io;

use crate::secure::{SecureString, SecureVec};

/// Append without discarding allocation failure at fallible encoding boundaries.
pub(crate) fn append(out: &mut SecureVec, bytes: &[u8]) -> io::Result<()> {
    out.extend(bytes)
        .map_err(|e| io::Error::other(e.to_string()))
}

/// A conversion's failure.
pub type BoxError = Box<dyn Error + Sync + Send>;

/// A Postgres type: its OID, and for a built-in type its name and (for an array) its element's
/// OID. A type the table does not name (an extension's, a domain) is known by its OID alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Type {
    oid: u32,
    name: Option<&'static str>,
    /// The element type's OID, for an array type; 0 otherwise.
    member: u32,
}

impl Type {
    pub const BOOL: Type = Type::simple(16, "bool");
    pub const BYTEA: Type = Type::simple(17, "bytea");
    pub const NAME: Type = Type::simple(19, "name");
    pub const INT8: Type = Type::simple(20, "int8");
    pub const INT2: Type = Type::simple(21, "int2");
    pub const INT4: Type = Type::simple(23, "int4");
    pub const TEXT: Type = Type::simple(25, "text");
    pub const UNKNOWN: Type = Type::simple(705, "unknown");
    pub const BPCHAR: Type = Type::simple(1042, "bpchar");
    pub const VARCHAR: Type = Type::simple(1043, "varchar");

    const fn simple(oid: u32, name: &'static str) -> Type {
        Type {
            oid,
            name: Some(name),
            member: 0,
        }
    }

    /// The type the server names by `oid`.
    #[must_use]
    pub fn from_oid(oid: u32) -> Type {
        match BUILTIN.binary_search_by_key(&oid, |&(oid, _, _)| oid) {
            Ok(i) => {
                let (oid, name, member) = BUILTIN[i];
                Type {
                    oid,
                    name: Some(name),
                    member,
                }
            }
            Err(_) => Type {
                oid,
                name: None,
                member: 0,
            },
        }
    }

    /// An array type's element type.
    fn member(&self) -> Option<Type> {
        (self.member != 0).then(|| Type::from_oid(self.member))
    }

    /// One of the text types a Rust string converts to and from.
    fn is_text(&self) -> bool {
        matches!(
            *self,
            Type::VARCHAR | Type::TEXT | Type::BPCHAR | Type::NAME | Type::UNKNOWN
        )
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name {
            Some(name) => f.write_str(name),
            None => write!(f, "{}", self.oid),
        }
    }
}

/// A value converted to a Postgres type that does not take it.
#[derive(Debug)]
struct WrongType {
    postgres: Type,
    rust: &'static str,
}

impl fmt::Display for WrongType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cannot convert between the Rust type `{}` and the Postgres type `{}`",
            self.rust, self.postgres,
        )
    }
}

impl Error for WrongType {}

/// A NULL read as a type that has no NULL.
#[derive(Debug)]
struct WasNull;

impl fmt::Display for WasNull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Postgres value was `NULL`")
    }
}

impl Error for WasNull {}

/// Whether a written value is NULL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsNull {
    Yes,
    No,
}

/// One value as a length word (`-1`: NULL) and its bytes.
pub(crate) fn write_nullable<F, E>(serializer: F, buf: &mut SecureVec) -> Result<(), E>
where
    F: FnOnce(&mut SecureVec) -> Result<IsNull, E>,
    E: From<io::Error>,
{
    let base = buf.len();
    append(buf, &0_i32.to_be_bytes())?;
    let size = match serializer(buf)? {
        IsNull::No => i32::try_from(buf.len() - base - 4).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "value too large to transmit")
        })?,
        IsNull::Yes => -1,
    };
    buf[base..base + 4].copy_from_slice(&size.to_be_bytes());
    Ok(())
}

/// A value a statement's parameter can be written from.
pub trait ToSql: fmt::Debug {
    /// Write the value's binary encoding as `ty` (which [`ToSql::accepts`]).
    fn to_sql(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError>
    where
        Self: Sized;

    /// Whether a parameter of type `ty` takes this value.
    fn accepts(ty: &Type) -> bool
    where
        Self: Sized;

    /// [`ToSql::to_sql`], refused when `ty` does not take the value.
    fn to_sql_checked(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError>;
}

fn checked<T: ToSql>(value: &T, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
    if !T::accepts(ty) {
        return Err(Box::new(WrongType {
            postgres: *ty,
            rust: std::any::type_name::<T>(),
        }));
    }
    value.to_sql(ty, out)
}

macro_rules! to_sql_checked {
    () => {
        fn to_sql_checked(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
            checked(self, ty, out)
        }
    };
}

impl<T: ToSql> ToSql for &T {
    fn to_sql(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        (*self).to_sql(ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        T::accepts(ty)
    }

    to_sql_checked!();
}

impl<T: ToSql> ToSql for Option<T> {
    fn to_sql(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        match self {
            Some(value) => value.to_sql(ty, out),
            None => Ok(IsNull::Yes),
        }
    }

    fn accepts(ty: &Type) -> bool {
        T::accepts(ty)
    }

    to_sql_checked!();
}

/// A one-dimensional array (lower bound 1) of `ty`'s element type.
impl<T: ToSql> ToSql for &[T] {
    fn to_sql(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        let Some(member) = ty.member() else {
            return Err(Box::new(WrongType {
                postgres: *ty,
                rust: std::any::type_name::<Self>(),
            }));
        };
        let len = i32::try_from(self.len()).map_err(|_| "value too large to transmit")?;
        append(out, &1_i32.to_be_bytes())?;
        let flags = out.len();
        append(out, &0_i32.to_be_bytes())?;
        append(out, &ty.member.to_be_bytes())?;
        append(out, &len.to_be_bytes())?;
        append(out, &1_i32.to_be_bytes())?;
        let mut has_nulls = false;
        for element in self.iter() {
            write_nullable(
                |out| {
                    let written = element.to_sql(&member, out)?;
                    has_nulls |= matches!(written, IsNull::Yes);
                    Ok::<_, BoxError>(written)
                },
                out,
            )?;
        }
        out[flags..flags + 4].copy_from_slice(&i32::from(has_nulls).to_be_bytes());
        Ok(IsNull::No)
    }

    fn accepts(ty: &Type) -> bool {
        ty.member().is_some_and(|member| T::accepts(&member))
    }

    to_sql_checked!();
}

impl<T: ToSql> ToSql for Vec<T> {
    fn to_sql(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        <&[T] as ToSql>::to_sql(&&**self, ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        <&[T] as ToSql>::accepts(ty)
    }

    to_sql_checked!();
}

impl ToSql for &[u8] {
    fn to_sql(&self, _: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        append(out, self)?;
        Ok(IsNull::No)
    }

    fn accepts(ty: &Type) -> bool {
        *ty == Type::BYTEA
    }

    to_sql_checked!();
}

impl ToSql for Vec<u8> {
    fn to_sql(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        <&[u8] as ToSql>::to_sql(&&**self, ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        <&[u8] as ToSql>::accepts(ty)
    }

    to_sql_checked!();
}

impl ToSql for SecureVec {
    fn to_sql(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        <&[u8] as ToSql>::to_sql(&self.as_slice(), ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        *ty == Type::BYTEA
    }

    to_sql_checked!();
}

impl ToSql for &str {
    fn to_sql(&self, _: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        append(out, self.as_bytes())?;
        Ok(IsNull::No)
    }

    fn accepts(ty: &Type) -> bool {
        ty.is_text()
    }

    to_sql_checked!();
}

impl ToSql for String {
    fn to_sql(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        <&str as ToSql>::to_sql(&&**self, ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        <&str as ToSql>::accepts(ty)
    }

    to_sql_checked!();
}

impl ToSql for SecureString {
    fn to_sql(&self, ty: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        <&str as ToSql>::to_sql(&self.as_str(), ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        <&str as ToSql>::accepts(ty)
    }

    to_sql_checked!();
}

impl ToSql for bool {
    fn to_sql(&self, _: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
        append(out, &[u8::from(*self)])?;
        Ok(IsNull::No)
    }

    fn accepts(ty: &Type) -> bool {
        *ty == Type::BOOL
    }

    to_sql_checked!();
}

macro_rules! integer_to_sql {
    ($t:ty, $expected:ident) => {
        impl ToSql for $t {
            fn to_sql(&self, _: &Type, out: &mut SecureVec) -> Result<IsNull, BoxError> {
                append(out, &self.to_be_bytes())?;
                Ok(IsNull::No)
            }

            fn accepts(ty: &Type) -> bool {
                *ty == Type::$expected
            }

            to_sql_checked!();
        }
    };
}

integer_to_sql!(i16, INT2);
integer_to_sql!(i32, INT4);
integer_to_sql!(i64, INT8);

/// A value a result column can be read as.
pub trait FromSql<'a>: Sized {
    /// Read a non-NULL value from its binary encoding.
    fn from_sql(raw: &'a [u8]) -> Result<Self, BoxError>;

    /// Read a NULL: refused unless the type has one ([`Option`]).
    fn from_sql_null() -> Result<Self, BoxError> {
        Err(Box::new(WasNull))
    }

    /// Read a value that may be NULL (`None`).
    fn from_sql_nullable(raw: Option<&'a [u8]>) -> Result<Self, BoxError> {
        match raw {
            Some(raw) => Self::from_sql(raw),
            None => Self::from_sql_null(),
        }
    }

    /// Whether a column of type `ty` can be read as this type.
    fn accepts(ty: &Type) -> bool;
}

impl<'a, T: FromSql<'a>> FromSql<'a> for Option<T> {
    fn from_sql(raw: &'a [u8]) -> Result<Self, BoxError> {
        T::from_sql(raw).map(Some)
    }

    fn from_sql_null() -> Result<Self, BoxError> {
        Ok(None)
    }

    fn accepts(ty: &Type) -> bool {
        T::accepts(ty)
    }
}

impl<'a> FromSql<'a> for &'a [u8] {
    fn from_sql(raw: &'a [u8]) -> Result<Self, BoxError> {
        Ok(raw)
    }

    fn accepts(ty: &Type) -> bool {
        *ty == Type::BYTEA
    }
}

impl<'a> FromSql<'a> for Vec<u8> {
    fn from_sql(raw: &'a [u8]) -> Result<Self, BoxError> {
        Ok(Vec::from(raw))
    }

    fn accepts(ty: &Type) -> bool {
        *ty == Type::BYTEA
    }
}

impl<'a> FromSql<'a> for &'a str {
    fn from_sql(raw: &'a [u8]) -> Result<Self, BoxError> {
        Ok(std::str::from_utf8(raw)?)
    }

    fn accepts(ty: &Type) -> bool {
        ty.is_text()
    }
}

impl<'a> FromSql<'a> for String {
    fn from_sql(raw: &'a [u8]) -> Result<Self, BoxError> {
        <&str as FromSql>::from_sql(raw).map(String::from)
    }

    fn accepts(ty: &Type) -> bool {
        ty.is_text()
    }
}

impl<'a> FromSql<'a> for bool {
    fn from_sql(raw: &'a [u8]) -> Result<Self, BoxError> {
        match raw {
            [b] => Ok(*b != 0),
            _ => Err("invalid buffer size".into()),
        }
    }

    fn accepts(ty: &Type) -> bool {
        *ty == Type::BOOL
    }
}

macro_rules! integer_from_sql {
    ($t:ty, $expected:ident) => {
        impl<'a> FromSql<'a> for $t {
            fn from_sql(raw: &'a [u8]) -> Result<Self, BoxError> {
                match raw.try_into() {
                    Ok(bytes) => Ok(<$t>::from_be_bytes(bytes)),
                    Err(_) => Err("invalid buffer size".into()),
                }
            }

            fn accepts(ty: &Type) -> bool {
                *ty == Type::$expected
            }
        }
    };
}

integer_from_sql!(i16, INT2);
integer_from_sql!(i32, INT4);
integer_from_sql!(i64, INT8);

/// The built-in types, by OID (ascending: [`Type::from_oid`] searches it): OID, name, and for an
/// array type its element's OID (0 otherwise).
const BUILTIN: [(u32, &str, u32); 185] = [
    (16, "bool", 0),
    (17, "bytea", 0),
    (18, "char", 0),
    (19, "name", 0),
    (20, "int8", 0),
    (21, "int2", 0),
    (22, "int2vector", 21),
    (23, "int4", 0),
    (24, "regproc", 0),
    (25, "text", 0),
    (26, "oid", 0),
    (27, "tid", 0),
    (28, "xid", 0),
    (29, "cid", 0),
    (30, "oidvector", 26),
    (32, "pg_ddl_command", 0),
    (114, "json", 0),
    (142, "xml", 0),
    (143, "_xml", 142),
    (194, "pg_node_tree", 0),
    (199, "_json", 114),
    (269, "table_am_handler", 0),
    (271, "_xid8", 5069),
    (325, "index_am_handler", 0),
    (600, "point", 0),
    (601, "lseg", 0),
    (602, "path", 0),
    (603, "box", 0),
    (604, "polygon", 0),
    (628, "line", 0),
    (629, "_line", 628),
    (650, "cidr", 0),
    (651, "_cidr", 650),
    (700, "float4", 0),
    (701, "float8", 0),
    (705, "unknown", 0),
    (718, "circle", 0),
    (719, "_circle", 718),
    (774, "macaddr8", 0),
    (775, "_macaddr8", 774),
    (790, "money", 0),
    (791, "_money", 790),
    (829, "macaddr", 0),
    (869, "inet", 0),
    (1000, "_bool", 16),
    (1001, "_bytea", 17),
    (1002, "_char", 18),
    (1003, "_name", 19),
    (1005, "_int2", 21),
    (1006, "_int2vector", 22),
    (1007, "_int4", 23),
    (1008, "_regproc", 24),
    (1009, "_text", 25),
    (1010, "_tid", 27),
    (1011, "_xid", 28),
    (1012, "_cid", 29),
    (1013, "_oidvector", 30),
    (1014, "_bpchar", 1042),
    (1015, "_varchar", 1043),
    (1016, "_int8", 20),
    (1017, "_point", 600),
    (1018, "_lseg", 601),
    (1019, "_path", 602),
    (1020, "_box", 603),
    (1021, "_float4", 700),
    (1022, "_float8", 701),
    (1027, "_polygon", 604),
    (1028, "_oid", 26),
    (1033, "aclitem", 0),
    (1034, "_aclitem", 1033),
    (1040, "_macaddr", 829),
    (1041, "_inet", 869),
    (1042, "bpchar", 0),
    (1043, "varchar", 0),
    (1082, "date", 0),
    (1083, "time", 0),
    (1114, "timestamp", 0),
    (1115, "_timestamp", 1114),
    (1182, "_date", 1082),
    (1183, "_time", 1083),
    (1184, "timestamptz", 0),
    (1185, "_timestamptz", 1184),
    (1186, "interval", 0),
    (1187, "_interval", 1186),
    (1231, "_numeric", 1700),
    (1263, "_cstring", 2275),
    (1266, "timetz", 0),
    (1270, "_timetz", 1266),
    (1560, "bit", 0),
    (1561, "_bit", 1560),
    (1562, "varbit", 0),
    (1563, "_varbit", 1562),
    (1700, "numeric", 0),
    (1790, "refcursor", 0),
    (2201, "_refcursor", 1790),
    (2202, "regprocedure", 0),
    (2203, "regoper", 0),
    (2204, "regoperator", 0),
    (2205, "regclass", 0),
    (2206, "regtype", 0),
    (2207, "_regprocedure", 2202),
    (2208, "_regoper", 2203),
    (2209, "_regoperator", 2204),
    (2210, "_regclass", 2205),
    (2211, "_regtype", 2206),
    (2249, "record", 0),
    (2275, "cstring", 0),
    (2276, "any", 0),
    (2277, "anyarray", 0),
    (2278, "void", 0),
    (2279, "trigger", 0),
    (2280, "language_handler", 0),
    (2281, "internal", 0),
    (2283, "anyelement", 0),
    (2287, "_record", 0),
    (2776, "anynonarray", 0),
    (2949, "_txid_snapshot", 2970),
    (2950, "uuid", 0),
    (2951, "_uuid", 2950),
    (2970, "txid_snapshot", 0),
    (3115, "fdw_handler", 0),
    (3220, "pg_lsn", 0),
    (3221, "_pg_lsn", 3220),
    (3310, "tsm_handler", 0),
    (3361, "pg_ndistinct", 0),
    (3402, "pg_dependencies", 0),
    (3500, "anyenum", 0),
    (3614, "tsvector", 0),
    (3615, "tsquery", 0),
    (3642, "gtsvector", 0),
    (3643, "_tsvector", 3614),
    (3644, "_gtsvector", 3642),
    (3645, "_tsquery", 3615),
    (3734, "regconfig", 0),
    (3735, "_regconfig", 3734),
    (3769, "regdictionary", 0),
    (3770, "_regdictionary", 3769),
    (3802, "jsonb", 0),
    (3807, "_jsonb", 3802),
    (3831, "anyrange", 0),
    (3838, "event_trigger", 0),
    (3904, "int4range", 0),
    (3905, "_int4range", 3904),
    (3906, "numrange", 0),
    (3907, "_numrange", 3906),
    (3908, "tsrange", 0),
    (3909, "_tsrange", 3908),
    (3910, "tstzrange", 0),
    (3911, "_tstzrange", 3910),
    (3912, "daterange", 0),
    (3913, "_daterange", 3912),
    (3926, "int8range", 0),
    (3927, "_int8range", 3926),
    (4072, "jsonpath", 0),
    (4073, "_jsonpath", 4072),
    (4089, "regnamespace", 0),
    (4090, "_regnamespace", 4089),
    (4096, "regrole", 0),
    (4097, "_regrole", 4096),
    (4191, "regcollation", 0),
    (4192, "_regcollation", 4191),
    (4451, "int4multirange", 0),
    (4532, "nummultirange", 0),
    (4533, "tsmultirange", 0),
    (4534, "tstzmultirange", 0),
    (4535, "datemultirange", 0),
    (4536, "int8multirange", 0),
    (4537, "anymultirange", 0),
    (4538, "anycompatiblemultirange", 0),
    (4600, "pg_brin_bloom_summary", 0),
    (4601, "pg_brin_minmax_multi_summary", 0),
    (5017, "pg_mcv_list", 0),
    (5038, "pg_snapshot", 0),
    (5039, "_pg_snapshot", 5038),
    (5069, "xid8", 0),
    (5077, "anycompatible", 0),
    (5078, "anycompatiblearray", 0),
    (5079, "anycompatiblenonarray", 0),
    (5080, "anycompatiblerange", 0),
    (6150, "_int4multirange", 4451),
    (6151, "_nummultirange", 4532),
    (6152, "_tsmultirange", 4533),
    (6153, "_tstzmultirange", 4534),
    (6155, "_datemultirange", 4535),
    (6157, "_int8multirange", 4536),
];

#[cfg(test)]
#[path = "tests/pgtypes.rs"]
mod tests;
