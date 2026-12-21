// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
// Derived from rust-postgres' postgres-protocol 0.6.12 (message/frontend.rs; MIT OR Apache-2.0,
// Copyright (c) 2016 Steven Fackler), cut to the messages this store sends.

//! PostgreSQL wire protocol v3 frontend message encoder.
//! Credential-bearing auth messages are built separately in `crate::credentials` using host crypto.

use std::error::Error;
use std::io;

use crate::secure::SecureVec;

use crate::pgtypes::{append, write_nullable, IsNull};

fn too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "value too large to transmit")
}

fn write_body<F, E>(buf: &mut SecureVec, f: F) -> Result<(), E>
where
    F: FnOnce(&mut SecureVec) -> Result<(), E>,
    E: From<io::Error>,
{
    let base = buf.len();
    append(buf, &0_i32.to_be_bytes())?;
    f(buf)?;
    let size = i32::try_from(buf.len() - base).map_err(|_| too_large())?;
    buf[base..base + 4].copy_from_slice(&size.to_be_bytes());
    Ok(())
}

fn empty(tag: u8, buf: &mut SecureVec) {
    buf.extend_from_slice(&[tag]);
    buf.extend_from_slice(&4_i32.to_be_bytes());
}

fn write_cstr(s: &[u8], buf: &mut SecureVec) -> io::Result<()> {
    if s.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "string contains embedded null",
        ));
    }
    append(buf, s)?;
    append(buf, &[0])?;
    Ok(())
}

fn write_counted<I, T, F, E>(items: I, mut serializer: F, buf: &mut SecureVec) -> Result<(), E>
where
    I: IntoIterator<Item = T>,
    F: FnMut(T, &mut SecureVec) -> Result<(), E>,
    E: From<io::Error>,
{
    let base = buf.len();
    append(buf, &0_u16.to_be_bytes())?;
    let mut count = 0usize;
    for item in items {
        serializer(item, buf)?;
        count += 1;
    }
    let count = u16::try_from(count).map_err(|_| too_large())?;
    buf[base..base + 2].copy_from_slice(&count.to_be_bytes());
    Ok(())
}

pub(crate) enum BindError {
    Conversion(Box<dyn Error + Sync + Send>),
    Serialization(io::Error),
}

impl From<Box<dyn Error + Sync + Send>> for BindError {
    fn from(e: Box<dyn Error + Sync + Send>) -> BindError {
        BindError::Conversion(e)
    }
}

impl From<io::Error> for BindError {
    fn from(e: io::Error) -> BindError {
        BindError::Serialization(e)
    }
}

pub(crate) fn bind<I, J, F, T, K>(
    portal: &str,
    statement: &str,
    formats: I,
    values: J,
    mut serializer: F,
    result_formats: K,
    buf: &mut SecureVec,
) -> Result<(), BindError>
where
    I: IntoIterator<Item = i16>,
    J: IntoIterator<Item = T>,
    F: FnMut(T, &mut SecureVec) -> Result<IsNull, Box<dyn Error + Sync + Send>>,
    K: IntoIterator<Item = i16>,
{
    append(buf, b"B")?;
    write_body(buf, |buf| {
        write_cstr(portal.as_bytes(), buf)?;
        write_cstr(statement.as_bytes(), buf)?;
        write_counted(
            formats,
            |f, buf| {
                append(buf, &f.to_be_bytes())?;
                Ok::<_, io::Error>(())
            },
            buf,
        )?;
        write_counted(
            values,
            |v, buf| write_nullable(|buf| serializer(v, buf), buf),
            buf,
        )?;
        write_counted(
            result_formats,
            |f, buf| {
                append(buf, &f.to_be_bytes())?;
                Ok::<_, io::Error>(())
            },
            buf,
        )?;
        Ok(())
    })
}

pub(crate) fn close(variant: u8, name: &str, buf: &mut SecureVec) -> io::Result<()> {
    append(buf, b"C")?;
    write_body(buf, |buf| {
        append(buf, &[variant])?;
        write_cstr(name.as_bytes(), buf)
    })
}

pub(crate) fn describe(variant: u8, name: &str, buf: &mut SecureVec) -> io::Result<()> {
    append(buf, b"D")?;
    write_body(buf, |buf| {
        append(buf, &[variant])?;
        write_cstr(name.as_bytes(), buf)
    })
}

pub(crate) fn execute(portal: &str, max_rows: i32, buf: &mut SecureVec) -> io::Result<()> {
    append(buf, b"E")?;
    write_body(buf, |buf| {
        write_cstr(portal.as_bytes(), buf)?;
        append(buf, &max_rows.to_be_bytes())?;
        Ok(())
    })
}

pub(crate) fn parse<I>(
    name: &str,
    query: &str,
    param_types: I,
    buf: &mut SecureVec,
) -> io::Result<()>
where
    I: IntoIterator<Item = u32>,
{
    append(buf, b"P")?;
    write_body(buf, |buf| {
        write_cstr(name.as_bytes(), buf)?;
        write_cstr(query.as_bytes(), buf)?;
        write_counted(
            param_types,
            |t, buf| {
                append(buf, &t.to_be_bytes())?;
                Ok::<_, io::Error>(())
            },
            buf,
        )
    })
}

pub(crate) fn query(query: &str, buf: &mut SecureVec) -> io::Result<()> {
    append(buf, b"Q")?;
    write_body(buf, |buf| write_cstr(query.as_bytes(), buf))
}

pub(crate) fn sasl_initial_response(
    mechanism: &str,
    data: &[u8],
    buf: &mut SecureVec,
) -> io::Result<()> {
    append(buf, b"p")?;
    write_body(buf, |buf| {
        write_cstr(mechanism.as_bytes(), buf)?;
        append(
            buf,
            &(i32::try_from(data.len()).map_err(|_| too_large())?).to_be_bytes(),
        )?;
        append(buf, data)?;
        Ok(())
    })
}

pub(crate) fn ssl_request(buf: &mut SecureVec) {
    buf.extend_from_slice(&8_i32.to_be_bytes());
    buf.extend_from_slice(&80_877_103_i32.to_be_bytes());
}

pub(crate) fn startup_message<'a, I>(parameters: I, buf: &mut SecureVec) -> io::Result<()>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    write_body(buf, |buf| {
        append(buf, &0x00_03_00_00_i32.to_be_bytes())?;
        for (key, value) in parameters {
            write_cstr(key.as_bytes(), buf)?;
            write_cstr(value.as_bytes(), buf)?;
        }
        append(buf, &[0])?;
        Ok(())
    })
}

pub(crate) fn sync(buf: &mut SecureVec) {
    empty(b'S', buf);
}
