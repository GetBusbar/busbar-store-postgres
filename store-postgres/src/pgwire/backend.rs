// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
// Derived from rust-postgres' postgres-protocol 0.6.12 (message/backend.rs; MIT OR Apache-2.0,
// Copyright (c) 2016 Steven Fackler), cut to the messages this store reads.

//! Backend (server to client) message parsing. Every slice a parsed message hands out stays inside
//! the one `Bytes` frame it came in, so the receive buffer's owner (which wipes on drop) is the only
//! owner of what the server sent.
//!
//! This module is the store's own copy of the protocol codec: the store authenticates through the
//! host's crypto (`credentials`), so it links no hash, MAC or RNG crate of its own.

use std::io;
use std::ops::Range;

use bytes::Bytes;
use fallible_iterator::FallibleIterator;

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what)
}

fn eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")
}

/// The first `N` bytes of `buf`, which moves past them.
fn take<const N: usize>(buf: &mut &[u8]) -> io::Result<[u8; N]> {
    let Some((head, rest)) = buf.split_first_chunk::<N>() else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "failed to fill whole buffer",
        ));
    };
    *buf = rest;
    Ok(*head)
}

/// Where the NUL that ends the string at the front of `buf` is.
fn find_null(buf: &[u8]) -> io::Result<usize> {
    buf.iter().position(|b| *b == 0).ok_or_else(eof)
}

fn get_str(buf: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// A backend message. The ones whose contents the store never reads are parsed (and so checked)
/// and kept as their kind alone.
pub(crate) enum Message {
    AuthenticationCleartextPassword,
    AuthenticationGss,
    AuthenticationKerberosV5,
    AuthenticationMd5Password(AuthenticationMd5PasswordBody),
    AuthenticationOk,
    AuthenticationScmCredential,
    AuthenticationSspi,
    AuthenticationGssContinue,
    AuthenticationSasl(AuthenticationSaslBody),
    AuthenticationSaslContinue(AuthenticationSaslData),
    AuthenticationSaslFinal(AuthenticationSaslData),
    BackendKeyData,
    BindComplete,
    CloseComplete,
    CommandComplete(CommandCompleteBody),
    CopyData,
    CopyDone,
    CopyInResponse,
    CopyOutResponse,
    DataRow(DataRowBody),
    EmptyQueryResponse,
    ErrorResponse(ErrorResponseBody),
    NoData,
    NoticeResponse,
    NotificationResponse,
    ParameterDescription(ParameterDescriptionBody),
    ParameterStatus,
    ParseComplete,
    PortalSuspended,
    ReadyForQuery(ReadyForQueryBody),
    RowDescription(RowDescriptionBody),
}

/// A frame's body as it is read: the frame, and how far into it the reader is.
struct Buffer {
    bytes: Bytes,
    idx: usize,
}

impl Buffer {
    fn slice(&self) -> &[u8] {
        &self.bytes[self.idx..]
    }

    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut rest = self.slice();
        let head = take::<N>(&mut rest)?;
        self.idx += N;
        Ok(head)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        self.take::<1>().map(|[b]| b)
    }

    fn read_u16(&mut self) -> io::Result<u16> {
        self.take().map(u16::from_be_bytes)
    }

    fn read_i32(&mut self) -> io::Result<i32> {
        self.take().map(i32::from_be_bytes)
    }

    /// Check and skip a NUL-terminated string.
    fn skip_cstr(&mut self) -> io::Result<()> {
        self.idx += find_null(self.slice())? + 1;
        Ok(())
    }

    fn read_cstr(&mut self) -> io::Result<Bytes> {
        let start = self.idx;
        let end = start + find_null(self.slice())?;
        self.idx = end + 1;
        Ok(self.bytes.slice(start..end))
    }

    fn read_all(&mut self) -> Bytes {
        let rest = self.bytes.slice(self.idx..);
        self.idx = self.bytes.len();
        rest
    }

    fn skip_all(&mut self) {
        self.idx = self.bytes.len();
    }
}

impl Message {
    /// The first whole message at the front of `buf`, split off it; `None` while `buf` holds less.
    #[cfg(test)]
    pub(crate) fn parse(buf: &mut bytes::BytesMut) -> io::Result<Option<Message>> {
        let Some(header) = buf.get(1..5) else {
            return Ok(None);
        };
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if len < 4 {
            return Err(invalid("invalid message length: parsing u32"));
        }
        let total = len as usize + 1;
        if buf.len() < total {
            return Ok(None);
        }
        Self::parse_owned(buf.split_to(total).freeze()).map(Some)
    }

    /// Parse exactly one complete frame (tag, length word, body), keeping the caller's byte owner:
    /// every slice of the parsed message is a slice of `bytes`. A short or overlong frame is refused.
    pub(crate) fn parse_owned(bytes: Bytes) -> io::Result<Message> {
        let Some(&[tag, a, b, c, d]) = bytes.first_chunk::<5>() else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete message header",
            ));
        };
        let len = u32::from_be_bytes([a, b, c, d]);
        if len < 4 {
            return Err(invalid("invalid message length: parsing u32"));
        }
        let total = usize::try_from(len)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| invalid("message length exceeds address space"))?;
        if bytes.len() != total {
            return Err(io::Error::new(
                if bytes.len() < total {
                    io::ErrorKind::UnexpectedEof
                } else {
                    io::ErrorKind::InvalidInput
                },
                "expected exactly one complete message frame",
            ));
        }
        let mut buf = Buffer { bytes, idx: 5 };

        let message = match tag {
            b'1' => Message::ParseComplete,
            b'2' => Message::BindComplete,
            b'3' => Message::CloseComplete,
            b'A' => {
                buf.read_i32()?;
                buf.skip_cstr()?;
                buf.skip_cstr()?;
                Message::NotificationResponse
            }
            b'c' => Message::CopyDone,
            b'C' => Message::CommandComplete(CommandCompleteBody {
                tag: buf.read_cstr()?,
            }),
            b'd' => {
                buf.skip_all();
                Message::CopyData
            }
            b'D' => {
                let len = buf.read_u16()?;
                Message::DataRow(DataRowBody {
                    storage: buf.read_all(),
                    len,
                })
            }
            b'E' => Message::ErrorResponse(ErrorResponseBody {
                storage: buf.read_all(),
            }),
            b'G' | b'H' => {
                buf.read_u8()?;
                buf.read_u16()?;
                buf.skip_all();
                if tag == b'G' {
                    Message::CopyInResponse
                } else {
                    Message::CopyOutResponse
                }
            }
            b'I' => Message::EmptyQueryResponse,
            b'K' => {
                buf.read_i32()?;
                buf.read_i32()?;
                Message::BackendKeyData
            }
            b'n' => Message::NoData,
            b'N' => {
                buf.skip_all();
                Message::NoticeResponse
            }
            b'R' => match buf.read_i32()? {
                0 => Message::AuthenticationOk,
                2 => Message::AuthenticationKerberosV5,
                3 => Message::AuthenticationCleartextPassword,
                5 => Message::AuthenticationMd5Password(AuthenticationMd5PasswordBody {
                    salt: buf.take()?,
                }),
                6 => Message::AuthenticationScmCredential,
                7 => Message::AuthenticationGss,
                8 => {
                    buf.skip_all();
                    Message::AuthenticationGssContinue
                }
                9 => Message::AuthenticationSspi,
                10 => Message::AuthenticationSasl(AuthenticationSaslBody(buf.read_all())),
                11 => Message::AuthenticationSaslContinue(AuthenticationSaslData(buf.read_all())),
                12 => Message::AuthenticationSaslFinal(AuthenticationSaslData(buf.read_all())),
                kind => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        crate::cold::rendered(&format_args!("unknown authentication tag `{kind}`")),
                    ));
                }
            },
            b's' => Message::PortalSuspended,
            b'S' => {
                buf.skip_cstr()?;
                buf.skip_cstr()?;
                Message::ParameterStatus
            }
            b't' => {
                let len = buf.read_u16()?;
                Message::ParameterDescription(ParameterDescriptionBody {
                    storage: buf.read_all(),
                    len,
                })
            }
            b'T' => {
                let len = buf.read_u16()?;
                Message::RowDescription(RowDescriptionBody {
                    storage: buf.read_all(),
                    len,
                })
            }
            b'Z' => Message::ReadyForQuery(ReadyForQueryBody {
                status: buf.read_u8()?,
            }),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    crate::cold::rendered(&format_args!("unknown message tag `{other}`")),
                ));
            }
        };

        if !buf.slice().is_empty() {
            return Err(invalid(
                "invalid message length: expected buffer to be empty",
            ));
        }
        Ok(message)
    }
}

/// `AuthenticationMD5Password`: the salt.
pub(crate) struct AuthenticationMd5PasswordBody {
    salt: [u8; 4],
}

impl AuthenticationMd5PasswordBody {
    pub(crate) fn salt(&self) -> [u8; 4] {
        self.salt
    }
}

/// `AuthenticationSASL`: the mechanisms the server offers.
pub(crate) struct AuthenticationSaslBody(Bytes);

impl AuthenticationSaslBody {
    pub(crate) fn mechanisms(&self) -> SaslMechanisms<'_> {
        SaslMechanisms(&self.0)
    }
}

pub(crate) struct SaslMechanisms<'a>(&'a [u8]);

impl<'a> FallibleIterator for SaslMechanisms<'a> {
    type Item = &'a str;
    type Error = io::Error;

    fn next(&mut self) -> io::Result<Option<&'a str>> {
        let end = find_null(self.0)?;
        if end == 0 {
            if self.0.len() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid message length: expected to be at end of iterator for sasl",
                ));
            }
            return Ok(None);
        }
        let value = get_str(&self.0[..end])?;
        self.0 = &self.0[end + 1..];
        Ok(Some(value))
    }
}

/// `AuthenticationSASLContinue` and `AuthenticationSASLFinal`: the server's SCRAM message.
pub(crate) struct AuthenticationSaslData(Bytes);

impl AuthenticationSaslData {
    pub(crate) fn data(&self) -> &[u8] {
        &self.0
    }
}

/// `CommandComplete`: the command tag.
pub(crate) struct CommandCompleteBody {
    tag: Bytes,
}

impl CommandCompleteBody {
    pub(crate) fn tag(&self) -> io::Result<&str> {
        get_str(&self.tag)
    }
}

/// `DataRow`: the fields, each a length word and its bytes (`-1`: NULL). A clone shares the frame.
#[derive(Clone)]
pub(crate) struct DataRowBody {
    storage: Bytes,
    len: u16,
}

impl DataRowBody {
    pub(crate) fn ranges(&self) -> DataRowRanges<'_> {
        DataRowRanges {
            buf: &self.storage,
            len: self.storage.len(),
            remaining: self.len,
        }
    }

    pub(crate) fn buffer(&self) -> &[u8] {
        &self.storage
    }

    /// The frame the fields are slices of (tests check that slices keep its owner).
    #[cfg(test)]
    pub(crate) fn buffer_bytes(&self) -> &Bytes {
        &self.storage
    }
}

/// Each field's range in [`DataRowBody::buffer`] (`None`: NULL).
pub(crate) struct DataRowRanges<'a> {
    buf: &'a [u8],
    len: usize,
    remaining: u16,
}

impl FallibleIterator for DataRowRanges<'_> {
    type Item = Option<Range<usize>>;
    type Error = io::Error;

    fn next(&mut self) -> io::Result<Option<Option<Range<usize>>>> {
        if self.remaining == 0 {
            if self.buf.is_empty() {
                return Ok(None);
            }
            return Err(invalid("invalid message length: datarowrange is not empty"));
        }
        self.remaining -= 1;
        let len = i32::from_be_bytes(take(&mut self.buf)?);
        if len == -1 {
            return Ok(Some(None));
        }
        let Ok(len) = usize::try_from(len) else {
            return Err(invalid("invalid DataRow field length"));
        };
        if self.buf.len() < len {
            return Err(eof());
        }
        let base = self.len - self.buf.len();
        self.buf = &self.buf[len..];
        Ok(Some(Some(base..base + len)))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = usize::from(self.remaining);
        (len, Some(len))
    }
}

/// `ErrorResponse`: its fields.
pub(crate) struct ErrorResponseBody {
    storage: Bytes,
}

impl ErrorResponseBody {
    pub(crate) fn fields(&self) -> ErrorFields<'_> {
        ErrorFields { buf: &self.storage }
    }
}

pub(crate) struct ErrorFields<'a> {
    buf: &'a [u8],
}

impl<'a> FallibleIterator for ErrorFields<'a> {
    type Item = ErrorField<'a>;
    type Error = io::Error;

    fn next(&mut self) -> io::Result<Option<ErrorField<'a>>> {
        let [type_] = take::<1>(&mut self.buf)?;
        if type_ == 0 {
            if self.buf.is_empty() {
                return Ok(None);
            }
            return Err(invalid(
                "invalid message length: error fields is not drained",
            ));
        }
        let end = find_null(self.buf)?;
        let value = &self.buf[..end];
        self.buf = &self.buf[end + 1..];
        Ok(Some(ErrorField { type_, value }))
    }
}

/// One field of an `ErrorResponse`: its code and value.
pub(crate) struct ErrorField<'a> {
    type_: u8,
    value: &'a [u8],
}

impl ErrorField<'_> {
    pub(crate) fn type_(&self) -> u8 {
        self.type_
    }

    pub(crate) fn value_bytes(&self) -> &[u8] {
        self.value
    }
}

/// `ParameterDescription`: the parameters' type OIDs.
pub(crate) struct ParameterDescriptionBody {
    storage: Bytes,
    len: u16,
}

impl ParameterDescriptionBody {
    pub(crate) fn parameters(&self) -> Parameters<'_> {
        Parameters {
            buf: &self.storage,
            remaining: self.len,
        }
    }
}

pub(crate) struct Parameters<'a> {
    buf: &'a [u8],
    remaining: u16,
}

impl FallibleIterator for Parameters<'_> {
    type Item = u32;
    type Error = io::Error;

    fn next(&mut self) -> io::Result<Option<u32>> {
        if self.remaining == 0 {
            if self.buf.is_empty() {
                return Ok(None);
            }
            return Err(invalid("invalid message length: parameters is not drained"));
        }
        self.remaining -= 1;
        take(&mut self.buf).map(|oid| Some(u32::from_be_bytes(oid)))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = usize::from(self.remaining);
        (len, Some(len))
    }
}

/// `ReadyForQuery`: the transaction status.
pub(crate) struct ReadyForQueryBody {
    status: u8,
}

impl ReadyForQueryBody {
    pub(crate) fn status(&self) -> u8 {
        self.status
    }
}

/// `RowDescription`: the result columns.
pub(crate) struct RowDescriptionBody {
    storage: Bytes,
    len: u16,
}

impl RowDescriptionBody {
    pub(crate) fn fields(&self) -> Fields<'_> {
        Fields {
            buf: &self.storage,
            remaining: self.len,
        }
    }
}

pub(crate) struct Fields<'a> {
    buf: &'a [u8],
    remaining: u16,
}

impl<'a> FallibleIterator for Fields<'a> {
    type Item = Field<'a>;
    type Error = io::Error;

    fn next(&mut self) -> io::Result<Option<Field<'a>>> {
        if self.remaining == 0 {
            if self.buf.is_empty() {
                return Ok(None);
            }
            return Err(invalid("invalid message length: field is not drained"));
        }
        self.remaining -= 1;
        let end = find_null(self.buf)?;
        let name = get_str(&self.buf[..end])?;
        self.buf = &self.buf[end + 1..];
        // Table OID (4) and column number (2), then the type OID; the type's size (2), modifier (4)
        // and format code (2) follow it.
        take::<6>(&mut self.buf)?;
        let type_oid = u32::from_be_bytes(take(&mut self.buf)?);
        take::<8>(&mut self.buf)?;
        Ok(Some(Field { name, type_oid }))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = usize::from(self.remaining);
        (len, Some(len))
    }
}

/// One result column: its name and type OID.
pub(crate) struct Field<'a> {
    name: &'a str,
    type_oid: u32,
}

impl<'a> Field<'a> {
    pub(crate) fn name(&self) -> &'a str {
        self.name
    }

    pub(crate) fn type_oid(&self) -> u32 {
        self.type_oid
    }
}
