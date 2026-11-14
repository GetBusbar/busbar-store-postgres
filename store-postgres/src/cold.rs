// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD SIBLING of the request-path modules (LINT-RULES LR-157): the text a failure keeps (a
//! cause rendered once, a name copied once), made only when an op or a connection fails, out of
//! line and outside the request-path marker.

use std::fmt;

/// The text a failure keeps of its cause, rendered once.
#[cold]
#[inline(never)]
pub(crate) fn rendered(cause: &dyn fmt::Display) -> String {
    cause.to_string()
}

/// A name a failure keeps, copied once.
#[cold]
#[inline(never)]
pub(crate) fn owned(name: &str) -> String {
    name.to_owned()
}

/// One field of a server's ErrorResponse as the failure keeps it, read once.
#[cold]
#[inline(never)]
pub(crate) fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The refusal naming every failed endpoint: `text` so far, then `; ` and this endpoint's
/// `name:port: cause`. Built only when every endpoint of a connect failed.
#[cold]
#[inline(never)]
pub(crate) fn named_failure(text: Option<String>, name: &str, port: u16, cause: &str) -> String {
    let mut out = text.map_or_else(String::new, |mut so_far| {
        so_far.push_str("; ");
        so_far
    });
    let _ = fmt::Write::write_fmt(&mut out, format_args!("{name}:{port}: {cause}"));
    out
}
