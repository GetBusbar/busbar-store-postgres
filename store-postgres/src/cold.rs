// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold error-formatting helpers kept out of line and outside the request-path lint module.

use std::fmt;

#[cold]
#[inline(never)]
pub(crate) fn rendered(cause: &dyn fmt::Display) -> String {
    format!("{cause}")
}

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
