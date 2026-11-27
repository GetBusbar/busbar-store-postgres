// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wiping text and bytes for what the store holds of a credential or a server's echo of one.
//!
//! Byte custody is the shared SDK owner. The existing credential text owner remains local pending
//! the separately reviewed text-custody surface. `Debug` prints a length, never content.

use std::fmt;

use zeroize::Zeroize;

/// Secret text.
#[derive(Default)]
pub(crate) struct SecureString(String);

impl SecureString {
    pub(crate) const fn new() -> Self {
        Self(String::new())
    }

    pub(crate) fn with_capacity(n: usize) -> Self {
        Self(String::with_capacity(n))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn push_str(&mut self, text: &str) {
        let len = self.0.len().saturating_add(text.len());
        if len > self.0.capacity() {
            let mut next = String::with_capacity(len.max(self.0.capacity().saturating_mul(2)));
            next.push_str(&self.0);
            let mut old = std::mem::replace(&mut self.0, next);
            old.as_mut_str().zeroize();
        }
        self.0.push_str(text);
    }

    pub(crate) fn push(&mut self, c: char) {
        self.push_str(c.encode_utf8(&mut [0; 4]));
    }

    /// The text as a plain `String`, to hand to another owner that wipes it.
    pub(crate) fn into_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }

    pub(crate) fn into_bytes(mut self) -> SecureVec {
        SecureVec::from(std::mem::take(&mut self.0).into_bytes())
    }
}

impl From<String> for SecureString {
    fn from(mut s: String) -> Self {
        // The spare room holds nothing live; wipe it once so drop and growth need only wipe `len`.
        let len = s.len();
        let mut bytes = std::mem::take(&mut s).into_bytes();
        let spare = bytes.capacity() - len;
        if spare > 0 {
            bytes.spare_capacity_mut().zeroize();
        }
        // The bytes were a `String`'s a moment ago.
        Self(String::from_utf8(bytes).unwrap_or_default())
    }
}

impl From<&str> for SecureString {
    fn from(s: &str) -> Self {
        let mut out = Self::with_capacity(s.len());
        out.push_str(s);
        out
    }
}

impl Clone for SecureString {
    fn clone(&self) -> Self {
        let mut copy = Self::with_capacity(self.0.len());
        copy.push_str(&self.0);
        copy
    }
}

impl std::ops::Deref for SecureString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq for SecureString {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}
impl Eq for SecureString {}

impl fmt::Write for SecureString {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

impl fmt::Debug for SecureString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecureString({} bytes)", self.0.len())
    }
}

impl Drop for SecureString {
    fn drop(&mut self) {
        self.0.as_mut_str().zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for SecureString {}

pub(crate) use busbar_plugin_sdk::secure::SecureVec;

/// Equality that takes the same time wherever the first difference is.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The constant-time compare is the plugin ABI's `host::ct_eq`, not a second copy here.
    #[test]
    fn the_plugin_holds_no_constant_time_compare_of_its_own() {
        let own = include_str!("secure.rs");
        let (code, _) = own.split_once("#[cfg(test)]").expect("a test module");
        assert!(
            !code.contains("fn constant_time_eq"),
            "secure.rs defines its own constant-time compare; use busbar_plugin_abi::host::ct_eq"
        );
    }

    #[test]
    fn growth_keeps_the_text_and_equality_compares_it() {
        let mut s = SecureString::new();
        for _ in 0..40 {
            s.push_str("abc");
        }
        assert_eq!(s.len(), 120);
        assert_eq!(s.clone(), s);
        assert_ne!(
            SecureString::from("x".to_owned()),
            SecureString::from("y".to_owned())
        );
        assert_eq!(format!("{s:?}"), "SecureString(120 bytes)");
    }

    #[test]
    fn bytes_grow_and_compare() {
        let mut v = SecureVec::with_capacity(1).unwrap();
        v.extend_from_slice(b"abc");
        v.extend_from_slice(b"def");
        assert_eq!(&v[..], b"abcdef");
        assert_eq!(v.clone().as_slice(), v.as_slice());
        assert_eq!(format!("{v:?}"), "SecureVec { len: 6 }");
    }
}
