// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Async PostgreSQL wire protocol v3 client over host-mediated [`Wire`] connections.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::pgtypes::{FromSql, IsNull, ToSql, Type};
use backend::{DataRowBody, ErrorResponseBody, Message};
#[cfg(test)]
use bytes::BytesMut;
use fallible_iterator::FallibleIterator;

use crate::credentials::pg_scram_nonce;
use crate::credentials::{CredUrl, PgAuth, ScramLink};
use crate::secure::SecureString;
#[cfg(test)]
pub(crate) use crate::settings::dsn::target;
use crate::wire::{why, Dial, Registry, Wire};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::{Ctx, NeedErr};

pub(crate) mod backend;
pub(crate) mod frontend;
mod receive;
use receive::ReceiveBuffer;

// Missing `sslmode` defaults to `Require` (in-band TLS); `prefer`/`allow` are refused as opportunistic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    Plain,
    Require,
}

pub(crate) const APPLICATION_NAME: &str = "busbar-1.6";

pub(crate) fn opportunistic_refused(mode: &str) -> Error {
    config_err(crate::cold::rendered(&format_args!(
        "BUSBAR-3142: sslmode={mode} is opportunistic: it falls back to plaintext without telling \
         anyone, which busbar never does. The accepted sslmode values are verify-full, verify-ca and \
         require: set sslmode=require (busbar verifies the server against \
         outbound.tls), or set sslmode=disable and accept plaintext explicitly with \
         insecure_transport: {{ accept: plaintext, reason: \"<why>\" }} on this instance."
    )))
}

pub(crate) fn declined_tls(address: &str) -> Error {
    policy_err(format_args!(
        "error performing TLS handshake: BUSBAR-3142: the postgres server at {address} does not \
         offer TLS, and busbar connects only over verified TLS. Turn on TLS on the server, or set sslmode=disable and add this \
         line to this instance's block: insecure_transport: {{ accept: plaintext, reason: \
         \"<why this is acceptable>\" }}"
    ))
}

pub(crate) fn ssl_request_failed(address: &str) -> Error {
    tls_err(format_args!(
        "the postgres server at {address} answered the TLS request with an error instead of \
         accepting or declining it"
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAttrs {
    Any,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub(crate) name: String,
    pub(crate) dial: String,
    pub(crate) port: u16,
    pub(crate) address: String,
    pub(crate) unix: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub(crate) endpoints: Vec<Endpoint>,
    pub user: String,
    pub(crate) credentials: Arc<CredUrl>,
    pub dbname: Option<String>,
    pub application_name: Option<String>,
    pub options: Option<String>,
    pub ssl: SslMode,
    pub(crate) target_session_attrs: SessionAttrs,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let first = self.endpoints.first();
        f.debug_struct("Config")
            .field("host", &first.map(|e| e.name.as_str()))
            .field("port", &first.map(|e| e.port))
            .field("user", &self.user)
            .field("dbname", &self.dbname)
            .finish_non_exhaustive()
    }
}

pub(crate) fn config_err(what: impl Into<String>) -> Error {
    Error::new(Kind_::Config(what.into()))
}

const MAX_DATA_MESSAGE_LEN: u32 = 32 * 1024 * 1024;
const MAX_DIAGNOSTIC_MESSAGE_LEN: u32 = 1_048_576;
#[cfg(test)]
const MAX_MESSAGE_LEN: u32 = (1 << 30) + 4;
const MAX_CONTROL_MESSAGE_LEN: u32 = 30_000;
const MAX_ASYNC_MESSAGES: usize = 4096;
const MAX_STARTUP_MESSAGES: usize = 1024;
const MAX_DB_ERROR_FIELD_BYTES: usize = 16 * 1024;

fn message_limit(tag: u8, authenticated: bool) -> u32 {
    if authenticated && tag == b'D' {
        MAX_DATA_MESSAGE_LEN
    } else if authenticated && matches!(tag, b'E' | b'N' | b'A' | b'd' | b'T') {
        MAX_DIAGNOSTIC_MESSAGE_LEN
    } else if authenticated && tag == b't' {
        // ParameterDescription: length word (4) + u16 count (2) + up to u16::MAX u32 OIDs.
        4 + 2 + 4 * u32::from(u16::MAX)
    } else {
        MAX_CONTROL_MESSAGE_LEN
    }
}

impl Config {
    pub(crate) fn redact(&self, text: String) -> String {
        let text = SecureString::from(text);
        self.credentials.redact_echo(text.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlState(String);

impl SqlState {
    #[must_use]
    pub fn code(&self) -> &str {
        &self.0
    }
}

#[derive(Clone)]
pub struct DbError {
    severity: SecureString,
    code: SqlState,
    message: SecureString,
    constraint: Option<SecureString>,
}

impl fmt::Debug for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbError")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

// Decodes into a wiping string, redacts credentials before truncating so a password straddling
// `MAX_DB_ERROR_FIELD_BYTES` cannot leak a prefix, then bounds to `MAX_DB_ERROR_FIELD_BYTES`.
fn decode_error_field(bytes: &[u8], credentials: Option<&CredUrl>) -> SecureString {
    let mut len = 0usize;
    for chunk in bytes.utf8_chunks() {
        len += chunk.valid().len();
        if !chunk.invalid().is_empty() {
            len += '\u{fffd}'.len_utf8();
        }
    }
    let mut full = SecureString::with_capacity(len);
    for chunk in bytes.utf8_chunks() {
        full.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            full.push('\u{fffd}');
        }
    }
    let redacted = match credentials {
        Some(creds) => SecureString::from(creds.redact_echo(full.as_str())),
        None => full,
    };
    if redacted.as_str().len() <= MAX_DB_ERROR_FIELD_BYTES {
        return redacted;
    }
    let mut end = MAX_DB_ERROR_FIELD_BYTES;
    while end > 0 && !redacted.as_str().is_char_boundary(end) {
        end -= 1;
    }
    let mut out = SecureString::with_capacity(end);
    out.push_str(&redacted.as_str()[..end]);
    out
}

impl DbError {
    fn parse(body: &ErrorResponseBody, credentials: &CredUrl) -> Result<Self, Error> {
        let mut severity = SecureString::new();
        let mut code = SecureString::new();
        let mut message = SecureString::new();
        let mut constraint = None;
        let mut has_message = false;
        let mut fields = body.fields();
        while let Some(f) = fields.next().map_err(parse_err)? {
            if !matches!(f.type_(), b'S' | b'C' | b'M' | b'n') {
                continue;
            }
            let creds = (f.type_() != b'C').then_some(credentials);
            let v = decode_error_field(f.value_bytes(), creds);
            match f.type_() {
                b'S' => severity = v,
                b'C' => code = v,
                b'M' => {
                    has_message = true;
                    message = v;
                }
                b'n' => constraint = Some(v),
                _ => {}
            }
        }
        if code.len() != 5
            || !code
                .as_bytes()
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            || severity.is_empty()
            || !has_message
        {
            return Err(parse_err(
                "malformed ErrorResponse: missing or invalid required fields",
            ));
        }
        Ok(DbError {
            severity,
            code: SqlState(code.into_string()),
            message,
            constraint,
        })
    }

    #[must_use]
    pub fn code(&self) -> &SqlState {
        &self.code
    }

    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    #[must_use]
    pub fn constraint(&self) -> Option<&str> {
        self.constraint.as_ref().map(SecureString::as_str)
    }
}

#[derive(Debug)]
enum Kind_ {
    Db(DbError),
    Connect(String),
    Io(String),
    Closed,
    Parse(String),
    Tls(String),
    // Store-originated transport policy refusal; never constructed from server text.
    Policy(String),
    Authentication(String),
    Config(String),
    ToSql(usize, String),
    FromSql(String, String),
    Column(String),
    RowCount,
    Parameters(usize, usize),
}

#[derive(Debug)]
pub struct Error(Box<Kind_>);

impl Error {
    fn new(k: Kind_) -> Self {
        Self(Box::new(k))
    }

    fn response(body: &ErrorResponseBody, credentials: &CredUrl) -> Self {
        match DbError::parse(body, credentials) {
            Ok(error) => Self::new(Kind_::Db(error)),
            Err(error) => error,
        }
    }

    #[must_use]
    pub fn as_db_error(&self) -> Option<&DbError> {
        match &*self.0 {
            Kind_::Db(d) => Some(d),
            _ => None,
        }
    }

    #[must_use]
    pub fn code(&self) -> Option<&SqlState> {
        self.as_db_error().map(DbError::code)
    }

    #[must_use]
    pub fn connect(cause: impl fmt::Display) -> Self {
        Self::new(Kind_::Connect(crate::cold::rendered(&cause)))
    }

    #[must_use]
    pub fn is_policy(&self) -> bool {
        matches!(&*self.0, Kind_::Policy(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &*self.0 {
            Kind_::Db(d) => write!(
                f,
                "db error: {}: {}",
                d.severity.as_str(),
                d.message.as_str()
            ),
            Kind_::Connect(c) => write!(f, "error connecting to server: {c}"),
            Kind_::Io(c) => write!(f, "error communicating with the server: {c}"),
            Kind_::Closed => f.write_str("connection closed"),
            Kind_::Parse(c) => write!(f, "error parsing response from server: {c}"),
            Kind_::Tls(c) => write!(f, "error performing TLS handshake: {c}"),
            Kind_::Policy(c) => f.write_str(c),
            Kind_::Authentication(c) => write!(f, "authentication error: {c}"),
            Kind_::Config(c) => write!(f, "invalid configuration: {c}"),
            Kind_::ToSql(i, c) => write!(f, "error serializing parameter {i}: {c}"),
            Kind_::FromSql(name, c) => write!(f, "error deserializing column `{name}`: {c}"),
            Kind_::Column(c) => write!(f, "invalid column `{c}`"),
            Kind_::RowCount => f.write_str("query returned an unexpected number of rows"),
            Kind_::Parameters(want, got) => {
                write!(f, "expected {want} parameters but got {got}")
            }
        }
    }
}

impl std::error::Error for Error {}

// Raw text: `Session::open` redacts the joined failures, then escapes and bounds them.
fn named(text: Option<String>, ep: &Endpoint, e: &Error) -> String {
    crate::cold::named_failure(text, &ep.name, ep.port, &crate::render_pg_error_raw(e))
}

pub(crate) fn parse_err(e: impl fmt::Display) -> Error {
    Error::new(Kind_::Parse(crate::cold::rendered(&e)))
}

fn io_err(e: impl fmt::Display) -> Error {
    Error::new(Kind_::Io(crate::cold::rendered(&e)))
}

fn tls_err(e: impl fmt::Display) -> Error {
    Error::new(Kind_::Tls(crate::cold::rendered(&e)))
}

fn policy_err(e: impl fmt::Display) -> Error {
    Error::new(Kind_::Policy(crate::cold::rendered(&e)))
}

struct Failures<'a> {
    first: Option<(&'a Endpoint, Error)>,
    joined: Option<String>,
    // True only if every failed endpoint was a transport policy refusal.
    policy: bool,
}

impl<'a> Failures<'a> {
    fn start() -> Self {
        Self {
            first: None,
            joined: None,
            policy: true,
        }
    }

    fn add(&mut self, endpoint: &'a Endpoint, e: Error) {
        self.policy &= e.is_policy();
        if self.joined.is_none() {
            let Some((first, cause)) = self.first.take() else {
                self.first = Some((endpoint, e));
                return;
            };
            self.joined = Some(named(None, first, &cause));
        }
        self.joined = Some(named(self.joined.take(), endpoint, &e));
    }

    fn refusal(self) -> Error {
        match (self.joined, self.first) {
            (Some(joined), _) if self.policy => Error::new(Kind_::Policy(joined)),
            (Some(joined), _) => Error::new(Kind_::Connect(joined)),
            (None, Some((_, e))) => e,
            (None, None) => config_err("no server to connect to"),
        }
    }
}

fn to_sql_err(i: usize, why: impl fmt::Display) -> Error {
    Error::new(Kind_::ToSql(i, crate::cold::rendered(&why)))
}

fn from_sql_err(name: &str, why: impl fmt::Display) -> Error {
    Error::new(Kind_::FromSql(
        crate::cold::rendered(&name),
        crate::cold::rendered(&why),
    ))
}

#[derive(Debug, Clone)]
pub struct Column {
    pub(crate) name: String,
    pub(crate) type_: Type,
}

pub trait RowIndex: fmt::Display + Copy {
    #[doc(hidden)]
    fn index(&self, columns: &[Column]) -> Option<usize>;
}

impl RowIndex for usize {
    fn index(&self, columns: &[Column]) -> Option<usize> {
        (*self < columns.len()).then_some(*self)
    }
}

impl RowIndex for &str {
    fn index(&self, columns: &[Column]) -> Option<usize> {
        columns.iter().position(|c| c.name == *self)
    }
}

pub struct Row {
    columns: Arc<[Column]>,
    body: DataRowBody,
    fields: usize,
}

impl fmt::Debug for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Row")
            .field("columns", &self.columns.len())
            .finish_non_exhaustive()
    }
}

impl Row {
    pub fn try_get<'a, I: RowIndex, T: FromSql<'a>>(&'a self, idx: I) -> Result<T, Error> {
        let Some(i) = idx.index(&self.columns) else {
            return Err(Error::new(Kind_::Column(crate::cold::rendered(&idx))));
        };
        let ty = &self.columns[i].type_;
        let name = &self.columns[i].name;
        if !T::accepts(ty) {
            return Err(from_sql_err(
                name,
                format_args!(
                    "cannot convert between the Rust type `{}` and the Postgres type `{}`",
                    std::any::type_name::<T>(),
                    ty
                ),
            ));
        }

        let range = if i < self.fields {
            self.body.ranges().nth(i).map_err(parse_err)?
        } else {
            None
        };
        let Some(range) = range else {
            return Err(from_sql_err(
                name,
                format_args!(
                    "the server sent a row of {} fields for {} columns",
                    self.fields,
                    self.columns.len()
                ),
            ));
        };
        let raw = range.map(|r| &self.body.buffer()[r]);
        T::from_sql_nullable(raw).map_err(|e| from_sql_err(name, e))
    }

    pub(crate) fn field_len(&self, idx: usize) -> Option<usize> {
        if idx >= self.fields {
            return None;
        }
        self.body
            .ranges()
            .nth(idx)
            .ok()
            .flatten()
            .flatten()
            .map(|r| r.len())
    }

    pub(crate) fn wire_bytes(&self) -> usize {
        self.body.buffer().len()
    }

    fn retained_cost(&self) -> usize {
        self.wire_bytes().saturating_add(ROW_OVERHEAD)
    }
}

pub(crate) struct Statement {
    pub(crate) name: String,
    pub(crate) types: Vec<Type>,
    pub(crate) columns: Arc<[Column]>,
}

pub(crate) const STATEMENTS_KEPT: usize = 256;

// Per-connection prepared statement LRU; prepared statements persist across transaction rollbacks.
#[derive(Default)]
pub(crate) struct Cache {
    pub(crate) by_sql: foldhash::HashMap<Arc<str>, (Arc<Statement>, u64)>,
    pub(crate) by_use: std::collections::BTreeMap<u64, Arc<str>>,
    pub(crate) tick: u64,
    pub(crate) next: u64,
    pub(crate) closing: Vec<Arc<Statement>>,
    spare: Scratch,
}

#[derive(Default)]
struct Scratch {
    answers: VecDeque<Result<(usize, u64), Error>>,
    rows: VecDeque<Row>,
    owed: usize,
    sent: Vec<(&'static str, Option<Arc<Statement>>)>,
    queried: Vec<Row>,
    budget_overflowed: bool,
}

impl Scratch {
    fn clear(&mut self) {
        self.answers.clear();
        self.rows.clear();
        self.owed = 0;
        self.sent.clear();
        self.queried.clear();
        self.budget_overflowed = false;
        // Shrink pooled buffers so an unusually large op does not retain memory across sessions.
        self.answers.shrink_to(KEPT_ROWS);
        self.rows.shrink_to(KEPT_ROWS);
        self.sent.shrink_to(KEPT_ROWS);
        self.queried.shrink_to(KEPT_ROWS);
    }
}

const KEPT_ROWS: usize = 1024;

pub(crate) type Statements = Arc<Mutex<Cache>>;

impl Cache {
    fn get(&mut self, sql: &str) -> Option<Arc<Statement>> {
        let (s, used) = self.by_sql.get_mut(sql)?;
        if *used != self.tick {
            self.tick += 1;
            if let Some(text) = self.by_use.remove(&*used) {
                self.by_use.insert(self.tick, text);
            }
            *used = self.tick;
        }
        Some(s.clone())
    }
    fn forget(&mut self, sql: &str) {
        if let Some((s, used)) = self.by_sql.remove(sql) {
            self.by_use.remove(&used);
            self.closing.push(s);
        }
    }

    fn forget_all(&mut self) {
        self.by_use.clear();
        self.closing
            .extend(self.by_sql.drain().map(|(_, (s, _))| s));
    }
}

// 26000: deallocated statement name; 0A000: cached plan result type changed.
fn is_stale_statement(e: &Error) -> bool {
    matches!(e.code().map(SqlState::code), Some("26000" | "0A000"))
}

pub struct Client {
    wire: Wire,
    h: Ctx<'static>,
    authenticated: bool,
    credentials: Arc<CredUrl>,
    buf: ReceiveBuffer,
    rollback_pending: bool,
    status: u8,
    at_ready: bool,
    keep: bool,
    statements: Statements,
    registry: Arc<Registry<Statements>>,
    scratch: Scratch,
    retain_room: usize,
}

impl Drop for Client {
    fn drop(&mut self) {
        if !self.keep {
            return;
        }
        self.scratch.clear();
        let scratch = std::mem::take(&mut self.scratch);
        self.cache().spare = scratch;
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

fn auth_err(why: impl fmt::Display) -> Error {
    Error::new(Kind_::Authentication(crate::cold::rendered(&why)))
}

// Enforces strict RFC 5802 ordered server-first grammar and a 100,000 iteration cap.
fn scram_server_first(bytes: &[u8]) -> Result<&str, Error> {
    let bad = || auth_err("malformed SCRAM server-first message");
    let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
    let mut attrs = text.split(',');
    let nonce = attrs
        .next()
        .and_then(|a| a.strip_prefix("r="))
        .ok_or_else(bad)?;
    let salt = attrs
        .next()
        .and_then(|a| a.strip_prefix("s="))
        .ok_or_else(bad)?;
    let iterations = attrs
        .next()
        .and_then(|a| a.strip_prefix("i="))
        .ok_or_else(bad)?;
    if attrs.next().is_some()
        || !nonce
            .bytes()
            .all(|b| matches!(b, b'!'..=b'+' | b'-'..=b'~'))
        || !salt.bytes().all(scram_base64)
        || !iterations
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit() && *b != b'0')
        || !iterations.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(bad());
    }
    let iterations: u32 = iterations.parse().map_err(|_| bad())?;
    if iterations > 100_000 {
        return Err(auth_err(
            "SCRAM iteration count exceeds the maximum allowed",
        ));
    }
    Ok(text)
}

fn scram_base64(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'=')
}

// Withholds peer refusal text (`e=...`) because it may echo credential material.
fn scram_server_final(bytes: &[u8]) -> Result<&str, Error> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| auth_err("malformed SCRAM server-final message"))?;
    if let Some(error) = text.strip_prefix("e=") {
        if !error.contains(['\0', '=', ',']) {
            return Err(auth_err("the server refused SCRAM authentication"));
        }
    } else if text
        .strip_prefix("v=")
        .is_some_and(|v| v.bytes().all(scram_base64))
    {
        return Ok(text);
    }
    Err(auth_err("malformed SCRAM server-final message"))
}

const SCRAM_SHA_256: &str = "SCRAM-SHA-256";

pub type Param<'a> = &'a (dyn ToSql + Sync);

impl Client {
    pub(crate) fn response(&self, body: &ErrorResponseBody) -> Error {
        Error::response(body, &self.credentials)
    }

    pub async fn connect(
        h: Ctx<'static>,
        registry: &Arc<Registry<Statements>>,
        cfg: &Config,
        preferred: &AtomicUsize,
    ) -> Result<Client, Error> {
        let n = cfg.endpoints.len();
        let first = preferred.load(Ordering::Relaxed);
        let first = if first < n { first } else { 0 };
        let mut failures = Failures::start();
        for i in std::iter::once(first).chain((0..n).filter(|i| *i != first)) {
            match Self::attempt(h, registry, cfg, &cfg.endpoints[i]).await {
                Ok(c) => {
                    preferred.store(i, Ordering::Relaxed);
                    return Ok(c);
                }
                Err(e) => failures.add(&cfg.endpoints[i], e),
            }
        }
        Err(failures.refusal())
    }

    async fn attempt(
        h: Ctx<'static>,
        registry: &Arc<Registry<Statements>>,
        cfg: &Config,
        endpoint: &Endpoint,
    ) -> Result<Client, Error> {
        let dial = if endpoint.unix || cfg.ssl == SslMode::Plain {
            Dial::Plain
        } else {
            Dial::Inband
        };
        let wire = Wire::open(h, &endpoint.address, dial, &endpoint.name)
            .await
            .map_err(|e| match e {
                NeedErr::Denied => Error::new(Kind_::Policy(crate::cold::rendered(&why(e)))),
                other => Error::connect(why(other)),
            })?;
        let (mut c, known) = Self::over(h, registry, wire, cfg);
        match c.start(cfg, endpoint, dial, known).await {
            Ok(()) => Ok(c),
            Err(e) => {
                c.discard().await;
                Err(e)
            }
        }
    }

    fn over(
        h: Ctx<'static>,
        registry: &Arc<Registry<Statements>>,
        wire: Wire,
        cfg: &Config,
    ) -> (Client, bool) {
        let held = if wire.reused() {
            registry.take(wire.pooled())
        } else {
            None
        };
        let known = held.is_some();
        let statements = held.unwrap_or_default();
        let scratch = std::mem::take(
            &mut statements
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .spare,
        );
        let client = Client {
            authenticated: wire.reused(),
            rollback_pending: false,
            status: b'I',
            at_ready: true,
            keep: false,
            buf: ReceiveBuffer::default(),
            credentials: cfg.credentials.clone(),
            h,
            wire,
            statements,
            registry: registry.clone(),
            scratch,
            retain_room: RETAINED_MAX,
        };
        (client, known)
    }

    async fn discard(&mut self) {
        self.keep = false;
        self.wire.close(false).await;
    }

    async fn start(
        &mut self,
        cfg: &Config,
        endpoint: &Endpoint,
        dial: Dial,
        known: bool,
    ) -> Result<(), Error> {
        if self.wire.reused() {
            // Refuse reused in-band connections that never completed TLS upgrade.
            if dial == Dial::Inband && !self.wire.tls_done() {
                return Err(tls_err(
                    "the host handed back a pooled connection without its TLS upgrade",
                ));
            }
            // Evicted pooled connection has unknown server-side prepared statements; reset before use.
            if !known {
                self.batch_execute("DISCARD ALL").await?;
            }
            // Re-verify writable role in case a failover demoted this pooled endpoint.
            return self.check_session_attrs(cfg).await;
        }
        self.handshake(cfg, endpoint).await?;
        self.authenticated = true;
        Ok(())
    }

    async fn handshake(&mut self, cfg: &Config, endpoint: &Endpoint) -> Result<(), Error> {
        if cfg.ssl != SslMode::Plain && !endpoint.unix {
            let mut out = SecureVec::new();
            frontend::ssl_request(&mut out);
            self.send(&out).await?;
            // Only `N` declines TLS; other responses (e.g. `E`) are server errors, not plaintext triggers.
            match self.read_byte().await? {
                b'S' => {}
                b'N' => return Err(declined_tls(&endpoint.address)),
                _ => return Err(ssl_request_failed(&endpoint.address)),
            }
            self.upgrade(endpoint).await?;
        }
        self.startup(cfg).await?;
        self.check_session_attrs(cfg).await
    }

    async fn upgrade(&mut self, endpoint: &Endpoint) -> Result<(), Error> {
        if !self.buf.is_empty() {
            return Err(tls_err("server sent unencrypted data after accepting TLS"));
        }
        self.wire
            .upgrade_secure(&endpoint.name)
            .await
            .map_err(|e| tls_err(why(e)))
    }

    async fn check_session_attrs(&mut self, cfg: &Config) -> Result<(), Error> {
        if cfg.target_session_attrs == SessionAttrs::ReadWrite {
            let row = self.query_one("SHOW transaction_read_only", &[]).await?;
            let read_only: &str = row.try_get(0)?;
            if read_only == "on" {
                return Err(Error::connect(
                    "target_session_attrs=read-write refused this server: it does not allow \
                     writes (transaction_read_only is on)",
                ));
            }
        }
        Ok(())
    }

    async fn startup(&mut self, cfg: &Config) -> Result<(), Error> {
        // Prefix `application_name` with `busbar-1.6` so migration's live-writer check excludes peers.
        let params = [
            Some(("client_encoding", "UTF8")),
            Some(("user", cfg.user.as_str())),
            cfg.dbname.as_deref().map(|db| ("database", db)),
            cfg.options.as_deref().map(|o| ("options", o)),
            Some((
                "application_name",
                cfg.application_name.as_deref().unwrap_or(APPLICATION_NAME),
            )),
        ];
        let mut out = SecureVec::new();
        frontend::startup_message(params.iter().flatten().copied(), &mut out).map_err(parse_err)?;
        self.send(&out).await?;
        let password = || {
            cfg.credentials
                .password()
                .ok_or_else(|| config_err("password missing"))
        };
        let mut authenticated = false;
        loop {
            match self.read().await? {
                Message::AuthenticationOk => {
                    if !authenticated && !cfg.credentials.floor().allows(PgAuth::None) {
                        return Err(auth_err(
                            "require_auth does not allow authentication method none",
                        ));
                    }
                    break;
                }
                Message::AuthenticationCleartextPassword => {
                    if authenticated {
                        return Err(auth_err("unexpected duplicate authentication challenge"));
                    }
                    let message = password()?.pg_password_message().map_err(auth_err)?;
                    self.send_sealed(message).await?;
                    authenticated = true;
                }
                Message::AuthenticationMd5Password(b) => {
                    if authenticated {
                        return Err(auth_err("unexpected duplicate authentication challenge"));
                    }
                    let message = password()?
                        .pg_md5_message(self.h, &cfg.user, b.salt())
                        .map_err(auth_err)?;
                    self.send_sealed(message).await?;
                    authenticated = true;
                }
                Message::AuthenticationSasl(b) => {
                    if authenticated {
                        return Err(auth_err("unexpected duplicate authentication challenge"));
                    }
                    let mut scram = false;
                    let mut mechs = b.mechanisms();
                    while let Some(m) = mechs.next().map_err(parse_err)? {
                        scram |= m == SCRAM_SHA_256;
                    }
                    if !scram {
                        return Err(auth_err("unsupported SASL mechanism"));
                    }
                    let password = password()?;
                    if !password.floor().allows(PgAuth::ScramSha256) {
                        return Err(auth_err("require_auth does not allow SCRAM-SHA-256"));
                    }

                    let nonce = pg_scram_nonce(self.h).map_err(auth_err)?;
                    let mut client_first = [0u8; 32];
                    client_first[..8].copy_from_slice(b"n,,n=,r=");
                    client_first[8..].copy_from_slice(nonce.as_bytes());
                    let first = std::str::from_utf8(&client_first)
                        .map_err(|_| auth_err("malformed SCRAM nonce"))?;
                    let first_bare = &first[3..];
                    let mut out = SecureVec::new();
                    frontend::sasl_initial_response(SCRAM_SHA_256, first.as_bytes(), &mut out)
                        .map_err(parse_err)?;
                    self.send(&out).await?;
                    let Message::AuthenticationSaslContinue(cont) = self.read_auth().await? else {
                        return Err(parse_err("unexpected message during SASL"));
                    };
                    let server_first = scram_server_first(cont.data())?;
                    let mut link = ScramLink::empty();
                    let message = password
                        .pg_scram_sha256_postgres(
                            self.h,
                            first_bare,
                            server_first,
                            b"n,,",
                            &mut link,
                        )
                        .map_err(auth_err)?;
                    self.send_sealed(message).await?;
                    let Message::AuthenticationSaslFinal(fin) = self.read_auth().await? else {
                        return Err(parse_err("unexpected message during SASL"));
                    };
                    let server_final = scram_server_final(fin.data())?;
                    if !link.verify(server_final) {
                        return Err(auth_err("SCRAM verification error"));
                    }
                    authenticated = true;
                }
                Message::ErrorResponse(e) => return Err(self.response(&e)),
                _ => {
                    return Err(auth_err("unsupported authentication method"));
                }
            }
        }
        for _ in 0..MAX_STARTUP_MESSAGES {
            match self.read().await? {
                Message::ReadyForQuery(_) => return Ok(()),
                Message::ErrorResponse(e) => return Err(self.response(&e)),
                _ => {}
            }
        }
        Err(parse_err("too many startup messages before ReadyForQuery"))
    }
    async fn read_auth(&mut self) -> Result<Message, Error> {
        match self.read().await? {
            Message::ErrorResponse(e) => Err(self.response(&e)),
            m => Ok(m),
        }
    }

    #[must_use]
    pub(crate) fn is_idle(&self) -> bool {
        self.at_ready && self.status == b'I' && !self.rollback_pending && self.buf.is_empty()
    }

    pub async fn finish(&mut self) {
        let settled = !(self.rollback_pending
            && self.at_ready
            && self.buf.is_empty()
            && self.settle().await.is_err());
        self.keep = settled && self.is_idle();
        if self.keep {
            self.registry
                .keep(self.wire.pooled(), self.statements.clone());
        }
        self.wire.close(self.keep).await;
    }

    pub(crate) async fn send(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.at_ready = false;
        self.wire.write_all(bytes).await.map_err(|e| io_err(why(e)))
    }

    async fn send_sealed(&mut self, message: SecureVec) -> Result<(), Error> {
        self.at_ready = false;
        self.wire
            .write_all(&message)
            .await
            .map_err(|e| io_err(why(e)))
    }

    async fn more(&mut self) -> Result<(), Error> {
        let n = self.wire.fill().await.map_err(|e| io_err(why(e)))?;
        if n == 0 {
            return Err(Error::new(Kind_::Closed));
        }
        let buf = &mut self.buf;
        self.wire.input(|i| {
            buf.append(i);
            // Wipe staging buffer since server frames may echo credentials.
            i.clear();
        });
        Ok(())
    }

    async fn read_byte(&mut self) -> Result<u8, Error> {
        while self.buf.is_empty() {
            self.more().await?;
        }
        let b = self.buf[0];
        self.buf.consume(1);
        Ok(b)
    }

    pub(crate) async fn read(&mut self) -> Result<Message, Error> {
        let mut skipped = 0usize;
        loop {
            if let Some(h) = self.buf.get(1..5) {
                let len = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
                if len > message_limit(self.buf[0], self.authenticated) {
                    return Err(parse_err(format_args!(
                        "protocol error: the server declared a message of {len} bytes (over the protocol message limit)"
                    )));
                }
            }
            match self.buf.message().map_err(parse_err)? {
                Some(
                    Message::ParameterStatus
                    | Message::NoticeResponse
                    | Message::NotificationResponse,
                ) => {
                    skipped += 1;
                    if skipped > MAX_ASYNC_MESSAGES {
                        return Err(parse_err(
                            "protocol error: too many consecutive asynchronous messages",
                        ));
                    }
                }
                Some(m) => {
                    if let Message::ReadyForQuery(b) = &m {
                        self.status = b.status();
                        self.at_ready = true;
                    }
                    return Ok(m);
                }
                None => self.more().await?,
            }
        }
    }

    pub(crate) async fn drain(&mut self) -> Result<(), Error> {
        loop {
            if let Message::ReadyForQuery(_) = self.read().await? {
                return Ok(());
            }
        }
    }

    async fn settle(&mut self) -> Result<(), Error> {
        if std::mem::take(&mut self.rollback_pending) && !(self.at_ready && self.status == b'I') {
            self.simple("ROLLBACK").await?;
        }
        Ok(())
    }

    async fn simple(&mut self, sql: &str) -> Result<(), Error> {
        let mut out = SecureVec::new();
        frontend::query(sql, &mut out).map_err(parse_err)?;
        self.send(&out).await?;
        self.read_simple().await
    }

    async fn read_simple(&mut self) -> Result<(), Error> {
        let mut failed = None;
        loop {
            match self.read().await {
                Ok(Message::ReadyForQuery(_)) => break,
                Ok(Message::ErrorResponse(e)) if failed.is_none() => {
                    failed = Some(self.response(&e));
                }
                Ok(_) => {}

                Err(e) => return Err(failed.unwrap_or(e)),
            }
        }
        failed.map_or(Ok(()), Err)
    }

    // Require CommandComplete tag "COMMIT": PostgreSQL answers COMMIT on an aborted tx with "ROLLBACK" and no error.
    async fn commit_simple(&mut self) -> Result<(), Error> {
        self.settle().await?;
        let mut out = SecureVec::new();
        frontend::query("COMMIT", &mut out).map_err(parse_err)?;
        self.send(&out).await?;
        let mut failed = None;
        let mut committed = false;
        loop {
            match self.read().await {
                Ok(Message::ReadyForQuery(_)) => break,
                Ok(Message::ErrorResponse(e)) if failed.is_none() => {
                    failed = Some(self.response(&e));
                }
                Ok(Message::CommandComplete(c)) => match c.tag() {
                    Ok("COMMIT") => committed = true,
                    Ok(_) if failed.is_none() => {
                        failed = Some(Error::new(Kind_::Parse(crate::cold::rendered(
                            &"COMMIT did not commit transaction",
                        ))));
                    }
                    Ok(_) => {}
                    Err(e) if failed.is_none() => failed = Some(parse_err(e)),
                    Err(_) => {}
                },
                Ok(_) => {}
                // If the server already sent CommandComplete("COMMIT") with no error, the commit
                // succeeded; leave `at_ready = false` so the broken connection is not pooled.
                Err(_) if committed && failed.is_none() => return Ok(()),
                Err(e) => return Err(failed.unwrap_or(e)),
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        if !committed {
            return Err(Error::new(Kind_::Parse(crate::cold::rendered(
                &"COMMIT completed without a COMMIT command tag",
            ))));
        }
        Ok(())
    }

    pub async fn batch_execute(&mut self, sql: &str) -> Result<(), Error> {
        self.settle().await?;
        self.simple(sql).await
    }

    pub(crate) fn cache(&self) -> MutexGuard<'_, Cache> {
        self.statements
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn invalidate_if_stale(&self, sql: &str, e: &Error) -> bool {
        if !is_stale_statement(e) {
            return false;
        }
        if e.code().map(SqlState::code) == Some("26000") {
            self.cache().forget_all();
        } else {
            self.cache().forget(sql);
        }
        true
    }

    async fn run<R: Rows, P: Params + ?Sized>(
        &mut self,
        sql: &str,
        params: &P,
        rows: &mut R,
    ) -> Result<u64, Error> {
        self.settle().await?;
        let cached = self.cache().get(sql);
        let Some(stmt) = cached else {
            let stmt = self.prepare(sql).await?;
            return self.bind_execute(&stmt, params, rows).await;
        };
        match self.bind_execute(&stmt, params, rows).await {
            Err(e) if self.invalidate_if_stale(sql, &e) => {
                if !(self.at_ready && self.status == b'I') {
                    return Err(e);
                }
                let stmt = self.prepare(sql).await?;
                self.bind_execute(&stmt, params, rows).await
            }
            r => r,
        }
    }

    async fn bind_execute<R: Rows, P: Params + ?Sized>(
        &mut self,
        stmt: &Statement,
        params: &P,
        rows: &mut R,
    ) -> Result<u64, Error> {
        let mut out = Outgoing::default();
        encode_bind(stmt, params, &mut out.0)?;
        self.send(&out.0).await?;
        self.read_bound(&stmt.columns, rows).await
    }

    // Fast-paths with max generated name length (`"s"` + 20-digit u64 = 21); prepares only to verify exact borderline refusal.
    pub(crate) async fn bind_representable(
        &mut self,
        sql: &str,
        lengths: &[usize],
        types: &[Type],
    ) -> Result<bool, Error> {
        if bind_length(21, lengths).is_some() {
            return Ok(true);
        }
        self.settle().await?;
        let cached = self.cache().get(sql);
        let stmt = match cached {
            Some(stmt) => stmt,
            None => self.prepare(sql).await?,
        };
        if stmt.types.len() != lengths.len() {
            return Err(Error::new(Kind_::Parameters(
                stmt.types.len(),
                lengths.len(),
            )));
        }
        if stmt.types != types {
            return Err(parse_err(
                "prepared parameter types differ from the native statement",
            ));
        }
        Ok(bind_length(stmt.name.len(), lengths).is_some())
    }

    async fn read_bound<R: Rows>(
        &mut self,
        columns: &Arc<[Column]>,
        rows: &mut R,
    ) -> Result<u64, Error> {
        let mut affected = 0;
        let mut failed = None;
        loop {
            let message = match self.read().await {
                Ok(m) => m,
                Err(e) => return Err(failed.unwrap_or(e)),
            };
            match message {
                Message::BindComplete | Message::EmptyQueryResponse => {}
                Message::DataRow(body) => {
                    if failed.is_none() {
                        let mut fields = 0;
                        {
                            let mut it = body.ranges();
                            while it.next().map_err(parse_err)?.is_some() {
                                fields += 1;
                            }
                        }
                        let row = Row {
                            columns: columns.clone(),
                            body,
                            fields,
                        };
                        let size = row.retained_cost();
                        if rows.row(row) {
                            match self.retain_room.checked_sub(size) {
                                Some(left) => self.retain_room = left,
                                None => failed = Some(parse_err(OVER_RETAINED)),
                            }
                        }
                    }
                }
                Message::CommandComplete(c) => {
                    let tag = c.tag().map_err(parse_err)?;
                    affected = tag
                        .rsplit(' ')
                        .next()
                        .and_then(|n| n.parse().ok())
                        .unwrap_or(0);
                }
                Message::ErrorResponse(e) if failed.is_none() => {
                    failed = Some(self.response(&e));
                }
                Message::ReadyForQuery(_) => break,
                _ => {}
            }
        }
        match failed {
            Some(e) => {
                rows.clear();
                Err(e)
            }
            None => Ok(affected),
        }
    }

    // Batches up to `PIPELINE_BYTES` in flight (each statement retains its own `Sync`); uncached
    // statements flush first so they can prepare and run individually.
    pub(crate) async fn pipeline<Q: Query>(&mut self, stmts: &mut (dyn Iterator<Item = Q> + Send)) {
        self.pipeline_budgeted(stmts, None).await;
    }

    pub(crate) async fn pipeline_budgeted<Q: Query>(
        &mut self,
        stmts: &mut (dyn Iterator<Item = Q> + Send),
        mut budget: Option<ReadBudget>,
    ) {
        let mut s = std::mem::take(&mut self.scratch);
        s.answers.clear();
        s.rows.clear();
        s.owed = 0;
        s.sent.clear();
        s.budget_overflowed = false;
        self.retain_room = RETAINED_MAX;
        self.pipeline_into(&mut s, stmts, &mut budget).await;
        s.budget_overflowed = budget.is_some_and(|b| b.overflowed);
        s.sent.clear();
        self.scratch = s;
    }

    async fn pipeline_into<Q: Query>(
        &mut self,
        s: &mut Scratch,
        stmts: &mut (dyn Iterator<Item = Q> + Send),
        budget: &mut Option<ReadBudget>,
    ) {
        if let Err(e) = self.settle().await {
            s.answers.push_back(Err(e));
            return;
        }
        let mut out = Outgoing::default();
        for stmt in stmts {
            if budget.as_ref().is_some_and(ReadBudget::stop_sending) {
                break;
            }
            let (sql, prepared) = match stmt.sql() {
                Sql::Simple(sql) => (sql, None),
                Sql::Bound(sql) => {
                    let cached = self.cache().get(sql);
                    match cached {
                        Some(p) => (sql, Some(p)),
                        None => {
                            if !self.flush_pipeline(&mut out, s, budget).await
                                || budget.as_ref().is_some_and(ReadBudget::stop_sending)
                            {
                                return;
                            }
                            let start = s.rows.len();
                            let mut queued = Queued {
                                rows: &mut s.rows,
                                start,
                                budget: budget.as_mut(),
                            };
                            let ran = self.run(sql, &stmt, &mut queued).await;
                            if let Some(b) = budget.as_mut() {
                                b.finish_statement(s.rows.len());
                            }
                            let failed = ran.is_err();
                            let count = s.rows.len().saturating_sub(start);
                            s.answers.push_back(ran.map(|n| (count, n)));
                            if failed || budget.as_ref().is_some_and(ReadBudget::stop_sending) {
                                return;
                            }
                            continue;
                        }
                    }
                }
            };
            let base = out.0.len();
            let encoded = match &prepared {
                None => frontend::query(sql, &mut out.0).map_err(parse_err),
                Some(p) => encode_bind(p, &stmt, &mut out.0),
            };
            if let Err(e) = encoded {
                out.cut(base);
                if self.flush_pipeline(&mut out, s, budget).await {
                    s.answers.push_back(Err(e));
                }
                return;
            }
            if base > 0
                && out.0.len() > PIPELINE_BYTES
                && (!self.flush_pipeline_prefix(&mut out, base, s, budget).await
                    || budget.as_ref().is_some_and(ReadBudget::stop_sending))
            {
                out.0.clear();
                return;
            }
            s.sent.push((sql, prepared));
        }
        self.flush_pipeline(&mut out, s, budget).await;
    }

    async fn flush_pipeline(
        &mut self,
        out: &mut Outgoing,
        s: &mut Scratch,
        budget: &mut Option<ReadBudget>,
    ) -> bool {
        let bytes = out.0.len();
        self.flush_pipeline_prefix(out, bytes, s, budget).await
    }

    // Returns `false` if the connection failed or any statement errored so later batches are not sent.
    async fn flush_pipeline_prefix(
        &mut self,
        out: &mut Outgoing,
        bytes: usize,
        s: &mut Scratch,
        budget: &mut Option<ReadBudget>,
    ) -> bool {
        if s.sent.is_empty() {
            return true;
        }
        if let Err(e) = self.send(&out.0[..bytes]).await {
            s.sent.clear();
            s.answers.push_back(Err(e));
            return false;
        }
        out.0.consume(bytes);
        let mut failed = false;
        for (sql, prepared) in s.sent.drain(..) {
            self.at_ready = false;
            let answer = match &prepared {
                None => {
                    let ran = self.read_simple().await;
                    if let Some(b) = budget.as_mut() {
                        b.finish_statement(s.rows.len());
                    }
                    ran.map(|()| (0, 0))
                }
                Some(stmt) => {
                    let start = s.rows.len();
                    let mut queued = Queued {
                        rows: &mut s.rows,
                        start,
                        budget: budget.as_mut(),
                    };
                    let ran = self.read_bound(&stmt.columns, &mut queued).await;
                    if let Some(b) = budget.as_mut() {
                        b.finish_statement(s.rows.len());
                    }
                    if let Err(e) = &ran {
                        self.invalidate_if_stale(sql, e);
                    }
                    let count = s.rows.len().saturating_sub(start);
                    ran.map(|n| (count, n))
                }
            };
            let whole = answer.is_ok() || self.at_ready;
            if answer.is_err() {
                failed = true;
            }
            s.answers.push_back(answer);
            if !whole {
                return false;
            }
        }
        !failed
    }

    pub(crate) fn answer(&mut self) -> Option<Result<(usize, u64), Error>> {
        let s = &mut self.scratch;
        for _ in 0..std::mem::take(&mut s.owed) {
            s.rows.pop_front();
        }
        let answer = s.answers.pop_front()?;
        if let Ok((rows, _)) = &answer {
            s.owed = *rows;
        }
        Some(answer)
    }

    pub(crate) fn row(&mut self) -> Option<Row> {
        let s = &mut self.scratch;
        if s.owed == 0 {
            return None;
        }
        s.owed -= 1;
        s.rows.pop_front()
    }

    pub async fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<&[Row], Error> {
        let mut rows = std::mem::take(&mut self.scratch.queried);
        rows.clear();
        self.retain_room = RETAINED_MAX;
        let ran = self.run(sql, params, &mut rows).await;
        self.scratch.queried = rows;
        ran?;
        Ok(&self.scratch.queried)
    }

    pub async fn execute(&mut self, sql: &str, params: &[Param<'_>]) -> Result<u64, Error> {
        self.run(sql, params, &mut Discard).await
    }

    pub async fn query_one(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Row, Error> {
        let mut rows = First::default();
        self.retain_room = RETAINED_MAX;
        self.run(sql, params, &mut rows).await?;
        match rows {
            First {
                row: Some(row),
                count: 1,
            } => Ok(row),
            _ => Err(Error::new(Kind_::RowCount)),
        }
    }

    pub(crate) async fn transaction_then_budgeted<Q: Query + Send>(
        &mut self,
        then: &mut (dyn Iterator<Item = Q> + Send),
        budget: Option<ReadBudget>,
    ) -> Result<Transaction<'_>, Error> {
        self.pipeline_budgeted(
            &mut std::iter::once(Led::Begin).chain(then.map(Led::Then)),
            budget,
        )
        .await;
        self.answer().unwrap_or(Err(Error::new(Kind_::Closed)))?;
        Ok(Transaction {
            client: self,
            done: false,
        })
    }
}

// Stays well below socket buffer limits so writes never deadlock waiting on unread server answers.
const PIPELINE_BYTES: usize = 8 * 1024;

pub(crate) type Converted = Result<IsNull, crate::pgtypes::BoxError>;

pub(crate) trait Params {
    fn count(&self) -> usize;
    fn put(&self, k: usize, to: &mut dyn FnMut(Param<'_>) -> Converted) -> Converted;
}

impl Params for [Param<'_>] {
    fn count(&self) -> usize {
        self.len()
    }
    fn put(&self, k: usize, to: &mut dyn FnMut(Param<'_>) -> Converted) -> Converted {
        to(self[k])
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Sql {
    Simple(&'static str),
    Bound(&'static str),
}

pub(crate) trait Query: Params {
    fn sql(&self) -> Sql;
}

enum Led<Q> {
    Begin,
    Then(Q),
}

impl<Q: Query> Params for Led<Q> {
    fn count(&self) -> usize {
        match self {
            Self::Begin => 0,
            Self::Then(q) => q.count(),
        }
    }
    fn put(&self, k: usize, to: &mut dyn FnMut(Param<'_>) -> Converted) -> Converted {
        match self {
            Self::Begin => Ok(IsNull::Yes),
            Self::Then(q) => q.put(k, to),
        }
    }
}

impl<Q: Query> Query for Led<Q> {
    fn sql(&self) -> Sql {
        match self {
            Self::Begin => Sql::Simple(begin_sql()),
            Self::Then(q) => q.sql(),
        }
    }
}

#[derive(Default)]
struct Outgoing(SecureVec);

impl Outgoing {
    fn cut(&mut self, at: usize) {
        self.0.truncate(at);
    }
}

// Exact Bind frame length for non-null binary parameters; enforces u16 param count and i32 lengths.
pub(crate) fn bind_length(name: usize, lengths: &[usize]) -> Option<usize> {
    u16::try_from(lengths.len()).ok()?;
    let mut length = 14usize.checked_add(name)?;
    for &bytes in lengths {
        i32::try_from(bytes).ok()?;
        length = length.checked_add(6)?.checked_add(bytes)?;
    }
    i32::try_from(length).ok()?;
    Some(length)
}

fn encode_bind<P: Params + ?Sized>(
    stmt: &Statement,
    params: &P,
    out: &mut SecureVec,
) -> Result<(), Error> {
    let types = &stmt.types;
    let count = params.count();
    if types.len() != count {
        return Err(Error::new(Kind_::Parameters(types.len(), count)));
    }
    let mut failed: Option<usize> = None;
    let bound = frontend::bind(
        "",
        &stmt.name,
        std::iter::repeat_n(1_i16, count),
        types.iter().enumerate(),
        |(k, ty), buf| {
            params
                .put(k, &mut |p| p.to_sql_checked(ty, buf))
                .inspect_err(|_| failed = Some(k))
        },
        std::iter::once(1_i16),
        out,
    );
    if let Err(e) = bound {
        return Err(match e {
            frontend::BindError::Conversion(e) => to_sql_err(failed.unwrap_or(0), e),
            frontend::BindError::Serialization(e) => parse_err(e),
        });
    }
    frontend::execute("", 0, out).map_err(parse_err)?;
    frontend::sync(out);
    Ok(())
}

trait Rows {
    fn row(&mut self, row: Row) -> bool;
    fn clear(&mut self);
}

// Per-call retained row cap preventing an unbounded server response from exhausting host memory.
const RETAINED_MAX: usize = 128 << 20;
const OVER_RETAINED: &str = "the server answered more rows than the store keeps for one call";

pub(crate) const ALLOCATION_OVERHEAD: usize = 32;
// Memory a retained row holds beyond its payload: its slot, its frame allocation and the frame's owner.
const ROW_OVERHEAD: usize = std::mem::size_of::<Row>() + 2 * ALLOCATION_OVERHEAD;

impl Rows for Vec<Row> {
    fn row(&mut self, row: Row) -> bool {
        self.push(row);
        true
    }
    fn clear(&mut self) {
        Vec::clear(self);
    }
}

// Streaming budget for pipelined READs: keeps leading `skip` control rows, charges lookup rows
// against reply and wire caps, and drops retained lookup rows on overflow while draining.
pub(crate) struct ReadBudget {
    skip: usize,
    seen: usize,
    prefix_rows: usize,
    answer_used: usize,
    answer_limit: usize,
    value_rec_overhead: usize,
    retained_bytes: usize,
    retained_limit: usize,
    overflowed: bool,
}

impl ReadBudget {
    pub(crate) fn new(
        skip: usize,
        answer_used: Option<usize>,
        answer_limit: usize,
        value_rec_overhead: usize,
        retained_limit: usize,
    ) -> Self {
        Self {
            skip,
            seen: 0,
            prefix_rows: 0,
            answer_used: answer_used.unwrap_or(answer_limit),
            answer_limit,
            value_rec_overhead,
            retained_bytes: 0,
            retained_limit,
            overflowed: answer_used.is_none(),
        }
    }

    fn stop_sending(&self) -> bool {
        self.overflowed && self.seen >= self.skip
    }

    fn finish_statement(&mut self, rows_len: usize) {
        if self.seen < self.skip {
            self.seen += 1;
            self.prefix_rows = rows_len;
        }
    }

    fn admit_row(&mut self, row: &Row) -> bool {
        if self.seen < self.skip {
            return true;
        }
        if self.overflowed {
            return false;
        }
        // The LEFT JOIN sends NULL for a missing record. It costs only VALUE framing.
        let value_len = row.field_len(2).unwrap_or(0);
        let Some(rec) = self
            .value_rec_overhead
            .checked_add(value_len)
            .map(busbar_plugin_sdk::typed::store::room)
        else {
            return false;
        };
        let Some(next_answer) = self
            .answer_used
            .checked_add(rec)
            .filter(|&total| total <= self.answer_limit)
        else {
            return false;
        };
        let Some(next_retained) = self
            .retained_bytes
            .checked_add(row.wire_bytes())
            .filter(|&total| total <= self.retained_limit)
        else {
            return false;
        };
        self.answer_used = next_answer;
        self.retained_bytes = next_retained;
        true
    }

    fn overflow(&mut self, rows: &mut VecDeque<Row>) {
        self.overflowed = true;
        self.retained_bytes = 0;
        rows.truncate(self.prefix_rows);
    }
}

struct Queued<'a> {
    rows: &'a mut VecDeque<Row>,
    start: usize,
    budget: Option<&'a mut ReadBudget>,
}

impl Rows for Queued<'_> {
    fn row(&mut self, row: Row) -> bool {
        if let Some(budget) = self.budget.as_deref_mut() {
            if budget.seen >= budget.skip
                && (!budget.admit_row(&row) || self.rows.try_reserve(1).is_err())
            {
                budget.overflow(self.rows);
                return false;
            }
        }
        self.rows.push_back(row);
        true
    }
    fn clear(&mut self) {
        self.rows.truncate(self.start.min(self.rows.len()));
    }
}

struct Discard;

impl Rows for Discard {
    fn row(&mut self, _: Row) -> bool {
        false
    }
    fn clear(&mut self) {}
}

#[derive(Default)]
struct First {
    row: Option<Row>,
    count: usize,
}

impl Rows for First {
    fn row(&mut self, row: Row) -> bool {
        self.count += 1;
        if self.row.is_some() {
            return false;
        }
        self.row = Some(row);
        true
    }
    fn clear(&mut self) {
        *self = Self::default();
    }
}

#[must_use]
fn begin_sql() -> &'static str {
    "BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL lock_timeout = '30s'; SET LOCAL idle_in_transaction_session_timeout = '60s'; SET LOCAL synchronous_commit = on"
}

pub struct Transaction<'a> {
    client: &'a mut Client,
    done: bool,
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.client.rollback_pending = true;
        }
    }
}

impl Transaction<'_> {
    pub(crate) fn client(&mut self) -> &mut Client {
        self.client
    }

    pub async fn commit(mut self) -> Result<(), Error> {
        self.done = true;
        self.client.commit_simple().await
    }

    // For read-only pipelines ending in `COMMIT`: drains all remaining answers so an unread
    // statement error is not hidden by PostgreSQL answering `COMMIT` on an aborted tx with `ROLLBACK`.
    pub(crate) fn committed(mut self) -> Result<(), Error> {
        let mut answered = false;
        let mut failed = None;
        while let Some(answer) = self.client.answer() {
            answered = true;
            if failed.is_none() {
                failed = answer.err();
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        if !answered {
            return Err(Error::new(Kind_::Closed));
        }
        self.done = true;
        Ok(())
    }

    pub(crate) fn budget_overflowed(&self) -> bool {
        self.client.scratch.budget_overflowed
    }

    pub(crate) fn drain_answers(&mut self) -> Result<(), Error> {
        while let Some(answer) = self.client.answer() {
            answer?;
        }
        Ok(())
    }

    pub(crate) async fn pipeline<Q: Query>(&mut self, stmts: &mut (dyn Iterator<Item = Q> + Send)) {
        self.client.pipeline(stmts).await;
    }

    pub(crate) fn answer(&mut self) -> Option<Result<(usize, u64), Error>> {
        self.client.answer()
    }

    pub(crate) fn row(&mut self) -> Option<Row> {
        self.client.row()
    }

    pub async fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<&[Row], Error> {
        self.client.query(sql, params).await
    }

    pub async fn execute(&mut self, sql: &str, params: &[Param<'_>]) -> Result<u64, Error> {
        self.client.execute(sql, params).await
    }
}

#[cfg(test)]
#[path = "tests/pgwire.rs"]
mod tests;
