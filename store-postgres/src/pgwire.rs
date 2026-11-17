// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Postgres frontend protocol over the host's connector: a small async client whose every byte
//! goes through the op's one connection ([`Wire`], the host's Need steps), so this store opens no
//! socket of its own.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::BytesMut;
use fallible_iterator::FallibleIterator;
use postgres_protocol::authentication::sasl;
use postgres_protocol::message::backend::{DataRowBody, ErrorResponseBody, Message};
use postgres_protocol::message::frontend;
use postgres_types::{FromSql, Kind, ToSql, Type};

use crate::credentials::pg_scram_nonce;
use crate::credentials::{CredUrl, PgAuth};
use crate::secure::SecureString;
#[cfg(test)]
pub(crate) use crate::settings::dsn::{keywords, target};
use crate::wire::{why, Dial, Registry, Wire};
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::secure::SecureVec;

mod receive;
use receive::ReceiveBuffer;

/// Whether the connection is secured (libpq's `sslmode`; TRANSPORT-SECURITY-POLICY §5). `require`,
/// `verify-ca`, `verify-full` **and a missing sslmode** (the secure default, for every host,
/// loopback included) ask for TLS in band (an SSLRequest, then the host's verified upgrade against
/// busbar's trust store, `advanced.tls`), and a server that declines fails the connect.
/// `disable` is plaintext, which busbar's host decides on (the instance's explicit
/// `insecure_transport` acceptance); the store applies no loopback rule of its own. `prefer` and
/// `allow` are opportunistic (an on-path attacker can strip them to plaintext) and are refused
/// (BUSBAR-3142).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    /// Plaintext.
    Plain,
    /// TLS, or no connection.
    Require,
}

/// What every connection is called unless its url names it: a 1.6.0 connection.
pub(crate) const APPLICATION_NAME: &str = "busbar-1.6";

/// The refusal of an opportunistic `sslmode` (`prefer` or `allow`; BUSBAR-3142).
pub(crate) fn opportunistic_refused(mode: &str) -> Error {
    // Rendered once, in the cold module: only a refused DSN reaches here.
    config_err(crate::cold::rendered(&format_args!(
        "BUSBAR-3142: sslmode={mode} is opportunistic: it falls back to plaintext without telling \
         anyone, which busbar never does. Set sslmode=require (busbar verifies the server against \
         advanced.tls), or set sslmode=disable and accept plaintext explicitly with \
         insecure_transport: {{ accept: plaintext, reason: \"<why>\" }} on this instance."
    )))
}

/// The failure of a TLS connect whose server answers the SSLRequest with `N` (BUSBAR-3142,
/// TRANSPORT-SECURITY-POLICY §5): no plaintext fallback, and the line that would accept it.
pub(crate) fn declined_tls(address: &str) -> Error {
    tls_err(format_args!(
        "BUSBAR-3142: the postgres server at {address} does not offer TLS, and busbar connects \
         only over verified TLS. Turn on TLS on the server, or set sslmode=disable and add this \
         line to this instance's block: insecure_transport: {{ accept: plaintext, reason: \
         \"<why this is acceptable>\" }}"
    ))
}

/// Which kind of session a connect accepts (libpq's `target_session_attrs`): the others libpq has
/// (`primary`, `standby`, `prefer-standby`) are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAttrs {
    /// Any server.
    Any,
    /// A server that accepts writes (`transaction_read_only` is off).
    ReadWrite,
    /// A server that does not (`transaction_read_only` is on).
    ReadOnly,
}

/// One server to try: the name it is known by (the TLS check's server name, and what is shown), the
/// address the connector dials (libpq's `hostaddr` when given, else the name) and its port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub(crate) name: String,
    pub(crate) dial: String,
    pub(crate) port: u16,
    /// The connector's OPEN destination: `host:port` (`[v6]:port` for an IPv6 address), or
    /// `unix:<dir>/.s.PGSQL.<port>` for a socket directory; written once at parse so a connect
    /// formats nothing.
    pub(crate) address: String,
    /// `address` is a `unix:` path: never an SSLRequest, plaintext for core's transport policy to judge.
    pub(crate) unix: bool,
}

/// A parsed connection string (the URL or the libpq keyword form).
#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    /// The servers, in the DSN's order (libpq's multi-host list). A connect tries the endpoint that
    /// last connected first, then the rest in this order.
    pub(crate) endpoints: Vec<Endpoint>,
    pub user: String,
    /// Public connection text and SDK-sealed passwords, including redaction aliases: one copy,
    /// shared with every connection's client.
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

/// The most a message may declare: Postgres' own ceiling on a value (1 GiB) plus the four bytes
/// of the length word, which the declared length counts.
const MAX_MESSAGE_LEN: u32 = (1 << 30) + 4;
const MAX_CONTROL_MESSAGE_LEN: u32 = 30_000;

fn message_limit(tag: u8, authenticated: bool) -> u32 {
    if authenticated && matches!(tag, b'D' | b'E' | b'N' | b'A' | b'd' | b'T') {
        MAX_MESSAGE_LEN
    } else if authenticated && tag == b't' {
        // ParameterDescription: length word, u16 count, then one u32 OID per parameter.
        4 + 2 + 4 * u32::from(u16::MAX)
    } else {
        MAX_CONTROL_MESSAGE_LEN
    }
}

impl Config {
    /// Scrub a peer's echoed password without exposing the sealed credential to the store.
    pub(crate) fn redact(&self, text: String) -> String {
        let text = SecureString::from(text);
        self.credentials.redact_echo(text.as_str())
    }
}

/// A SQLSTATE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlState(String);

impl SqlState {
    /// The five-character code.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.0
    }
}

/// A server-side failure (an `ErrorResponse`).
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

impl DbError {
    fn parse(body: &ErrorResponseBody) -> Result<Self, Error> {
        let mut e = DbError {
            severity: SecureString::new(),
            code: SqlState(String::new()),
            message: SecureString::new(),
            constraint: None,
        };
        let mut has_message = false;
        let mut fields = body.fields();
        while let Some(f) = fields.next().map_err(parse_err)? {
            // Each field moves into custody as read; a replaced value is wiped as it drops.
            let v = SecureString::from(crate::cold::lossy(f.value_bytes()));
            match f.type_() {
                b'S' => e.severity = v,
                b'C' => e.code = SqlState(v.into_string()),
                b'M' => {
                    has_message = true;
                    e.message = v;
                }
                b'n' => e.constraint = Some(v),
                _ => {}
            }
        }
        if e.code.0.len() != 5
            || !e
                .code
                .0
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            || e.severity.is_empty()
            || !has_message
        {
            return Err(parse_err(
                "malformed ErrorResponse: missing or invalid required fields",
            ));
        }
        Ok(e)
    }

    /// The SQLSTATE.
    #[must_use]
    pub fn code(&self) -> &SqlState {
        &self.code
    }

    /// The primary message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The violated constraint, if one.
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
    Authentication(String),
    Config(String),
    ToSql(usize, String),
    FromSql(String, String),
    Column(String),
    RowCount,
    Parameters(usize, usize),
}

/// A driver error, in the `postgres` crate's words.
#[derive(Debug)]
pub struct Error(Box<Kind_>);

impl Error {
    fn new(k: Kind_) -> Self {
        Self(Box::new(k))
    }

    fn response(body: &ErrorResponseBody) -> Self {
        match DbError::parse(body) {
            Ok(error) => Self::new(Kind_::Db(error)),
            Err(error) => error,
        }
    }

    /// The server's failure, when it is one.
    #[must_use]
    pub fn as_db_error(&self) -> Option<&DbError> {
        match &*self.0 {
            Kind_::Db(d) => Some(d),
            _ => None,
        }
    }

    /// The server's SQLSTATE, when it is a server failure.
    #[must_use]
    pub fn code(&self) -> Option<&SqlState> {
        self.as_db_error().map(DbError::code)
    }

    /// A connect failure (the host's connector could not reach the server).
    #[must_use]
    pub fn connect(cause: impl fmt::Display) -> Self {
        Self::new(Kind_::Connect(crate::cold::rendered(&cause)))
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

/// One endpoint's failure added to the refusal that names every endpoint's cause.
fn named(text: Option<String>, ep: &Endpoint, e: &Error) -> String {
    crate::cold::named_failure(text, &ep.name, ep.port, &crate::render_pg_error(e))
}

fn parse_err(e: impl fmt::Display) -> Error {
    Error::new(Kind_::Parse(crate::cold::rendered(&e)))
}

fn io_err(e: impl fmt::Display) -> Error {
    Error::new(Kind_::Io(crate::cold::rendered(&e)))
}

fn tls_err(e: impl fmt::Display) -> Error {
    Error::new(Kind_::Tls(crate::cold::rendered(&e)))
}

/// A parameter that could not be written: its position and why.
fn to_sql_err(i: usize, why: impl fmt::Display) -> Error {
    Error::new(Kind_::ToSql(i, crate::cold::rendered(&why)))
}

/// A column that could not be read as asked: its name and why.
fn from_sql_err(name: &str, why: impl fmt::Display) -> Error {
    Error::new(Kind_::FromSql(
        crate::cold::owned(name),
        crate::cold::rendered(&why),
    ))
}

/// A result column.
#[derive(Debug, Clone)]
pub struct Column {
    name: String,
    type_: Type,
}

/// What names a column of a [`Row`]: its index or its name.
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

/// One result row. Its receive allocation is wiped after the final row lease.
pub struct Row {
    columns: Arc<[Column]>,
    body: DataRowBody,
    /// How many fields the row carries (each one's range was checked when the row came in).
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
    /// Column `idx` as `T`.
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
        T::from_sql_nullable(ty, raw).map_err(|e| from_sql_err(name, e))
    }
}

/// A statement prepared on the connection: its name there, and what its Describe answered.
struct Statement {
    name: String,
    types: Vec<Type>,
    columns: Arc<[Column]>,
}

/// How many statements a connection keeps prepared: past it, the least recently run is closed
/// (the store's variable-arity batches would otherwise prepare one per batch size, without end).
const STATEMENTS_KEPT: usize = 256;

/// The connection's prepared statements, by SQL text. Kept WITH the connection (the wire's session:
/// a kept connection hands it to the next op, a new connection starts empty and a closed one takes
/// it along), so an entry names a statement that exists on exactly that server session. An entry
/// goes in only once the server answered its Parse (a failed Parse prepares nothing), and stays
/// across a rolled-back transaction (a prepared statement is not transactional).
#[derive(Default)]
pub(crate) struct Cache {
    backend_pid: Option<i32>,
    by_sql: foldhash::HashMap<String, (Arc<Statement>, u64)>,
    /// Each cached SQL text by its last use: the least recently run is the first entry.
    by_use: std::collections::BTreeMap<u64, String>,
    /// The use clock (least recently run goes first) and the next statement's number.
    tick: u64,
    next: u64,
    /// Statements dropped from the cache whose Close goes out ahead of the next Parse.
    closing: Vec<Arc<Statement>>,
    /// The connection's answer buffers between ops: each op's client takes them, and gives them
    /// back, emptied, when the connection is kept.
    spare: Scratch,
}

/// The buffers a connection's pipelines and row-returning queries fill, kept WITH the connection
/// ([`Cache::spare`]) and cleared per use, so an op's statements answer into storage the
/// connection already holds.
#[derive(Default)]
struct Scratch {
    /// The last pipeline's answers not yet read, in statement order: how many rows each carries
    /// (in `rows`) and how many rows it affected.
    answers: VecDeque<Result<(usize, u64), Error>>,
    /// Those answers' rows, in order.
    rows: VecDeque<Row>,
    /// Rows of the answer last read that are still at the front of `rows`.
    owed: usize,
    /// What the batch in flight answers, in order: its text and its prepared statement (none: a
    /// simple query).
    sent: Vec<(&'static str, Option<Arc<Statement>>)>,
    /// The rows of the last [`Client::query`].
    queried: Vec<Row>,
}

impl Scratch {
    /// Empty every buffer, keeping its room. A row is dropped here, so its receive allocation is
    /// wiped.
    fn clear(&mut self) {
        self.answers.clear();
        self.rows.clear();
        self.owed = 0;
        self.sent.clear();
        self.queried.clear();
    }
}

/// [`Cache`], shared with the wire's session.
pub(crate) type Statements = Arc<Mutex<Cache>>;

impl Cache {
    fn get(&mut self, sql: &str) -> Option<Arc<Statement>> {
        self.tick += 1;
        let tick = self.tick;
        let (s, used) = self.by_sql.get_mut(sql)?;
        // The text moves to its new use position; nothing is copied.
        if let Some(text) = self.by_use.remove(&*used) {
            self.by_use.insert(tick, text);
        }
        *used = tick;
        Some(s.clone())
    }

    fn insert(&mut self, sql: &str, stmt: Arc<Statement>) {
        self.tick += 1;
        let tick = self.tick;
        if let Some((_, used)) = self.by_sql.remove(sql) {
            self.by_use.remove(&used);
        } else if self.by_sql.len() >= STATEMENTS_KEPT {
            // The least recently run is the first use entry: O(log n), no sweep.
            if let Some((_, oldest)) = self.by_use.pop_first() {
                if let Some((s, _)) = self.by_sql.remove(&oldest) {
                    self.closing.push(s);
                }
            }
        }
        // The cache keeps each SQL text once per connection, when it is first prepared (cold).
        self.by_use.insert(tick, crate::cold::owned(sql));
        self.by_sql.insert(crate::cold::owned(sql), (stmt, tick));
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

/// A cached statement's run failed because the server no longer has it as prepared: `26000`
/// (`invalid_sql_statement_name`, the session's statements were deallocated) or `0A000` (a schema
/// change altered its result type, "cached plan must not change result type").
fn is_stale_statement(e: &Error) -> bool {
    matches!(e.code().map(SqlState::code), Some("26000" | "0A000"))
}

/// One connection to the server, over the op's wire. The connection is KEPT for the instance's
/// next op (the host's pool, with this store's statements keyed by the pooled-connection id) only
/// when [`Client::finish`] finds the session idle: the last message read was `ReadyForQuery` with
/// status `I` (no transaction open or failed), nothing is left unread and no transaction awaits
/// its rollback.
pub struct Client {
    wire: Wire,
    /// The host, for the crypto of the authentication exchange.
    h: &'static Host,
    authenticated: bool,
    credentials: Arc<CredUrl>,
    buf: ReceiveBuffer,
    /// A `Transaction` was dropped uncommitted: roll it back before the next statement.
    rollback_pending: bool,
    /// The transaction status of the last `ReadyForQuery` (`I` idle, `T` in a transaction, `E` in
    /// a failed one).
    status: u8,
    /// The last message read was `ReadyForQuery` and nothing was sent after it.
    at_ready: bool,
    /// [`Client::finish`] found the session idle: keep the connection.
    keep: bool,
    /// The statements prepared on this connection (the instance's per-session state).
    statements: Statements,
    /// Where the instance keeps `statements` for this pooled connection between ops.
    registry: Arc<Registry<Statements>>,
    /// The connection's answer buffers, taken from [`Cache::spare`] for this op.
    scratch: Scratch,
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

/// Keep postgres-protocol's ordered, extension-free server-first grammar and its 100,000
/// iteration ceiling.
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

/// No ambiguous attributes: the server-final is one verifier or one refusal. Peer-provided
/// refusal text is withheld because it may echo credential material.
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

/// A parameter.
pub type Param<'a> = &'a (dyn ToSql + Sync);

impl Client {
    fn response(&self, body: &ErrorResponseBody) -> Error {
        let mut error = Error::response(body);
        if let Kind_::Db(db) = &mut *error.0 {
            db.message = SecureString::from(self.credentials.redact_echo(db.message.as_str()));
            if let Some(constraint) = db.constraint.take() {
                db.constraint = Some(SecureString::from(
                    self.credentials.redact_echo(constraint.as_str()),
                ));
            }
            db.severity = SecureString::from(self.credentials.redact_echo(db.severity.as_str()));
        }
        error
    }

    /// Connect through the host (OPEN) to the server `cfg` names, secure the connection when `cfg`
    /// asks, and authenticate; a pooled connection the host hands back is already both.
    pub async fn connect(
        h: &'static Host,
        registry: &Arc<Registry<Statements>>,
        cfg: &Config,
        preferred: &AtomicUsize,
    ) -> Result<Client, Error> {
        let n = cfg.endpoints.len();
        let first = preferred.load(Ordering::Relaxed);
        let first = if first < n { first } else { 0 };
        // The one failure so far; once a second endpoint fails, the refusal text naming every
        // endpoint's cause, `; ` between them, built in the cold module.
        let mut failed: Option<(usize, Error)> = None;
        let mut joined: Option<String> = None;
        for i in std::iter::once(first).chain((0..n).filter(|i| *i != first)) {
            match Self::attempt(h, registry, cfg, &cfg.endpoints[i]).await {
                Ok(c) => {
                    preferred.store(i, Ordering::Relaxed);
                    return Ok(c);
                }
                Err(e) => {
                    if joined.is_none() {
                        let Some((first, cause)) = failed.take() else {
                            failed = Some((i, e));
                            continue;
                        };
                        joined = Some(named(None, &cfg.endpoints[first], &cause));
                    }
                    joined = Some(named(joined.take(), &cfg.endpoints[i], &e));
                }
            }
        }

        if let Some(joined) = joined {
            return Err(Error::new(Kind_::Connect(joined)));
        }
        Err(failed.map_or_else(|| config_err("no server to connect to"), |(_, e)| e))
    }

    /// One endpoint's connect: dial, secure, authenticate, check the session's kind. A failure
    /// closes the connection (never pooled).
    async fn attempt(
        h: &'static Host,
        registry: &Arc<Registry<Statements>>,
        cfg: &Config,
        endpoint: &Endpoint,
    ) -> Result<Client, Error> {
        let dial = if endpoint.unix || cfg.ssl == SslMode::Plain {
            Dial::Plain
        } else {
            Dial::Inband
        };
        let wire = Wire::open(&endpoint.address, dial, &endpoint.name)
            .await
            .map_err(|e| Error::connect(why(e)))?;
        let (mut c, known) = Self::over(h, registry, wire, cfg);
        match c.start(cfg, endpoint, dial, known).await {
            Ok(()) => Ok(c),
            Err(e) => {
                c.discard().await;
                Err(e)
            }
        }
    }

    /// A client over `wire`: a pooled connection takes back the statements this instance kept
    /// for it (IF §6.1 rule (b)); a new one starts empty.
    fn over(
        h: &'static Host,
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
        };
        (client, known)
    }

    /// The connection is bad: close it, never pooled.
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
            // OPEN(TLS_INBAND) answers fresh, or REUSED with TLS_DONE; a reused plaintext connection
            // that was never upgraded is refused (no plaintext continuation, round 29).
            if dial == Dial::Inband && !self.wire.tls_done() {
                return Err(tls_err(
                    "the host handed back a pooled connection without its TLS upgrade",
                ));
            }
            // A pooled connection the instance holds no state for (evicted, or never kept): the
            // server session's statements are unknown, so reset it in band before anything relies
            // on them (IF §6.1 rule (c)).
            if !known {
                self.batch_execute("DISCARD ALL").await?;
            }
            return Ok(());
        }
        self.handshake(cfg, endpoint).await?;
        self.authenticated = true;
        Ok(())
    }

    async fn handshake(&mut self, cfg: &Config, endpoint: &Endpoint) -> Result<(), Error> {
        if cfg.ssl != SslMode::Plain && !endpoint.unix {
            let mut out = BytesMut::new();
            frontend::ssl_request(&mut out);
            self.send(&out).await?;
            let answer = self.read_byte().await?;
            if answer != b'S' {
                return Err(declined_tls(&endpoint.address));
            }
            self.upgrade(endpoint).await?;
        }
        self.startup(cfg).await?;
        self.check_session_attrs(cfg).await
    }

    /// Secure the stream after the server's `S`: always verified against the host's trust store.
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
        if cfg.target_session_attrs != SessionAttrs::Any {
            let row = self.query_one("SHOW transaction_read_only", &[]).await?;
            let read_only: &str = row.try_get(0)?;
            match (cfg.target_session_attrs, read_only) {
                (SessionAttrs::ReadWrite, "on") => {
                    return Err(Error::connect(
                        "target_session_attrs=read-write refused this server: it does not allow \
                         writes (transaction_read_only is on)",
                    ));
                }
                (SessionAttrs::ReadOnly, "off") => {
                    return Err(Error::connect(
                        "target_session_attrs=read-only refused this server: it is not read-only \
                         (transaction_read_only is off)",
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn startup(&mut self, cfg: &Config) -> Result<(), Error> {
        let mut params: Vec<(&str, &str)> = vec![("client_encoding", "UTF8"), ("user", &cfg.user)];
        if let Some(db) = &cfg.dbname {
            params.push(("database", db));
        }
        if let Some(o) = &cfg.options {
            params.push(("options", o));
        }
        // Every 1.6.0 connection names itself, so the 1.5.5 data step's live-writer check
        // (`crate::migrate`) never counts one; a url's own application_name is kept as given.
        params.push((
            "application_name",
            cfg.application_name.as_deref().unwrap_or(APPLICATION_NAME),
        ));
        let mut out = BytesMut::new();
        frontend::startup_message(params.iter().copied(), &mut out).map_err(parse_err)?;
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
                    let message = password()?.pg_password_message().map_err(auth_err)?;
                    self.send_sealed(message).await?;
                    authenticated = true;
                }
                Message::AuthenticationMd5Password(b) => {
                    let message = password()?
                        .pg_md5_message(self.h, &cfg.user, b.salt())
                        .map_err(auth_err)?;
                    self.send_sealed(message).await?;
                    authenticated = true;
                }
                Message::AuthenticationSasl(b) => {
                    let mut scram = false;
                    let mut mechs = b.mechanisms();
                    while let Some(m) = mechs.next().map_err(parse_err)? {
                        scram |= m == sasl::SCRAM_SHA_256;
                    }
                    if !scram {
                        return Err(auth_err("unsupported SASL mechanism"));
                    }
                    let password = password()?;
                    if !password.floor().allows(PgAuth::ScramSha256) {
                        return Err(auth_err("require_auth does not allow SCRAM-SHA-256"));
                    }

                    // `n,,n=,r=<nonce>`, written inline: the bare message is its tail after `n,,`.
                    let nonce = pg_scram_nonce(self.h).map_err(auth_err)?;
                    let mut client_first = [0u8; 32];
                    client_first[..8].copy_from_slice(b"n,,n=,r=");
                    client_first[8..].copy_from_slice(nonce.as_bytes());
                    let first = std::str::from_utf8(&client_first)
                        .map_err(|_| auth_err("malformed SCRAM nonce"))?;
                    let first_bare = &first[3..];
                    let mut out = BytesMut::new();
                    frontend::sasl_initial_response(
                        sasl::SCRAM_SHA_256,
                        first.as_bytes(),
                        &mut out,
                    )
                    .map_err(parse_err)?;
                    self.send(&out).await?;
                    let Message::AuthenticationSaslContinue(cont) = self.read_auth().await? else {
                        return Err(parse_err("unexpected message during SASL"));
                    };
                    let server_first = scram_server_first(cont.data())?;
                    let (message, link) = password
                        .pg_scram_sha256_postgres(self.h, first_bare, server_first, b"n,,")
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
                Message::NoticeResponse(_) => {}
                _ => {
                    return Err(auth_err("unsupported authentication method"));
                }
            }
        }
        loop {
            match self.read().await? {
                Message::ReadyForQuery(_) => return Ok(()),
                Message::BackendKeyData(body) => self.cache().backend_pid = Some(body.process_id()),
                Message::ErrorResponse(e) => return Err(self.response(&e)),
                _ => {}
            }
        }
    }
    pub(crate) fn native_pid(&self) -> Option<i32> {
        self.cache().backend_pid
    }

    /// An authentication message, a server failure answered as one.
    async fn read_auth(&mut self) -> Result<Message, Error> {
        match self.read().await? {
            Message::ErrorResponse(e) => Err(self.response(&e)),
            m => Ok(m),
        }
    }

    /// Whether the session is idle and whole: fit to be kept for the next op.
    #[must_use]
    pub(crate) fn is_idle(&self) -> bool {
        self.at_ready && self.status == b'I' && !self.rollback_pending && self.buf.is_empty()
    }

    /// The op is done with the connection: CLOSE it, pooled (with this instance's statements put back
    /// for its pooled-connection id) if the session is idle and whole, else dropped.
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

    async fn send(&mut self, bytes: &[u8]) -> Result<(), Error> {
        #[cfg(test)]
        SENDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.at_ready = false;
        self.wire.write_all(bytes).await.map_err(|e| io_err(why(e)))
    }

    /// A credential-bearing frame: wiped when it drops (the host zeroes its copy of the step).
    async fn send_sealed(&mut self, message: SecureVec) -> Result<(), Error> {
        #[cfg(test)]
        SENDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
            // What the server sent may echo a credential: wipe the staging buffer, not just empty it.
            zeroize::Zeroize::zeroize(i);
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

    /// The next message the server sent; asynchronous notices and parameter changes skipped.
    async fn read(&mut self) -> Result<Message, Error> {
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
                    Message::ParameterStatus(_)
                    | Message::NoticeResponse(_)
                    | Message::NotificationResponse(_),
                ) => {}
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

    /// Read to `ReadyForQuery`, after a failure.
    async fn drain(&mut self) -> Result<(), Error> {
        loop {
            if let Message::ReadyForQuery(_) = self.read().await? {
                return Ok(());
            }
        }
    }

    /// Roll back a transaction dropped uncommitted.
    async fn settle(&mut self) -> Result<(), Error> {
        if std::mem::take(&mut self.rollback_pending) {
            self.simple("ROLLBACK").await?;
        }
        Ok(())
    }

    async fn simple(&mut self, sql: &str) -> Result<(), Error> {
        let mut out = BytesMut::new();
        frontend::query(sql, &mut out).map_err(parse_err)?;
        self.send(&out).await?;
        self.read_simple().await
    }

    /// A simple query's answer: everything to its `ReadyForQuery`, the first failure kept.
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

    /// Run `sql` (one or more statements, no parameters) through the simple query protocol.
    pub async fn batch_execute(&mut self, sql: &str) -> Result<(), Error> {
        self.settle().await?;
        self.simple(sql).await
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.statements
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Run one statement with `params`: its rows go to `rows`, and the rows it affected are
    /// returned. A statement the connection has prepared runs in one round trip; one it has not
    /// is prepared first.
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
            Err(e) if is_stale_statement(&e) => {
                if e.code().map(SqlState::code) == Some("26000") {
                    self.cache().forget_all();
                } else {
                    self.cache().forget(sql);
                }
                if !(self.at_ready && self.status == b'I') {
                    return Err(e);
                }
                let stmt = self.prepare(sql).await?;
                self.bind_execute(&stmt, params, rows).await
            }
            r => r,
        }
    }

    /// Prepare `sql` under a new name (the parameter and column types: one round trip, which also
    /// closes the statements the cache dropped) and cache it.
    async fn prepare(&mut self, sql: &str) -> Result<Arc<Statement>, Error> {
        let next = {
            let mut c = self.cache();
            c.next += 1;
            c.next
        };
        // A statement is named once, when its SQL text is first prepared on this connection.
        let name = crate::cold::rendered(&format_args!("s{next}"));
        let mut tail = BytesMut::new();
        frontend::parse(&name, sql, std::iter::empty(), &mut tail).map_err(parse_err)?;
        frontend::describe(b'S', &name, &mut tail).map_err(parse_err)?;
        frontend::sync(&mut tail);
        let mut out = BytesMut::new();
        for old in std::mem::take(&mut self.cache().closing) {
            frontend::close(b'S', &old.name, &mut out).map_err(parse_err)?;
        }
        out.extend_from_slice(&tail);
        self.send(&out).await?;
        // A statement's parameter types and columns are kept once, when its SQL text is first
        // prepared on this connection: each is the exact collection the statement keeps.
        let mut types: Vec<Type> = Vec::new();
        let mut columns: Vec<Column> = Vec::new();
        loop {
            match self.read().await? {
                Message::CloseComplete | Message::ParseComplete | Message::NoData => {}
                Message::ParameterDescription(p) => {
                    types = p
                        .parameters()
                        .map(|oid| Ok(type_of(oid)))
                        .collect()
                        .map_err(parse_err)?;
                }
                Message::RowDescription(r) => {
                    // A column's name is kept once, when its statement is first prepared.
                    columns = r
                        .fields()
                        .map(|f| {
                            Ok(Column {
                                name: crate::cold::owned(f.name()),
                                type_: type_of(f.type_oid()),
                            })
                        })
                        .collect()
                        .map_err(parse_err)?;
                }
                Message::ErrorResponse(e) => {
                    let err = self.response(&e);

                    let _ = self.drain().await;
                    return Err(err);
                }
                Message::ReadyForQuery(_) => break,
                _ => return Err(parse_err("unexpected message")),
            }
        }
        let stmt = Arc::new(Statement {
            name,
            types,
            columns: columns.into(),
        });
        self.cache().insert(sql, stmt.clone());
        Ok(stmt)
    }

    /// Run the prepared `stmt` with `params` (one round trip): its rows go to `rows`, and the
    /// rows it affected are returned. A failed run leaves `rows` empty.
    async fn bind_execute<R: Rows, P: Params + ?Sized>(
        &mut self,
        stmt: &Statement,
        params: &P,
        rows: &mut R,
    ) -> Result<u64, Error> {
        let mut out = BytesMut::new();
        encode_bind(stmt, params, &mut out)?;
        self.send(&out).await?;
        self.read_bound(&stmt.columns, rows).await
    }

    /// A bound statement's answer, everything to its `ReadyForQuery`, the first failure kept: its
    /// rows go to `rows`, and the rows it affected are returned. A failed answer leaves `rows`
    /// empty.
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
                        // Every field's range is checked now; `Row::try_get` reads it again.
                        let mut fields = 0;
                        {
                            let mut it = body.ranges();
                            while it.next().map_err(parse_err)?.is_some() {
                                fields += 1;
                            }
                        }
                        rows.row(Row {
                            columns: columns.clone(),
                            body,
                            fields,
                        });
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

    /// Run `stmts` in order, as many as fit in one write ahead of reading their answers. The
    /// answers, one per statement sent, in order, are read with [`Client::answer`] and
    /// [`Client::row`] (they replace the previous pipeline's).
    ///
    /// The server sees exactly the messages, in exactly the order, that running each statement
    /// in turn would send (each statement keeps its own `Sync`); only the waiting differs. A caller
    /// therefore reads the answers in order and stops at the first failure or refusal, as it would
    /// have stopped running: inside a transaction, every statement after a server failure fails
    /// unexecuted, so the only extra work a pipelined caller can cause is the statements after a
    /// refusal the CALLER decides on a successful answer. Callers pipeline only statements whose
    /// running after such a refusal changes nothing the transaction keeps (it rolls back).
    ///
    /// A statement the connection has not prepared runs on its own (prepared first, as
    /// [`Client::query`] would). A statement that cannot be encoded answers its error and
    /// stops the pipeline there, unsent, as running it would; no later statement is sent or
    /// answers (reading past the last answer finds none). Requests in flight together stay under
    /// [`PIPELINE_BYTES`], so a write never waits on a server that is itself waiting for its
    /// answers to be read.
    pub(crate) async fn pipeline<Q: Query>(&mut self, stmts: &mut (dyn Iterator<Item = Q> + Send)) {
        // The connection's buffers, out of `self` while the pipeline runs on it.
        let mut s = std::mem::take(&mut self.scratch);
        s.answers.clear();
        s.rows.clear();
        s.owed = 0;
        s.sent.clear();
        self.pipeline_into(&mut s, stmts).await;
        s.sent.clear();
        self.scratch = s;
    }

    async fn pipeline_into<Q: Query>(
        &mut self,
        s: &mut Scratch,
        stmts: &mut (dyn Iterator<Item = Q> + Send),
    ) {
        if let Err(e) = self.settle().await {
            // Running in turn stops at the first statement's settle.
            s.answers.push_back(Err(e));
            return;
        }
        let mut out = BytesMut::new();
        for stmt in stmts {
            let (sql, prepared) = match stmt.sql() {
                Sql::Simple(sql) => (sql, None),
                Sql::Bound(sql) => {
                    let cached = self.cache().get(sql);
                    match cached {
                        Some(p) => (sql, Some(p)),
                        None => {
                            // Not prepared here yet: flush, then prepare and run it on its own.
                            if !self.flush_pipeline(&mut out, s).await {
                                return;
                            }
                            let start = s.rows.len();
                            let ran = self
                                .run(
                                    sql,
                                    &stmt,
                                    &mut Queued {
                                        rows: &mut s.rows,
                                        start,
                                    },
                                )
                                .await;
                            let failed = ran.is_err();
                            let count = s.rows.len() - start;
                            s.answers.push_back(ran.map(|n| (count, n)));
                            if failed {
                                // Running in turn stops here: nothing after it is sent.
                                return;
                            }
                            continue;
                        }
                    }
                }
            };
            let base = out.len();
            let encoded = match &prepared {
                None => frontend::query(sql, &mut out).map_err(parse_err),
                Some(p) => encode_bind(p, &stmt, &mut out),
            };
            if let Err(e) = encoded {
                out.truncate(base);
                if self.flush_pipeline(&mut out, s).await {
                    s.answers.push_back(Err(e));
                }
                return;
            }
            if base > 0 && out.len() > PIPELINE_BYTES {
                // Over the bound with this statement: send the batch before it, then start the
                // next batch with it.
                let tail = out.split_off(base);
                if !self.flush_pipeline(&mut out, s).await {
                    return;
                }
                out = tail;
            }
            s.sent.push((sql, prepared));
        }
        self.flush_pipeline(&mut out, s).await;
    }

    /// Send the batch in `out` and read its answers onto `s`. `false`: the connection failed (its
    /// later answers are not read; the session is no longer whole).
    async fn flush_pipeline(&mut self, out: &mut BytesMut, s: &mut Scratch) -> bool {
        if s.sent.is_empty() {
            return true;
        }
        if let Err(e) = self.send(&out[..]).await {
            s.sent.clear();
            s.answers.push_back(Err(e));
            return false;
        }
        out.clear();
        for (sql, prepared) in s.sent.drain(..) {
            // Until this answer's `ReadyForQuery`, the session is not at rest: more is owed.
            self.at_ready = false;
            let answer = match &prepared {
                None => self.read_simple().await.map(|()| (0, 0)),
                Some(stmt) => {
                    let start = s.rows.len();
                    let ran = self
                        .read_bound(
                            &stmt.columns,
                            &mut Queued {
                                rows: &mut s.rows,
                                start,
                            },
                        )
                        .await;
                    if let Err(e) = &ran {
                        if is_stale_statement(e) {
                            if e.code().map(SqlState::code) == Some("26000") {
                                self.cache().forget_all();
                            } else {
                                self.cache().forget(sql);
                            }
                        }
                    }
                    let count = s.rows.len() - start;
                    ran.map(|n| (count, n))
                }
            };
            // An answer cut short (I/O, a malformed message) leaves the session unread.
            let whole = answer.is_ok() || self.at_ready;
            s.answers.push_back(answer);
            if !whole {
                return false;
            }
        }
        true
    }

    /// The last pipeline's next answer: how many rows it carries (taken with [`Client::row`]) and
    /// how many rows it affected. The previous answer's rows not taken are dropped first. None:
    /// every answer was read (or the pipeline stopped before this statement).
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

    /// The next row of the answer last read ([`Client::answer`]), if it has one left.
    pub(crate) fn row(&mut self) -> Option<Row> {
        let s = &mut self.scratch;
        if s.owed == 0 {
            return None;
        }
        s.owed -= 1;
        s.rows.pop_front()
    }

    /// Forget the last pipeline's answers not yet read.
    pub(crate) fn forget_answers(&mut self) {
        let s = &mut self.scratch;
        s.answers.clear();
        s.rows.clear();
        s.owed = 0;
    }

    /// The rows `sql` answers, held by the connection until its next query.
    pub async fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<&[Row], Error> {
        let mut rows = std::mem::take(&mut self.scratch.queried);
        rows.clear();
        let ran = self.run(sql, params, &mut rows).await;
        self.scratch.queried = rows;
        ran?;
        Ok(&self.scratch.queried)
    }

    /// How many rows `sql` affected.
    pub async fn execute(&mut self, sql: &str, params: &[Param<'_>]) -> Result<u64, Error> {
        self.run(sql, params, &mut Discard).await
    }

    /// The one row `sql` answers.
    pub async fn query_one(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Row, Error> {
        let mut rows = First::default();
        self.run(sql, params, &mut rows).await?;
        match rows {
            First {
                row: Some(row),
                count: 1,
            } => Ok(row),
            _ => Err(Error::new(Kind_::RowCount)),
        }
    }

    /// The row `sql` answers, if one.
    pub async fn query_opt(
        &mut self,
        sql: &str,
        params: &[Param<'_>],
    ) -> Result<Option<Row>, Error> {
        let mut rows = First::default();
        self.run(sql, params, &mut rows).await?;
        match rows.count {
            0 | 1 => Ok(rows.row),
            _ => Err(Error::new(Kind_::RowCount)),
        }
    }

    /// Begin a READ COMMITTED transaction, with `then` pipelined behind the `BEGIN` inside it:
    /// the transaction, whose next answers ([`Transaction::answer`]) are those to `then`. A failed
    /// `BEGIN` is the error, and no transaction is open.
    pub(crate) async fn transaction_then<'s>(
        &mut self,
        then: &mut (dyn Iterator<Item = Stmt<'s>> + Send),
    ) -> Result<Transaction<'_>, Error> {
        self.pipeline(&mut std::iter::once(Stmt::Simple(begin_sql())).chain(then))
            .await;
        self.answer().unwrap_or(Err(Error::new(Kind_::Closed)))?;
        Ok(Transaction {
            client: self,
            done: false,
        })
    }
}

/// The most request bytes a pipeline keeps in flight ahead of reading answers: well under the
/// socket buffering between the store and the server, so a write always completes even while the
/// server waits for its own answers to be read.
const PIPELINE_BYTES: usize = 8 * 1024;

/// What a parameter's conversion answers ([`ToSql::to_sql_checked`]).
pub(crate) type Converted =
    Result<postgres_types::IsNull, Box<dyn std::error::Error + Sync + Send>>;

/// A statement's parameters, handed to the encoder one at a time: a parameter can be made from
/// the caller's own data at that moment (a digest, a number) instead of living in a list.
pub(crate) trait Params {
    /// How many parameters the statement takes.
    fn count(&self) -> usize;
    /// Hand parameter `k` (below [`Params::count`]) to `to`, answering what it answers.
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

/// A statement's text, and how it runs.
#[derive(Clone, Copy)]
pub(crate) enum Sql {
    /// A simple query ([`Client::batch_execute`]); it takes no parameters.
    Simple(&'static str),
    /// A statement bound to its parameters ([`Client::query`]).
    Bound(&'static str),
}

/// One statement of a [`Client::pipeline`]: its text and its parameters.
pub(crate) trait Query: Params {
    /// The statement's text, and how it runs.
    fn sql(&self) -> Sql;
}

/// A statement given by its text and a parameter list.
#[derive(Clone, Copy)]
pub(crate) enum Stmt<'a> {
    /// A simple query ([`Client::batch_execute`]).
    Simple(&'static str),
    /// A statement with parameters ([`Client::query`]).
    Query(&'static str, &'a [Param<'a>]),
}

impl Params for Stmt<'_> {
    fn count(&self) -> usize {
        match self {
            Self::Simple(_) => 0,
            Self::Query(_, params) => params.len(),
        }
    }
    fn put(&self, k: usize, to: &mut dyn FnMut(Param<'_>) -> Converted) -> Converted {
        match self {
            Self::Simple(_) => Ok(postgres_types::IsNull::Yes),
            Self::Query(_, params) => params.put(k, to),
        }
    }
}

impl Query for Stmt<'_> {
    fn sql(&self) -> Sql {
        match self {
            Self::Simple(sql) => Sql::Simple(sql),
            Self::Query(sql, _) => Sql::Bound(sql),
        }
    }
}

/// Bind `params` to the prepared `stmt` and execute it, onto `out`: Bind, Execute, Sync.
fn encode_bind<P: Params + ?Sized>(
    stmt: &Statement,
    params: &P,
    out: &mut BytesMut,
) -> Result<(), Error> {
    let types = &stmt.types;
    let count = params.count();
    if types.len() != count {
        return Err(Error::new(Kind_::Parameters(types.len(), count)));
    }
    // The parameter whose conversion failed; its error comes back as the bind's own.
    let mut failed: Option<usize> = None;
    let bound = frontend::bind(
        "",
        &stmt.name,
        std::iter::repeat_n(1_i16, count),
        types.iter().enumerate(),
        |(k, ty), buf| match params.put(k, &mut |p| p.to_sql_checked(ty, buf)) {
            Ok(postgres_types::IsNull::No) => Ok(postgres_protocol::IsNull::No),
            Ok(postgres_types::IsNull::Yes) => Ok(postgres_protocol::IsNull::Yes),
            Err(e) => {
                failed = Some(k);
                Err(e)
            }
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

fn type_of(oid: u32) -> Type {
    if let Some(ty) = Type::from_oid(oid) {
        return ty;
    }
    Type::new(
        crate::cold::rendered(&oid),
        oid,
        Kind::Simple,
        String::new(),
    )
}

/// Where a statement's rows go: [`Client::query`] keeps them all, [`Client::execute`] none, and
/// [`Client::query_one`] / [`Client::query_opt`] the first and a count.
trait Rows {
    fn row(&mut self, row: Row);
    /// The run failed: forget the rows it sent.
    fn clear(&mut self);
}

impl Rows for Vec<Row> {
    fn row(&mut self, row: Row) {
        self.push(row);
    }
    fn clear(&mut self) {
        Vec::clear(self);
    }
}

/// One pipelined answer's rows, appended to the connection's row queue after `start`.
struct Queued<'a> {
    rows: &'a mut VecDeque<Row>,
    start: usize,
}

impl Rows for Queued<'_> {
    fn row(&mut self, row: Row) {
        self.rows.push_back(row);
    }
    fn clear(&mut self) {
        self.rows.truncate(self.start);
    }
}

/// The rows are not wanted.
struct Discard;

impl Rows for Discard {
    fn row(&mut self, _: Row) {}
    fn clear(&mut self) {}
}

/// The first row, and how many came.
#[derive(Default)]
struct First {
    row: Option<Row>,
    count: usize,
}

impl Rows for First {
    fn row(&mut self, row: Row) {
        self.count += 1;
        if self.row.is_none() {
            self.row = Some(row);
        }
    }
    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Test-only: frontend writes, one per round trip's request half (a pipelined batch is one write).
#[cfg(test)]
pub(crate) static SENDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Begin with an explicit isolation level and operation timeouts, independent of DSN defaults.
#[must_use]
fn begin_sql() -> &'static str {
    "BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL lock_timeout = '30s'; SET LOCAL idle_in_transaction_session_timeout = '60s'"
}

/// A transaction; rolled back unless committed.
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

    /// Commit.
    pub async fn commit(mut self) -> Result<(), Error> {
        self.done = true;
        self.client.batch_execute("COMMIT").await
    }

    /// [`Client::batch_execute`] inside the transaction.
    pub async fn batch_execute(&mut self, sql: &str) -> Result<(), Error> {
        self.client.batch_execute(sql).await
    }

    /// [`Client::pipeline`] inside the transaction.
    pub(crate) async fn pipeline<Q: Query>(&mut self, stmts: &mut (dyn Iterator<Item = Q> + Send)) {
        self.client.pipeline(stmts).await;
    }

    /// [`Client::answer`] inside the transaction.
    pub(crate) fn answer(&mut self) -> Option<Result<(usize, u64), Error>> {
        self.client.answer()
    }

    /// [`Client::row`] inside the transaction.
    pub(crate) fn row(&mut self) -> Option<Row> {
        self.client.row()
    }

    /// [`Client::forget_answers`] inside the transaction.
    pub(crate) fn forget_answers(&mut self) {
        self.client.forget_answers();
    }

    /// [`Client::query`] inside the transaction.
    pub async fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<&[Row], Error> {
        self.client.query(sql, params).await
    }

    /// [`Client::execute`] inside the transaction.
    pub async fn execute(&mut self, sql: &str, params: &[Param<'_>]) -> Result<u64, Error> {
        self.client.execute(sql, params).await
    }

    /// [`Client::query_one`] inside the transaction.
    pub async fn query_one(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Row, Error> {
        self.client.query_one(sql, params).await
    }

    /// [`Client::query_opt`] inside the transaction.
    pub async fn query_opt(
        &mut self,
        sql: &str,
        params: &[Param<'_>],
    ) -> Result<Option<Row>, Error> {
        self.client.query_opt(sql, params).await
    }
}

#[cfg(test)]
#[path = "tests/pgwire.rs"]
mod tests;
