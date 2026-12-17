// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The Postgres frontend protocol over the host's connector: a small async client whose every byte
//! goes through the op's one connection ([`Wire`], the host's Need steps), so this store opens no
//! socket of its own.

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
use busbar_plugin_sdk::typed::Ctx;

// The protocol codec: the messages this store reads and writes, and nothing of authentication
// (the host holds that crypto).
pub(crate) mod backend;
pub(crate) mod frontend;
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
         anyone, which busbar never does. The accepted sslmode values are verify-full, verify-ca and \
         require: set sslmode=require (busbar verifies the server against \
         advanced.tls), or set sslmode=disable and accept plaintext explicitly with \
         insecure_transport: {{ accept: plaintext, reason: \"<why>\" }} on this instance."
    )))
}

/// The failure of a TLS connect whose server answers the SSLRequest with `N` (BUSBAR-3142,
/// TRANSPORT-SECURITY-POLICY §5): no plaintext fallback, and the line that would accept it.
pub(crate) fn declined_tls(address: &str) -> Error {
    policy_err(format_args!(
        "error performing TLS handshake: BUSBAR-3142: the postgres server at {address} does not \
         offer TLS, and busbar connects only over verified TLS. Turn on TLS on the server, or set sslmode=disable and add this \
         line to this instance's block: insecure_transport: {{ accept: plaintext, reason: \
         \"<why this is acceptable>\" }}"
    ))
}

/// The failure of a TLS connect whose server answers the SSLRequest with neither `S` nor `N`
/// (libpq: an `E` is a server failure, reported, never a reason to retry without TLS).
pub(crate) fn ssl_request_failed(address: &str) -> Error {
    tls_err(format_args!(
        "the postgres server at {address} answered the TLS request with an error instead of \
         accepting or declining it"
    ))
}

/// Which kind of session a connect accepts (libpq's `target_session_attrs`): the others libpq has
/// are refused, `read-only` and the standby kinds too, since the store writes on every op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAttrs {
    /// Any server.
    Any,
    /// A server that accepts writes (`transaction_read_only` is off).
    ReadWrite,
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
    /// Public connection text and captured passwords in wiping buffers, including redaction aliases:
    /// one copy, shared with every connection's client.
    pub(crate) credentials: Arc<CredUrl>,
    pub dbname: Option<String>,
    /// What the connection names itself when the url names it: `busbar-1.6:<the url's
    /// application_name>` (none: [`APPLICATION_NAME`]).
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

/// The most a data row may declare (`32 MiB`), keeping large rows bounded near `ANSWER_MAX`.
const MAX_DATA_MESSAGE_LEN: u32 = 32 * 1024 * 1024;
/// The most a diagnostic or description frame may declare (`1 MiB`) after authentication.
const MAX_DIAGNOSTIC_MESSAGE_LEN: u32 = 1_048_576;
/// The most a message may declare in unit proof bounds: Postgres' 1 GiB ceiling plus length word.
#[cfg(test)]
const MAX_MESSAGE_LEN: u32 = (1 << 30) + 4;
const MAX_CONTROL_MESSAGE_LEN: u32 = 30_000;
/// Maximum consecutive asynchronous messages skipped in [`Client::read`] without making progress.
const MAX_ASYNC_MESSAGES: usize = 4096;
/// Maximum non-terminal messages accepted during startup before authentication completes or `ReadyForQuery`.
const MAX_STARTUP_MESSAGES: usize = 1024;
/// Maximum bytes retained per [`DbError`] field (`4 * MAX_ERROR_CHARS` plus redaction headroom).
const MAX_DB_ERROR_FIELD_BYTES: usize = 16 * 1024;

fn message_limit(tag: u8, authenticated: bool) -> u32 {
    if authenticated && tag == b'D' {
        MAX_DATA_MESSAGE_LEN
    } else if authenticated && matches!(tag, b'E' | b'N' | b'A' | b'd' | b'T') {
        MAX_DIAGNOSTIC_MESSAGE_LEN
    } else if authenticated && tag == b't' {
        // ParameterDescription: length word, u16 count, then one u32 OID per parameter.
        4 + 2 + 4 * u32::from(u16::MAX)
    } else {
        MAX_CONTROL_MESSAGE_LEN
    }
}

impl Config {
    /// Scrub a peer's echoed password using the captured wiping credential spellings.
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

/// Decode `bytes` straight into a bounded [`SecureString`] without unzeroized intermediate copies.
fn decode_error_field(bytes: &[u8]) -> SecureString {
    let bounded = &bytes[..bytes.len().min(MAX_DB_ERROR_FIELD_BYTES)];
    let mut len = 0usize;
    for chunk in bounded.utf8_chunks() {
        len += chunk.valid().len();
        if !chunk.invalid().is_empty() {
            len += '\u{fffd}'.len_utf8();
        }
    }
    let mut out = SecureString::with_capacity(len);
    for chunk in bounded.utf8_chunks() {
        out.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            out.push('\u{fffd}');
        }
    }
    out
}

impl DbError {
    fn parse(body: &ErrorResponseBody) -> Result<Self, Error> {
        let mut severity = SecureString::new();
        let mut code = SecureString::new();
        let mut message = SecureString::new();
        let mut constraint = None;
        let mut has_message = false;
        let mut fields = body.fields();
        while let Some(f) = fields.next().map_err(parse_err)? {
            // Only the fields kept here are converted; each moves straight into wiping custody
            // bounded to `MAX_DB_ERROR_FIELD_BYTES`.
            if !matches!(f.type_(), b'S' | b'C' | b'M' | b'n') {
                continue;
            }
            let v = decode_error_field(f.value_bytes());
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
    /// The transport policy refused the connection (BUSBAR-3142): the store's own text, which the
    /// operator acts on in the settings, never a server's.
    Policy(String),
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

    /// The transport policy refused the connect (BUSBAR-3142) on every endpoint it tried: a settings
    /// refusal, decided by the failure's kind and never by what any text contains.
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

/// One endpoint's failure added to the refusal that names every endpoint's cause.
fn named(text: Option<String>, ep: &Endpoint, e: &Error) -> String {
    crate::cold::named_failure(text, &ep.name, ep.port, &crate::render_pg_error(e))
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

/// The transport policy's refusal of one endpoint (BUSBAR-3142).
fn policy_err(e: impl fmt::Display) -> Error {
    Error::new(Kind_::Policy(crate::cold::rendered(&e)))
}

/// Every endpoint's failure so far, for the one error a connect answers when none connected.
struct Failures<'a> {
    /// The one failure so far, and the endpoint it names.
    first: Option<(&'a Endpoint, Error)>,
    /// Once a second endpoint fails: the refusal text naming every endpoint's cause, `; ` between
    /// them, built in the cold module.
    joined: Option<String>,
    /// Every endpoint so far failed on the transport policy: only then is the connect a settings
    /// refusal, whatever text any server sent.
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

    /// The connect's error: the one endpoint's own, or every endpoint's cause joined, a policy
    /// refusal only when each of them was one.
    fn refusal(self) -> Error {
        match (self.joined, self.first) {
            (Some(joined), _) if self.policy => Error::new(Kind_::Policy(joined)),
            (Some(joined), _) => Error::new(Kind_::Connect(joined)),
            (None, Some((_, e))) => e,
            (None, None) => config_err("no server to connect to"),
        }
    }
}

/// A parameter that could not be written: its position and why.
fn to_sql_err(i: usize, why: impl fmt::Display) -> Error {
    Error::new(Kind_::ToSql(i, crate::cold::rendered(&why)))
}

/// A column that could not be read as asked: its name and why.
fn from_sql_err(name: &str, why: impl fmt::Display) -> Error {
    Error::new(Kind_::FromSql(
        crate::cold::rendered(&name),
        crate::cold::rendered(&why),
    ))
}

/// A result column.
#[derive(Debug, Clone)]
pub struct Column {
    pub(crate) name: String,
    pub(crate) type_: Type,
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
        T::from_sql_nullable(raw).map_err(|e| from_sql_err(name, e))
    }

    /// Byte length of column `idx` when present and non-null.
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

    /// Raw wire bytes retained by this row's receive buffer slice.
    pub(crate) fn wire_bytes(&self) -> usize {
        self.body.buffer().len()
    }
}

/// A statement prepared on the connection: its name there, and what its Describe answered.
pub(crate) struct Statement {
    pub(crate) name: String,
    pub(crate) types: Vec<Type>,
    pub(crate) columns: Arc<[Column]>,
}

/// How many statements a connection keeps prepared: past it, the least recently run is closed
/// (the store's variable-arity batches would otherwise prepare one per batch size, without end).
pub(crate) const STATEMENTS_KEPT: usize = 256;

/// The connection's prepared statements, by SQL text. Kept WITH the connection (the wire's session:
/// a kept connection hands it to the next op, a new connection starts empty and a closed one takes
/// it along), so an entry names a statement that exists on exactly that server session. An entry
/// goes in only once the server answered its Parse (a failed Parse prepares nothing), and stays
/// across a rolled-back transaction (a prepared statement is not transactional).
#[derive(Default)]
pub(crate) struct Cache {
    pub(crate) by_sql: foldhash::HashMap<Arc<str>, (Arc<Statement>, u64)>,
    /// Each cached SQL text by its last use: the least recently run is the first entry.
    pub(crate) by_use: std::collections::BTreeMap<u64, Arc<str>>,
    /// The use clock (least recently run goes first) and the next statement's number.
    pub(crate) tick: u64,
    pub(crate) next: u64,
    /// Statements dropped from the cache whose Close goes out ahead of the next Parse.
    pub(crate) closing: Vec<Arc<Statement>>,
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
    /// Whether the last budgeted pipeline overflowed its row-retention budget.
    budget_overflowed: bool,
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
        self.budget_overflowed = false;
        // The room is kept with the connection, for up to `KEPT_SESSIONS` connections: an
        // unusually large answer does not keep its room past the op that needed it.
        self.answers.shrink_to(KEPT_ROWS);
        self.rows.shrink_to(KEPT_ROWS);
        self.sent.shrink_to(KEPT_ROWS);
        self.queried.shrink_to(KEPT_ROWS);
    }
}

/// The most entries each of a kept connection's answer buffers keeps room for between ops.
const KEPT_ROWS: usize = 1024;

/// [`Cache`], shared with the wire's session.
pub(crate) type Statements = Arc<Mutex<Cache>>;

impl Cache {
    fn get(&mut self, sql: &str) -> Option<Arc<Statement>> {
        let (s, used) = self.by_sql.get_mut(sql)?;
        // Consecutive uses of the same statement already have the right LRU order.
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
    h: Ctx<'static>,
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
    /// Row bytes the current call may still keep ([`RETAINED_MAX`], reset per query or pipeline).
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

/// The one SASL mechanism the store speaks.
const SCRAM_SHA_256: &str = "SCRAM-SHA-256";

/// A parameter.
pub type Param<'a> = &'a (dyn ToSql + Sync);

impl Client {
    pub(crate) fn response(&self, body: &ErrorResponseBody) -> Error {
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

    /// One endpoint's connect: dial, secure, authenticate, check the session's kind. A failure
    /// closes the connection (never pooled).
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
            // A pooled server may have changed role since it was dialed (a failover): judged again,
            // so a mismatch moves on to the next endpoint.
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
            // Only `N` declines TLS. Anything else (an `E` from a server that cannot start a
            // session, say too many clients) is that failure, not advice to go plaintext.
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
        // Every 1.6.0 connection's name starts with `busbar-1.6` (a url's own application_name
        // follows it, `busbar-1.6:<name>`), so the 1.5.5 data step's live-writer check
        // (`crate::migrate`) never counts one.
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
        let mut notices = 0usize;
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

                    // `n,,n=,r=<nonce>`, written inline: the bare message is its tail after `n,,`.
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
                Message::NoticeResponse => {
                    notices += 1;
                    if notices > MAX_STARTUP_MESSAGES {
                        return Err(parse_err("too many notice messages during startup"));
                    }
                }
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

    pub(crate) async fn send(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.at_ready = false;
        self.wire.write_all(bytes).await.map_err(|e| io_err(why(e)))
    }

    /// A credential-bearing frame: wiped when it drops (the host zeroes its copy of the step).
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
            // What the server sent may echo a credential: wipe the staging buffer, not just empty it.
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

    /// The next message the server sent; asynchronous notices and parameter changes skipped.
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

    /// Read to `ReadyForQuery`, after a failure.
    pub(crate) async fn drain(&mut self) -> Result<(), Error> {
        loop {
            if let Message::ReadyForQuery(_) = self.read().await? {
                return Ok(());
            }
        }
    }

    /// Roll back a transaction dropped uncommitted. A session the server last reported idle has none
    /// open (its `COMMIT` went out behind its statements, [`Transaction::committed`]): nothing is sent.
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

    /// Run `COMMIT` through the simple query protocol and require the server's `CommandComplete`
    /// tag to confirm `COMMIT` (PostgreSQL answers `COMMIT` in an aborted transaction with a
    /// `ROLLBACK` tag and no `ErrorResponse`).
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

    /// Run `sql` (one or more statements, no parameters) through the simple query protocol.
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

    /// Run the prepared `stmt` with `params` (one round trip): its rows go to `rows`, and the
    /// rows it affected are returned. A failed run leaves `rows` empty.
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

    /// Check native binary parameter lengths before any transaction write. A maximum generated
    /// name length can prove that a Bind fits; refusal uses this session's actual prepared name.
    /// Parse/Describe/Sync prepare the statement without executing it. A successful check says
    /// nothing about later allocation, server, transport or commit errors.
    pub(crate) async fn bind_representable(
        &mut self,
        sql: &str,
        lengths: &[usize],
        types: &[Type],
    ) -> Result<bool, Error> {
        // `prepare` names statements "s" followed by a decimal u64 (at most 20 digits).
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
                        let row = Row {
                            columns: columns.clone(),
                            body,
                            fields,
                        };
                        let size = row.wire_bytes();
                        // A row kept past the call's room fails it: the rest drain unkept.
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
        self.pipeline_budgeted(stmts, None).await;
    }

    pub(crate) async fn pipeline_budgeted<Q: Query>(
        &mut self,
        stmts: &mut (dyn Iterator<Item = Q> + Send),
        mut budget: Option<ReadBudget>,
    ) {
        // The connection's buffers, out of `self` while the pipeline runs on it.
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
            // Running in turn stops at the first statement's settle.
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
                            // Not prepared here yet: flush, then prepare and run it on its own.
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
                                stmt_rows: 0,
                            };
                            let ran = self.run(sql, &stmt, &mut queued).await;
                            let stmt_rows = queued.stmt_rows;
                            if let Some(b) = budget.as_mut() {
                                b.finish_bound(ran.is_ok(), stmt_rows, &mut s.rows);
                            }
                            let failed = ran.is_err();
                            let count = s.rows.len().saturating_sub(start);
                            s.answers.push_back(ran.map(|n| (count, n)));
                            if failed || budget.as_ref().is_some_and(ReadBudget::stop_sending) {
                                // Running in turn stops here: nothing after it is sent.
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
            if base > 0 && out.0.len() > PIPELINE_BYTES {
                // Over the bound with this statement: send the batch before it, then start the
                // next batch with it.
                if !self.flush_pipeline_prefix(&mut out, base, s, budget).await
                    || budget.as_ref().is_some_and(ReadBudget::stop_sending)
                {
                    out.0.clear();
                    return;
                }
            }
            s.sent.push((sql, prepared));
        }
        self.flush_pipeline(&mut out, s, budget).await;
    }

    /// Send the batch in `out` and read its answers onto `s`. `false`: the connection failed (its
    /// later answers are not read; the session is no longer whole).
    async fn flush_pipeline(
        &mut self,
        out: &mut Outgoing,
        s: &mut Scratch,
        budget: &mut Option<ReadBudget>,
    ) -> bool {
        let bytes = out.0.len();
        self.flush_pipeline_prefix(out, bytes, s, budget).await
    }

    /// Send and consume only the prefix belonging to the pending batch; retain the next statement.
    /// `false`: the connection failed or a statement in the batch returned an error (do not send
    /// subsequent statements).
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
            // Until this answer's `ReadyForQuery`, the session is not at rest: more is owed.
            self.at_ready = false;
            let answer = match &prepared {
                None => {
                    let ran = self.read_simple().await;
                    if let Some(b) = budget.as_mut() {
                        b.record_simple(s.rows.len());
                    }
                    ran.map(|()| (0, 0))
                }
                Some(stmt) => {
                    let start = s.rows.len();
                    let mut queued = Queued {
                        rows: &mut s.rows,
                        start,
                        budget: budget.as_mut(),
                        stmt_rows: 0,
                    };
                    let ran = self.read_bound(&stmt.columns, &mut queued).await;
                    let stmt_rows = queued.stmt_rows;
                    if let Some(b) = budget.as_mut() {
                        b.finish_bound(ran.is_ok(), stmt_rows, &mut s.rows);
                    }
                    if let Err(e) = &ran {
                        self.invalidate_if_stale(sql, e);
                    }
                    let count = s.rows.len().saturating_sub(start);
                    ran.map(|n| (count, n))
                }
            };
            // An answer cut short (I/O, a malformed message) leaves the session unread.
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

    /// The rows `sql` answers, held by the connection until its next query.
    pub async fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<&[Row], Error> {
        let mut rows = std::mem::take(&mut self.scratch.queried);
        rows.clear();
        self.retain_room = RETAINED_MAX;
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

    /// Begin a READ COMMITTED transaction, with `then` pipelined behind the `BEGIN` inside it:
    /// the transaction, whose next answers ([`Transaction::answer`]) are those to `then`. A failed
    /// `BEGIN` is the error, and no transaction is open.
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

/// The most request bytes a pipeline keeps in flight ahead of reading answers: well under the
/// socket buffering between the store and the server, so a write always completes even while the
/// server waits for its own answers to be read.
const PIPELINE_BYTES: usize = 8 * 1024;

/// What a parameter's conversion answers ([`ToSql::to_sql_checked`]).
pub(crate) type Converted = Result<IsNull, crate::pgtypes::BoxError>;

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

/// A transaction's pipeline: its `BEGIN`, then the caller's statements.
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

/// Request bytes on their way out. They carry the op's keys and values, which the store holds
/// only in wiping storage, so what is cut from this buffer, and what is left in it when it
/// drops, is wiped first.
#[derive(Default)]
struct Outgoing(SecureVec);

impl Outgoing {
    /// Wipe and drop everything from `at` on.
    fn cut(&mut self, at: usize) {
        self.0.truncate(at);
    }
}

/// The exact declared Bind length used by `frontend::bind` in `encode_bind`: four length
/// bytes, empty portal terminator, statement terminator, three u16 counts, one binary
/// result format, and one binary format plus i32 length for each non-null parameter.
/// Native statements use no null parameters. Both parameter lengths and the complete
/// declared frame must fit signed i32; the format/parameter counts must fit u16.
/// This is the frontend representation, independent of the receive-message policy.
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

/// Bind `params` to the prepared `stmt` and execute it, onto `out`: Bind, Execute, Sync.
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
    // The parameter whose conversion failed; its error comes back as the bind's own.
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

/// Where a statement's rows go: [`Client::query`] keeps them all, [`Client::execute`] none, and
/// [`Client::query_one`] the first and a count.
trait Rows {
    /// Take a row; whether it is kept (charged against the call's [`RETAINED_MAX`]).
    fn row(&mut self, row: Row) -> bool;
    /// The run failed: forget the rows it sent.
    fn clear(&mut self);
}

/// The most received row bytes one call (a query or a pipeline) keeps: far above any answer the
/// store asks for (a 16 MiB page or read, a migration page), so only a server that ignores the
/// statement's own bounds reaches it, and it fails the call instead of exhausting the host.
const RETAINED_MAX: usize = 128 << 20;
const OVER_RETAINED: &str = "the server answered more rows than the store keeps for one call";

impl Rows for Vec<Row> {
    fn row(&mut self, row: Row) -> bool {
        self.push(row);
        true
    }
    fn clear(&mut self) {
        Vec::clear(self);
    }
}

/// Streaming row-retention budget for a pipelined READ.
///
/// Leading `skip` statements (BEGIN, Durable, locks, Bind, Now) are control rows and always
/// retained. Every subsequent bound statement (`GET`) is charged against both the READ answer
/// framing ceiling (`answer_limit`) and a retained wire-byte ceiling (`retained_limit`). On
/// overflow, previously retained value rows are released immediately and subsequent value rows
/// are discarded while in-flight answers drain to `ReadyForQuery`.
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

    fn record_simple(&mut self, rows_len: usize) {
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
        let value_len = row.field_len(2).unwrap_or_else(|| row.wire_bytes());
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

    fn finish_bound(&mut self, ok: bool, stmt_rows: usize, rows: &mut VecDeque<Row>) {
        if self.seen < self.skip {
            self.seen += 1;
            self.prefix_rows = rows.len();
            return;
        }
        self.seen += 1;
        if ok && !self.overflowed && stmt_rows == 0 {
            let rec = busbar_plugin_sdk::typed::store::room(self.value_rec_overhead);
            if let Some(next_answer) = self
                .answer_used
                .checked_add(rec)
                .filter(|&total| total <= self.answer_limit)
            {
                self.answer_used = next_answer;
            } else {
                self.overflow(rows);
            }
        }
    }

    fn overflow(&mut self, rows: &mut VecDeque<Row>) {
        self.overflowed = true;
        self.retained_bytes = 0;
        rows.truncate(self.prefix_rows);
    }
}

/// One pipelined answer's rows, appended to the connection's row queue after `start`.
struct Queued<'a> {
    rows: &'a mut VecDeque<Row>,
    start: usize,
    budget: Option<&'a mut ReadBudget>,
    stmt_rows: usize,
}

impl Rows for Queued<'_> {
    fn row(&mut self, row: Row) -> bool {
        self.stmt_rows += 1;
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

/// The rows are not wanted.
struct Discard;

impl Rows for Discard {
    fn row(&mut self, _: Row) -> bool {
        false
    }
    fn clear(&mut self) {}
}

/// The first row, and how many came.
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

/// Begin with an explicit isolation level, operation timeouts and synchronous commit, independent
/// of DSN and server defaults: one simple query.
#[must_use]
fn begin_sql() -> &'static str {
    "BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL lock_timeout = '30s'; SET LOCAL idle_in_transaction_session_timeout = '60s'; SET LOCAL synchronous_commit = on"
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
        self.client.commit_simple().await
    }

    /// The transaction's `COMMIT` went out as the last statement of its pipeline: its answer,
    /// which is the pipeline's last (answers not read before it are dropped). Only a transaction
    /// that wrote nothing commits this way: the server has committed before the caller judged
    /// any answer. A pipeline that stopped early ends in its failure, and the transaction stays
    /// open to be rolled back. An unread answer's failure is the error: a `COMMIT` in an aborted
    /// transaction answers its `ROLLBACK` without one, so the last answer alone would hide it.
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

    /// [`Client::query`] inside the transaction.
    pub async fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<&[Row], Error> {
        self.client.query(sql, params).await
    }

    /// [`Client::execute`] inside the transaction.
    pub async fn execute(&mut self, sql: &str, params: &[Param<'_>]) -> Result<u64, Error> {
        self.client.execute(sql, params).await
    }
}

#[cfg(test)]
#[path = "tests/pgwire.rs"]
mod tests;
