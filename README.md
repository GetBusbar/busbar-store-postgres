<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-store-postgres

First-party signed kind:store plugin cdylib: the Postgres backend for busbar's durable governance store, exported over the store C ABI. Drop the built library into the plugins folder and set store.module: postgres to share virtual keys, budgets, and usage across a fleet of busbar nodes.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `store` | `postgres` | `busbar-store-postgres-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

**This plugin's version: v1.6.0.** (Independently versioned from busbar
itself — see [Versioning](#versioning) below.)

[![Release](https://img.shields.io/github/v/release/GetBusbar/busbar-store-postgres)](https://github.com/GetBusbar/busbar-store-postgres/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

The first-party, signed `kind: store` plugin for
[busbar](https://getbusbar.com): the Postgres backend for busbar's
durable governance store, exported over the store C ABI. Drop the built
`.so`/`.dylib`/`.dll` into the engine's plugins folder and set
`store: { module: postgres, settings: { url: "postgres://..." } }`; the
engine loads it in-process at boot. A database on a private address also takes
`private_reach: ["tcp://db.internal:5432"]` beside `module` (see `url` below).
One Postgres behind a fleet of busbar nodes means every record core
commits through the store kind is shared across the cluster instead of
siloed per node.

### Versioning

This plugin is versioned **independently of busbar** — `v1.6.0` here says
nothing about which busbar release it is. Compatibility with busbar is
stated separately: **requires busbar 1.6.0+** (the release whose store
kind this crate implements: opaque `read`, `scan`, `commit`, `clock` and
`info`). Pin both versions
explicitly in production; do not assume they move together.

### Upgrading an existing database

**Connection settings also need review before upgrading.** Positive
`keepalives_idle` (other than `60`), positive `keepalives_interval`,
`keepalives_count`, `keepalives_retries` or `tcp_user_timeout`,
`load_balance_hosts=random`, and `sslnegotiation=direct` now fail validation:
the host connector does not implement those requested settings. Earlier 1.6
development builds accepted them with a DEBUG-only notice and ignored them.
Released 1.5.5's driver applied supported socket tuning and random host selection,
so removing these options can change connection failure detection or distribution.
There is no automatic equivalent conversion. Remove or replace them only after
reviewing the fixed connector policy below; deployments requiring those behaviors
must resolve that requirement before upgrading. This validation happens before
connecting or changing the database. Supported TLS modes and multi-host failover remain
available. The host controls connection timeouts.

The first open of this build converts a busbar 1.5.5 database in place, in
one transaction (see [The 1.5.5 data step](#the-155-data-step) below). Opening a format-3 database adds the scan index in
one transaction. A format-4 database costs one marker read. A marker from a
newer build is refused, and so is a pre-release 1.6 format (physical version 1
or 2). Tables owned by other applications are left untouched.

Drain and stop older store processes before the upgrade, then reopen every
node with this build. A newer-format check cannot fence an already-open process.
The published v1.0.6 plugin used by busbar 1.5.5 has no newer-format check.
Do not reconnect older binaries to the upgraded database or run mixed-version
store writers. Rollback requires a pre-upgrade backup and the corresponding
older build, not reopening the upgraded database with an older binary.

## How it is built

It is a `cdylib` that serves busbar's `kind: store` on the MIN-3 plugin SDK
([`busbar-plugin-abi`](https://github.com/GetBusbar/busbar/tree/main/crates/busbar-plugin-abi))
and is loaded in-process by busbar — `dlopen`'d, not spawned as a separate
process. The store is a driver: it runs the store commit rule
(STORE-TRANSACTIONS M1) over PostgreSQL and reports facts; domain records,
claims, fences and retention belong to core.

This repo is a same-repo, 2-crate Cargo workspace: it brings 100% of
what it needs. All the SQL and schema logic lives in the
`busbar-store-postgres` crate (`store-postgres/`, a same-repo sibling
this plugin wraps — a custom build can also link it statically and
register its `PLUGIN` header as a row instead of loading this cdylib);
`store-postgres-plugin/src/lib.rs` only re-exports that crate and, behind
the `dropped-in` feature, exports the header as `busbar_plugin` through
`export!`.


- **A shared, multi-node store.** One database behind a fleet of busbar
  nodes, so the fleet agrees on every record core commits.
- **Opaque records.** The store keeps namespaces of opaque keys and values
  and never decodes one; what a record means is core's. Do not write
  reporting queries or ETL against the native tables: read through busbar.

### Known limitations (documented honestly, not papered over)

- **The store opens no socket of its own.** It reaches Postgres through the
  host's Need steps (OPEN, STARTTLS, WRITE, READ, CLOSE, in the
  `operator-infrastructure` egress class); core owns the socket and its pool.
  Every endpoint the url names is declared at `check` (as an `ENDPOINT`), so
  core judges it before anything dials.
- **Pooled connections, statements kept per connection.** Core pools the
  sockets; the store keeps what the server tied to each one (its prepared
  statements) in a bounded per-instance LRU keyed by the pooled-connection id,
  and resets a pooled connection it holds no state for (`DISCARD ALL`) before
  using it. A dropped transaction is rolled back before the connection returns
  to the pool; a connection that fails or is not idle is closed, not pooled.
- **Verified TLS through busbar, by default.** `sslmode=require`, `verify-ca`,
  `verify-full` and an ABSENT `sslmode` (for every host, loopback included) ask
  for TLS with an `SSLRequest` and secure the connection through busbar's
  connector and its trust store (`advanced.tls`; always verifying the
  certificate and name: put a private CA under `advanced.tls.trust_anchors`, or
  pin the server's key under `advanced.tls.destinations` with `verify: pin`). A
  server that declines TLS fails the connect with BUSBAR-3142, which prints the
  line that would accept plaintext; a TLS handshake failure is refused.
  `sslmode=disable` connects in plaintext, which busbar's host decides on, not
  this store: busbar 1.6.0 admits it only with the instance's explicit
  `insecure_transport: { accept: plaintext, reason: "..." }`
  (TRANSPORT-SECURITY-POLICY). `prefer` and `allow` are refused as
  opportunistic (BUSBAR-3142; an on-path attacker can strip them to
  plaintext). A `host` that is a directory path is a Unix socket: the store
  states it as `unix:<dir>/.s.PGSQL.<port>` with no TLS, and core judges that
  (an operator-configured path under TRANSPORT-SECURITY-POLICY).

The store logic lives in
[`store-postgres/src/native.rs`](store-postgres/src/native.rs) and
[`store-postgres/src/door.rs`](store-postgres/src/door.rs), the migration in
[`store-postgres/src/migrate.rs`](store-postgres/src/migrate.rs);
`store-postgres-plugin/` is the thin `cdylib` adapter around it.

## Config

| Setting | Required | Default | Notes |
|---|---|---|---|
| `url` | yes | — | A libpq connection string, URL (`postgres://user:pass@host:5432/busbar?sslmode=require`) or keyword form (`host=... user=... password=... dbname=...`). Connections go through busbar's connector. A database on a private, loopback or cluster address (the usual case) is reached only through the store's `private_reach`, which lists its exact `tcp://host:port` (core's key beside `module`, never in `settings`); without it the open is refused with BUSBAR-5051. See the lists below. |

The store reads one setting, `url`. At open it logs and drops each extra top-level
key, then returns a canonical bag containing the original URL. Empty input is
treated as `{}`. Settings must be a JSON object containing a nonempty URL string.
The store validates the DSN at `check` and `open`. Invalid settings start with
`invalid postgres plugin config: `. Connection failures normally report
`postgres connection unavailable`. Transport policy failures containing
BUSBAR-3142 include the operator explanation.

The store captures the DSN password before parsing public connection options.
It keeps the original and SASLprep-prepared password bytes and redaction aliases
in wiping buffers. Authentication builds cleartext, MD5 or SCRAM proof frames
in wiping buffers and sends them over the host connection. The store reuses the
captured credential for reconnects.

The default authentication floor allows SCRAM-SHA-256 and unauthenticated
servers. An operator explicitly allowing a weaker method uses
`require_auth=password`, `require_auth=md5`, or a comma-separated list. Lists
may contain `password`, `md5`, `scram-sha-256`, `gss`, `sspi` and `none`, or
consist entirely of negated names. Implemented methods are password, MD5,
SCRAM-SHA-256 and none. GSS and SSPI names are accepted in lists, but the
store cannot negotiate either mechanism or SCRAM-PLUS. Explicit lists also govern unauthenticated servers.

The store's PostgreSQL recipe retains valid legacy iteration counts from 1 through
100,000. Zero and leading-zero counts are now refused as malformed RFC 5802
`posit-number` syntax; the former native parser accepted them and treated zero
like one iteration. Password preparation uses RFC 4013's Unicode 3.2 profile,
with the original bytes used when preparation fails or produces an empty
password. This differs from the former native driver's modern Unicode
normalization: for example, U+1D2C now falls back to its original bytes instead
of normalizing to `A`, and a password consisting only of U+00AD retains its
original bytes instead of becoming empty. These edge cases can change the
SCRAM proof for passwords provisioned with the former normalization.

**Connection-string options honoured:** `host`, `hostaddr`, `port` (a
comma-separated list of several endpoints, tried in order), `user`,
`password`, `dbname`, `application_name`, `options`, `target_session_attrs`
(`any`, `read-write`, `read-only`), `require_auth`, `channel_binding` (`disable` or `prefer`),
`sslmode` (`disable`, `require`, `verify-ca`, `verify-full`; `prefer` and
`allow` are refused; absent means verified TLS, as `require`). For connection-string compatibility the store accepts
`connect_timeout` as a whole number of seconds, including zero and negative
values. The host sets the dial and per-step timeouts independently of that
setting. The pinned host connector uses a 10-second fallback dial timeout.
The connection string must name `user` explicitly; libpq environment fallbacks
such as `PGUSER`, `PGHOST`, `PGPASSWORD` and `PGSERVICE` are not read by this parser.
The store sends no startup `options` of its own (a pooler such as pgbouncer
refuses them; a DSN's `options` goes through as written). Every read, scan, commit
and clock transaction begins with one simple-query batch that states its isolation
level and bounds it server-side: `BEGIN ISOLATION LEVEL READ COMMITTED`;
`SET LOCAL lock_timeout = '30s'`; `SET LOCAL idle_in_transaction_session_timeout
= '60s'`; `SET LOCAL synchronous_commit = on`. The data step at `open` begins
`READ COMMITTED` with `synchronous_commit = on` and no such bounds: it waits for a
peer's data step under the migration key. A single statement run outside a
transaction carries no such bound.

**Socket and connection options must match implemented behavior.** busbar's
connector owns the sockets: it dials every connection with TCP keepalive on,
probing after 60 s idle at the OS's interval and count, with no per-store
setting. So:

- `keepalives=1` (any non-zero) is what happens anyway; `keepalives=0` is
  **refused** (the connector cannot turn keepalive off).
- `keepalives_idle` (`60`, or `0` or less), `keepalives_interval` (`0` or less),
  `tcp_user_timeout` (`0` or less), `keepalives_count`, `keepalives_retries`
  (`0`), `load_balance_hosts=disable` and `sslnegotiation=postgres` are
  what the store does: accepted.
- Any other valid value of those options (say `keepalives_idle=30`,
  `load_balance_hosts=random`, `sslnegotiation=direct`) is **refused**, naming
  the unsupported option and the behavior this implementation provides.
  The initial connection tries endpoints in the order given; later operations
  prefer the last successful endpoint so they can reuse its pooled sessions. If that
  endpoint fails, the remaining endpoints are tried in configured order. TLS, when requested,
  is negotiated with an `SSLRequest` (`sslmode` decides whether it is used).
- Malformed values and unknown keywords are refused.

**Refused, with an explanation (never silently ignored):** `channel_binding=require` (no SCRAM-PLUS), `sslrootcert`
(trust is busbar's), `keepalives=0`, and any unknown
option.

A database stamped with a newer schema than this build is refused at open.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs)) and access to the pinned
Git dependencies listed in [Dependencies](#dependencies). GitLab CI (its runners)
builds, lints and tests; nothing here is compiled on a developer machine, only
`cargo fmt` runs locally.

The dropped-in image is the release library of `busbar-store-postgres-plugin`
built with `--features dropped-in`, in its own CI step with no dev units.

### Dependencies

This is a same-repo, 2-crate Cargo workspace (`store-postgres/`, the real logic
crate, which carries the store's header `PLUGIN` from `plugin!`, and
`store-postgres-plugin/`, the thin `cdylib` that exports that header as
`busbar_plugin` through `export!` behind the `dropped-in` feature; see
[members](Cargo.toml)).

Its one busbar dependency is `busbar-plugin-abi` (plus `busbar-plugin-test`,
dev-only: the safe test host and the conformance suites): a **git dependency**
on [GetBusbar/busbar](https://github.com/GetBusbar/busbar) pinned to the rev in
field 1 of [`.busbar-ref`](.busbar-ref). No sibling-checkout path dependency
ships in any manifest, the manifest revs must agree with `.busbar-ref`, and no
`unsafe` outside `busbar-ffi`.

### Tests

`store-postgres/src` holds the host-free unit tests (the connection string and
credential capture, the SCRAM framing, the receive buffer, the request decode,
the metadata and statement parameters); `store-postgres-plugin/tests/conformance.rs`
runs the IF §14 suites that need no server through the safe test host, and
`abi_scan.rs` is the R131 scan. The suites that drive a real PostgreSQL server
(the store suite, C-STORE-COMMIT, C-POOL-STATE (b)) run in QA; see
[ASSERTION-MIGRATION.md](ASSERTION-MIGRATION.md) for what moved and why.

## The store clock

The store's `clock` is the shared database server's clock
(`clock_timestamp()`): every node of a fleet reads the same authoritative
time, and a commit's time guard is judged against it inside the commit.

## License

Licensed **Apache-2.0** ([LICENSE](LICENSE)). Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Governed by our
[Code of Conduct](CODE_OF_CONDUCT.md); security issues go through
[SECURITY.md](SECURITY.md), not public issues.

## Differences from 1.5.5

Server diagnostics redact passwords throughout the connection and escape
control characters. Diagnostics retain at most 4096 source characters before
escaping, plus a truncation suffix when needed; escaping can expand the final
rendered length. Before authentication every message is limited to 30,000 bytes. Afterwards,
DataRow, ErrorResponse, NoticeResponse, NotificationResponse, CopyData and
RowDescription retain the Postgres value ceiling (1 GiB plus the four-byte
length word). ParameterDescription permits 262,146 bytes. Other control messages
are limited to 30,000 bytes.


## The physical format

The canonical physical format is version 4 in `busbar_persistence_v4`
(STORE-TRANSACTIONS r39 plus the scan index). Opening physical format 3 adds
`records_by_key` transactionally and advances the marker to 4 without rewriting
records. Versions 1 (receipt era) and 2 (slot era without epoch rows) are refused
at open with an explanation:
recreate it or re-run the 1.5.5 migration. A fresh database gets the native
tables transactionally; a database with a busbar 1.5.5 store is converted by
the store's own `open` (the 1.5.5 data step, below), keyed on its own marker, on
every load path. PostgreSQL must provide `gen_random_uuid()` for initial
identity creation.

Durability is **Local**, verified with a writable primary, `fsync=on`,
`full_page_writes=on` and transaction-local `synchronous_commit=on`. This does
not assert replica or quorum acknowledgement.

The commit is M1, one READ COMMITTED transaction: transaction-scoped advisory
locks over the request's namespaces in the SDK's `prelude_order` (each
namespace once, exclusive if mutated, else shared; nothing else is locked), the
slot row, the FENCEs, the time guard, the predicates, then the mutations and
each mutated namespace's generation. The store decodes no control record and
knows no writer, epoch or closure: core fences and judges. A lost commit
response is unknown, which core resolves by readback.

Commits dedupe by the caller's queue position, not the operation identity. A
slotted commit names one of its writer's queue slots (below 65,536) and a
sequence that grows with every lease. The `slots` table keeps one row per
(writer, slot): the last evaluated sequence, its candidate fingerprint (the
SHA-256 of the request, by the host's crypto), verdict and observation. A lower
sequence answers STALE and an equal one replays the recorded verdict (or
OPID_CONFLICT for a different body); neither writes anything. Every evaluated
verdict, conflicts included, is recorded with the effects. A `DeleteRange` on
the slot namespace deletes one writer's rows (G1). A self-fenced commit skips
the slot row. Nothing runs after a commit: there is no receipt, horizon or
sweep.

Logical addresses retain complete binary namespace/key bytes. The fixed
SHA-256 locator indexes point operations, which validate the complete address
and refuse collisions. A second B-tree index covers the namespace and the first 1,024 bytes of the
key. Scans and range deletes use that index and check the complete prefix.
Scans order results by the full raw key, including bytes beyond position 1,024,
and use exclusive continuation keys. Generations are exact eight-byte little-endian unsigned integers. Slot
sequences and observations are stored as `int8`; a sequence above `i64::MAX` is
refused before any read.

### The 1.5.5 data step

`open` converts a busbar 1.5.5 store in place, in one transaction under the
advisory key 1.5.5's own migrate took (so a 1.5.5 booting beside it waits): the
live-writer check, the recoverable-credentials gate (`h.migrate_admit`, asked
before the first data, DDL or marker write), the native DDL, every row of every
1.5.5 relation copied cell for cell, with no meaning attached, as an opaque
legacy row (table, then cells) into the import namespace, each table headed by one
row naming its role, its key cells and every column (core's migration reads the rows by name and
gives them their meaning), the both-directions verify, the renames of the 1.5.5
tables to `busbar155_*` and a stub that makes 1.5.5's own open fail. A format-4
store costs one marker read and no write. The settings bag keeps exactly `url`;
any other key is dropped, reported once, and the canonical bag is stated back.
