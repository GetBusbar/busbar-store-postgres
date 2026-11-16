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
engine loads it in-process at boot.
One Postgres behind a fleet of busbar nodes means virtual keys,
budgets, and usage are shared across the cluster instead of siloed per
node.

### Versioning

This plugin is versioned **independently of busbar** — `v1.6.0` here says
nothing about which busbar release it is. Compatibility with busbar is
stated separately: **requires busbar 1.6.0+** (the release whose store
interface this crate implements: the kind-tagged plane-record verbs, the
name-keyed usage ledger and the dated metering rows). Pin both versions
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
connecting or changing the database. Supported TLS modes, explicit connection
timeouts, and multi-host failover remain available.

## Upgrading from busbar 1.5.5 (MIGRATE-ON-BOOT)

The store upgrades its own 1.5.5 data the first time a 1.6.0 open reaches it
([`store-postgres/src/migrate.rs`](store-postgres/src/migrate.rs)). The 1.5.5 store lives in the
schema its url resolved to (`current_schema()`: `"$user"`, an `options=-c search_path=X` schema, or
`public`); the native store records that schema and refuses (CONFIG) a deployment whose url resolves to
another one, and a database holding `busbar_schema` in a second schema. In one transaction, under the
advisory key 1.5.5's own migration took: every session on the database that is not a 1.6.0 connection
(`application_name` `busbar-1.6`) refuses LIVE_WRITER (checked before the lock and again before COMMIT);
the nine 1.5.5 tables are locked, their rows copied into the import namespace core converts, verified,
renamed `busbar155_<table>`, and a `busbar_schema` stub whose CHECK fails 1.5.5's own open is left in
their place. A kill before COMMIT leaves the database as 1.5.5 left it. Rollback: drop the
`busbar_persistence_v4` schema first, then the stub, then rename the `busbar155_*` tables back.

The text below describes the earlier core-driven upgrade, which core still drives through its prepared
open until it moves to the plain open.

The first connect of this build upgrades an existing database **in place**
(schema v6/v7/v8 → v9, inside one transaction, under the same advisory lock every
node's migration takes). The compatibility refusals below leave the migration
transaction unchanged; accepted upgrades preserve existing row meanings while
converting quantity representations and applying the revoked-secret erasure
described below. The v7 changes remain part of an upgrade from v6:

- `keys` gains `idp_subject`, `binding_mode`, `minted_by`, `idp_provider` (NULL for existing
  keys) and `allowed_scopes_by_kind`, which holds non-pool scope grants
  (`mcp_server`, `agent`, …). Pool grants stay in `allowed_pools` exactly as
  1.5.x wrote them.
- `usage_metering` gains `priced_from_ms` (existing rows read `0`, the opening
  rate card) and participates in the row identity, so a rate-card change mid-day opens
  a second row for that day.
- New tables: `usage_ledger_units` and `usage_metering_units` (unit classes
  other than the four reserved token classes), and `plane_records`,
  `plane_chain`, `plane_tokens` (busbar's durable A2A tasks, MCP call log,
  upstream demotions, push-callback capabilities and single-use approvals),
  plus the store v3 tables `store_ops` and `store_records` (op-id dedupe and
  the kernel's records). The store keeps ledger counts, not money: busbar
  derives money from the counts and its rate card.
- The released v6 upgrade preserves tables owned by other applications. Unreleased development
  schema markers above v9 are refused without deleting tables or operation records.
- The v7 upgrade adds `plane_chain.has_parent`: new parentless appends are stored
  under their own ID and are not listed as parents. Earlier schemas stored
  both `parent=None` and `parent=Some(id)` as `parent=id`, losing the presence
  bit. This build refuses a released-v6 upgrade containing any such row, leaving
  its rows, schema and revision unchanged. Repair requires authoritative
  envelope provenance or a verified backup; neither kind, opaque body nor ID
  equality can establish the original relationship. Rows with `parent!=id`
  migrate as parented without changing their envelopes. This build refuses
  a database stamped with a newer schema at open.
  Unreleased development layouts are not production upgrade baselines. Relationship repair
  requires authoritative provenance; this build never guesses lost relationships.
- The v7 upgrade erases retained secret bytes from already-revoked credentials
  and sets their secret form to `none`, preserving the revocation metadata.
  Scrubbed rows receive one shared new revision; a database with no dirty
  revoked credentials keeps its revision unchanged.
- The v7 upgrade preserves all `u64` credential timestamps as bit patterns in the
  existing BIGINT columns. Existing nonnegative values keep their meaning,
  including old values saturated at `i64::MAX`; their original input cannot be
  recovered. Negative timestamps in a released-v6 database are refused because
  their encoding is unknown. Counters and revisions keep their existing rules.
- The v7 upgrade preserves every `u64` usage-window and metering-bucket key as its
  complete bit pattern in the existing BIGINT columns. Equality and usage
  retention compare the original unsigned values; retention still preserves
  window zero and the exact cutoff. Existing nonnegative keys remain unchanged.
  Previously clamped keys remain at `i64::MAX`: their original identities cannot
  be recovered without authoritative external records. Negative usage keys in a
  released-v6 database are refused because their encoding is unknown.

- The v7 upgrade includes `key_group_at_use` and `pricing_version` in metering identities,
  including each row's open units. Only the old identity fields remain indexed; a
  transaction advisory lock serializes writes for that old identity, and every update
  compares both complete historical values. History TEXT fields retain their former
  size range. The migration copies the attribution recorded on
  each legacy parent, preserving empty unknown values. Orphan units refuse migration;
  already-collapsed historical attribution cannot be reconstructed from these rows.
- Schema v9 stores quantity mantissas as `NUMERIC(39,0)`, with the exact
  nonnegative range `0..=i128::MAX` (170,141,183,460,469,231,731,687,303,715,884,105,727
  micro-units). The ABI advertises `busbar.store.count-scale=6` and
  `busbar.store.count-range=i128`. All new quantity writes use scale 6.
  Usage and metering token quantities and open-unit quantities from v6/v7
  are widened **before** multiplication by 1,000,000. Existing schema-v8
  micro-units are widened without rescaling. Migration locks every quantity
  table, rejects negative/out-of-range data, and commits the conversion and
  schema-v9 stamp together; refusal leaves the prior schema and rows unchanged.
- Request and billable-request counters are separate, unscaled `u64` values.
  Both usage and metering counters use `NUMERIC(20,0)` and saturating `u64`
  accrual. Earlier PostgreSQL metering writes saturated at `i64::MAX`; v9
  preserves stored historical values and removes that narrower limit for
  future accrual. Values already lost to historical saturation cannot be recovered.
- Quantity accrual refuses positive overflow atomically. Ordinary signed usage
  refunds floor at zero, including the full signed-i128 delta range; exact
  correction replacements must remain nonnegative and within `i128::MAX`.
  No quantity is rounded, narrowed through a 64-bit column, or silently
  saturated at an upper bound. Atomic usage corrections compare the live key, the full key/day metering
  selection and every affected canonical usage row under the same first revision
  lock as ordinary usage, metering, purge and key writers. All replacements and
  the operation receipt commit together. A condition conflict writes nothing;
  an unknown commit outcome requires replaying the exact operation id and body.
  Fresh unconditional writes to reserved usage adjustment buckets are refused;
  already-applied current-digest receipts remain replayable. Retired Debug-format
  operation receipts are preserved but conflict for both identical and changed
  inputs; rejection applies no mutation and does not replace the receipt.

Drain and stop older store processes before the v9 upgrade, then reopen every
node with this build. A newer-schema check cannot fence an already-open process.
The published v1.0.6 plugin used by busbar 1.5.5 has no newer-schema check.
Do not reconnect older binaries to the upgraded database or run mixed-version
store writers. Rollback requires a pre-upgrade backup and the corresponding
older build, not reopening the upgraded database with an older binary.

Unreleased development databases are not supported upgrade sources. Markers
above v9 are refused; a database stamped v7, v8 or v9 must already have the corresponding
layout. Legacy application tables are left untouched.

## How it is built

It is a `cdylib` that serves busbar's store v3 table (`StoreSlots`, via the plugin SDK in
[`busbar-contract`](https://github.com/GetBusbar/busbar/tree/main/crates/busbar-contract))
and is loaded in-process by busbar over the signed hybrid plugin ABI —
`dlopen`'d, not spawned as a separate process.

This repo is a same-repo, 2-crate Cargo workspace: it brings 100% of
what it needs. All the SQL and schema logic lives in the
`busbar-store-postgres` crate (`store-postgres/`, a same-repo sibling
this plugin wraps — a custom build can also link it statically instead
of loading this cdylib); `store-postgres-plugin/src/lib.rs` only re-exports
that crate and exports its `door` through `export_door!`.


- **A shared, multi-node governance store.** `store: sqlite` is
  per-node; `store: postgres` puts virtual keys, budgets, and usage
  behind one database so a fleet of busbar nodes agrees on state.
- **Interchangeable with the SQLite backend for everything busbar
  itself does**: the same keys, credentials, tombstone and revision
  semantics, and the same JSON encoding of `allowed_pools`. Two caveats
  worth knowing before you write anything against it directly.
- **The physical tables differ.** Postgres keeps per-model token
  counters in their own `usage_ledger` table, where SQLite folds them
  into `usage_windows` with `model` in the primary key. Write reporting
  queries and ETL against the backend you are actually running, never
  against the assumption that the two are byte-identical.
- **Unknown credential IDs are errors.** Revoking an ID that names no row
  returns an error, as required by the shared store contract. Repeating a
  revoke for an existing, already-revoked credential succeeds without changing
  its revocation metadata. A no-op revoke or delete may consume a global
  revision without changing a row; revision numbers need not be contiguous.

### Known limitations (documented honestly, not papered over)

- **The store opens no socket of its own.** It reaches Postgres through
  busbar's connector (the store declares one outbound `tcp` need in the
  `operator-infrastructure` egress class).
- **Up to eight kept connections.** (1.5.x kept one.) The store connects and
  authenticates on demand and keeps up to eight idle connections; an
  operation that finds none free waits for one. A
  dropped transaction is rolled back before reuse. A connection that fails or
  cannot return to an idle session is closed, and
  the next operation connects afresh rather than needing a restart.
- **TLS through busbar, encryption required.** `sslmode=require`, `verify-ca`
  and `verify-full` secure the connection through busbar's connector and its
  trust store (`advanced.tls`; always verifying the certificate and name: list
  a private CA under `advanced.tls.destinations`). `disable` connects in
  plaintext, which busbar's host admits only to a loopback database or to a host
  an exact `advanced.tls.destinations` entry with `plaintext: true` names.
  `prefer` and `allow` are refused (BUSBAR-3142; an on-path attacker can strip
  them to plaintext), and so is an ABSENT `sslmode` for a host that is not
  loopback (owner sign-off 2026-11-13: encryption required); set `sslmode=require`
  (or `verify-ca`/`verify-full`) in the store's `url`. A server that declines TLS, or a
  TLS handshake failure, is refused. To loopback an absent `sslmode` is still
  plaintext (1.5.x parity), but set `sslmode`
  explicitly. A Unix-socket
  `host` is refused: the store reaches its server over TCP.

The store and migration logic lives in
[`store-postgres/src/lib.rs`](store-postgres/src/lib.rs);
`store-postgres-plugin/` is the thin `cdylib` adapter around it.

## Config

| Setting | Required | Default | Notes |
|---|---|---|---|
| `url` | yes | — | A libpq connection string, URL (`postgres://user:pass@host:5432/busbar?sslmode=require`) or keyword form (`host=... user=... password=... dbname=...`). Connections go through busbar's connector. See the lists below. |

The only setting is `url`; every refusal starts
`invalid postgres plugin config: `. Any other top-level key is refused,
a non-null settings value that is not a JSON object is refused
naming its type (null is treated as missing settings), a `url` that is not a string is refused naming the type it
is, and a missing or `null` `url` is refused as required. A connection string
the parser refuses is refused at `validate` as at `open`, as
`invalid postgres plugin config: url: ...`; only the connect is left to `open`.
A failed connect reads `postgres store: failed to connect: ...`.

The SDK captures DSN passwords before the store parses connection options. The
borrowed-string constructor remains available; the stored password is a sealed
`Cred`, and cleartext, MD5 and SCRAM proof frames use `Wire::write_sealed`.
`open_with_secrets` reads host markers with `settings_lent`, capturing the lent
DSN before the host's loan ends. The store retains no plaintext password for
reconnects or error scrubbing.

The SDK's signed authentication floor allows SCRAM-SHA-256 and unauthenticated
servers by default. An operator explicitly allowing a weaker method uses
`require_auth=password`, `require_auth=md5`, or a comma-separated list. Lists
may contain `password`, `md5`, `scram-sha-256`, `gss`, `sspi` and `none`, or
consist entirely of negated names; GSS and SSPI remain unsupported. Explicit
lists also govern whether a server may ask for no authentication.

The PostgreSQL SDK recipe retains valid legacy iteration counts from 1 through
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
`allow` are refused; absent means `disable` to loopback and is refused for any other host) and `connect_timeout` (whole seconds; it bounds a new
connection's dial and handshake and defaults to 30 when absent; `0` or less removes
this store's handshake bound and leaves the dial timeout to the declared need or host default.
Positive values are used as written, including `1`; a value that is not a whole number is refused).
The connection string must name `user` explicitly; libpq environment fallbacks
such as `PGUSER`, `PGHOST`, `PGPASSWORD` and `PGSERVICE` are not read by this parser.
The store sends no startup `options` of its own (a pooler such as pgbouncer
refuses them; a DSN's `options` goes through as written). Every transaction
begins with one simple-query batch that states its isolation level and bounds
it server-side: `BEGIN ISOLATION LEVEL READ COMMITTED` (or `REPEATABLE READ`);
`SET LOCAL lock_timeout = '30s'`; `SET LOCAL idle_in_transaction_session_timeout
= '60s'`. A single statement run outside a transaction carries no such bound.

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
(trust is busbar's), a Unix-socket `host`, `keepalives=0`, and any unknown
option.

A database stamped with a newer schema than this build is refused at open.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs)) and access to the pinned
Git dependencies listed in [Dependencies](#dependencies). A sibling busbar
checkout is needed only by tests that build the real busbar executable.

```sh
cargo build --workspace --release   # cdylib: target/release/libbusbar_store_postgres_plugin.{so,dylib}
cargo test --workspace              # the end-to-end loader tests (see store-postgres-plugin/tests/e2e.rs) — need a real Postgres, see below
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

### Dependencies

This is a same-repo, 2-crate Cargo workspace (`store-postgres/`, the
real logic crate — which also carries the store's one door, `door`,
from `store_door!` over its `StoreSlots` implementation (`src/v3.rs`) —
and `store-postgres-plugin/`, the thin `cdylib` that exports that door as
`busbar_plugin_door` through `export_door!`; see [members](Cargo.toml)).

Its one busbar dependency is `busbar-contract` (plus
`busbar-plugin-loader`, dev-only, for the conformance and end-to-end
tests): a **git dependency** on
[GetBusbar/busbar](https://github.com/GetBusbar/busbar) pinned to the
rev in field 1 of [`.busbar-ref`](.busbar-ref). No sibling-checkout
path dependency ships in any manifest, and the manifest revs must agree
with `.busbar-ref`.

The end-to-end tests drive the REAL `busbar` binary, built from a
busbar checkout at that same rev: `BUSBAR_CHECKOUT=<path>`, or a
`busbar/` checkout beside this repo.

`store-postgres-plugin/tests/conformance.rs` holds the store to ONE
Statement and ONE behaviour through both doors — compiled in (the
logic crate's `door`, through the loader's `load_linked`) and dropped in
(this repo's cdylib, through `load_dropped`), each opened through the
store v3 table — with RED arms that prove the comparison is not
vacuous.

### Tests need a real Postgres

Run the whole workspace with `cargo test --workspace --locked`.

Unlike a `kind: hook` plugin, this store's only meaningful coverage is
against a **live Postgres** — there is no useful mock for "did the SQL
actually persist."

`store-postgres-plugin/tests/e2e.rs` installs the plugin the way an
operator does: it packs the built cdylib into a real tarball with the
same tool the release signs, drops it into a real `plugins.dir`, and
boots a real `busbar` process against `store: { module: postgres }`.
That boot runs against a disposable, freshly created database, so the
schema it finds afterwards can only have come from the boot under test.
Against a shared database the same check would pass whether or not the
plugin ever loaded.

`store-postgres/src/tests.rs` holds the store's own coverage against a
live database: tombstone semantics, slot-safe credential minting,
revocation, snapshot isolation, and each migration boundary on its own
throwaway database (including a released 1.5.x database upgraded in place).
`src/tests/plane_records.rs` covers the plane-record verbs, and
`src/tests/store_conformance.rs` is this repo's own copy of busbar's `Store`
conformance suite, taken verbatim from busbar's in-tree copy and wired in
full.

All of them are gated on the `BUSBAR_TEST_POSTGRES_URL` env var, and
they refuse to skip silently under CI. An unset variable there is a
hard failure, not a quiet pass:

```sh
# Point at any reachable Postgres 16+ database:
export BUSBAR_TEST_POSTGRES_URL=postgres://busbar:busbar@localhost:5432/busbar_test
cargo test --workspace
```

Locally, with the env var unset, most live cases print a `skip:`
message and pass. The trust-state cases (demotions, the single-use token
ledger, push-callback liveness — in `plane_records.rs` and the
`trust_state_…` e2e case) deliberately FAIL instead of skipping, because
their unimplemented form is silently green; run them against a database. When
the `CI` env var is set, a *missing* `BUSBAR_TEST_POSTGRES_URL` is a **hard
failure**, not a silent skip, so CI must provision a real Postgres 16+ database
and export its URL; this coverage can never quietly vanish there.

### Pack and sign

Once built, the cdylib is packed and signed like any other busbar
plugin — see
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging)
in busbar for the full reference. In short:

```sh
BUSBAR_SIGN_KEY=<signing key> busbar-plugin-pack pack \
    --lib target/release/libbusbar_store_postgres_plugin.so \
    --name busbar-store-postgres-plugin --alias postgres --kind store \
    --version 1.6.0 --publisher busbar \
    --license Apache-2.0 \
    --out busbar-store-postgres-plugin-1.6.0-x86_64-linux.tar.gz
```

For local development without a signing key, `busbar-plugin-pack pack
--allow-unsigned` produces a tarball busbar loads only under
`plugins.trust.allow_unsigned: true`.

Drop the resulting tarball into busbar's configured `plugins.dir` and
set:

```yaml
store:
  module: postgres
  settings: { url: "postgres://user:pass@host/busbar" }
```

— see [`docs/configuration.md`](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md)
for the full store config reference.

## Replay tokens and tickets

Replay-token expiry uses the shared database server's Unix clock. `expires_at` remains an
absolute Unix-seconds deadline; the caller clock argument does not expire or reclaim tokens.
An expired presentation returns false before mutation, equality with the sampled server second
remains live, and duplicate presentations preserve the winner's expiry. For reserved kind `ticket`, `plane_token_live` checks a persisted Terminal record with an
exact matching expiry against that same database clock without spending it. Missing, pruned,
expired or mismatched receipts return false. Other kinds keep their Active/caller-clock contract. Clock read failures propagate as errors.

Built-in `ticket` records store their absolute expiry in `ts`. Their retention cutoff is
capped at the database clock, preserving still-live receipts even when a caller requests
a future cutoff. Equal deadlines are retained; other record kinds keep their existing rules.

## License

Licensed **Apache-2.0** ([LICENSE](LICENSE)). Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Governed by our
[Code of Conduct](CODE_OF_CONDUCT.md); security issues go through
[SECURITY.md](SECURITY.md), not public issues.

## Differences from 1.5.5

The released external Postgres plugin supported key, credential and usage storage.
For those existing paths, server diagnostics now redact passwords throughout the
connection and escape control characters. Diagnostics retain at most 4096 source
characters before escaping, plus a truncation suffix when needed; escaping can
expand the final rendered length. Pre-authentication
and protocol-control messages are limited to 30,000 bytes; authenticated data rows
retain the Postgres value ceiling. Corrupt stored labels and unknown credential
secret forms are refused instead of being silently interpreted as empty values.

The plane-record, replay-token, conditional-record and usage-correction behavior
described above belongs to the new 1.6 interfaces, not a changed 1.5.5 contract.

### Staged primitive Store v4

`busbar_store_postgres::v4::door` exposes the four primitive operations separately
from the existing v3 door. It uses the same host connector, TLS and asynchronous
PostgreSQL client; opening v4 never invokes the v3 migration path.

The canonical physical format is version 2 in `busbar_persistence_v4`. A
pre-release version 1 (receipt-era) dataset is refused at open: recreate it or
re-run the 1.5.5 migration. Admission
creates it transactionally only in a database with no existing user relations,
or validates the existing canonical tables, constraints, indexes and persistent
metadata. Legacy, unmarked and partial formats require explicit offline migration.
PostgreSQL must provide `gen_random_uuid()` for initial identity creation.

Durability is **Local**, verified with a writable primary, `fsync=on`,
`full_page_writes=on` and transaction-local `synchronous_commit=on`. This does not
assert replica or quorum acknowledgement. Every operation verifies the persistent
identity. Transaction-scoped advisory locks admit reads and commits before their
clock observation: reads take shared namespace locks, while commits exclusively
lock mutated namespaces and share locks on predicate-only namespaces. Sorted,
deduplicated lock IDs promote collisions to exclusive access. Generation-address
reads lock their owning namespace. A shared global gate allows ordinary operations
to proceed concurrently; physical initialization and scans of all generation
metadata take it exclusively. READ COMMITTED statements then observe current values
held stable through the authoritative clock observation and transaction completion.
Mutations also retain shared row locks on dataset and writer fences through commit;
retirement updates wait for admitted writers. Conditions, binary-key ranges,
namespace generations and the commit's slot row share the native transaction. A lost
commit response is Unknown.

Commits dedupe by the caller's queue position, not the operation identity. A slotted
commit names one of its writer's queue slots (below 65,536) and a sequence that grows
with every lease. The `slots` table keeps one row per (writer, slot): the last
evaluated sequence, its candidate fingerprint, verdict and observation. A lower
sequence answers STALE and an equal one replays the recorded verdict (or
OPID_CONFLICT for a different body); neither writes anything. Every evaluated verdict,
conflicts included, is recorded with the effects. A transaction that closes a writer
deletes that writer's rows. A self-fenced commit, which applies at most once by its own
predicates, skips the slot row. An initialization candidate on a non-empty dataset, or
any commit whose epoch is not admitted, answers FENCED and writes nothing. Nothing runs
after a commit: there is no receipt, horizon or sweep.

Logical addresses retain complete binary namespace/key bytes. Only their fixed
SHA-256 locator is indexed; point operations validate the complete address and
refuse collisions. Scans sort full raw keys and use exclusive continuation keys.
Epochs and generations are exact eight-byte little-endian unsigned integers, never
narrowed to SQL signed integers. Slot sequences and observations are stored as `int8`;
a sequence above `i64::MAX` is refused before any read.

The URL-only settings retain the native addressable allocation admission limit
(`isize::MAX` bytes); actual allocation failures remain refusals. This imposes no
new aggregate batch or item ceiling on previously accepted typed operations.

Four explicit native qualification tests passed on an isolated PostgreSQL 17.11
(Homebrew) cluster through the actual v4 door, loader and Host/TCP connector. They
cover persistent identity/reopen, atomic range changes, replay, stale scans, large
binary keys, unsigned epochs, collision-triggered rollback, admission/time guards,
absence races, retirement barriers, and the real core identity mint/hydrate/revoke
path. This verifies those cases on that server version; the path remains staged
pending the full native failure/deployment CI witnesses before cutover.

The native cases require an explicitly supplied disposable administrator endpoint
in libpq keyword form, with permission to create isolated test databases. They are
marked ignored for ordinary unit runs, and never silently skip after invocation:

```sh
BUSBAR_TEST_POSTGRES_V4_URL='host=127.0.0.1 port=5432 user=test dbname=postgres sslmode=disable' \
  cargo test -p busbar-store-postgres --lib v4::native_tests -- --ignored --test-threads=1
```

Native CI must invoke this target explicitly; an ordinary unit-test run does not
count as native qualification. The core identity crossing uses a test-only kernel
dependency at the same core pin as the existing loader and contract dependencies.
