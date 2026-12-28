# busbar-store-postgres

The PostgreSQL backend for Busbar's durable governance store. Busbar 1.6.0 does not link it into the default distribution. It ships as a signed drop-in `kind: store` plugin. Place it in the engine's plugins folder and set `store.module: postgres`, and a fleet of Busbar nodes will share virtual keys, budgets, usage and every other record that core commits through the store kind.

[![Release](https://img.shields.io/github/v/release/GetBusbar/busbar-store-postgres)](https://github.com/GetBusbar/busbar-store-postgres/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

| Kind | Module / Alias | Crate | Busbar | License |
|---|---|---|---|---|
| `store` | `postgres` | `busbar-store-postgres-plugin` (cdylib), `busbar-store-postgres` (logic) | 1.6.0+ | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

## Overview

Busbar loads the plugin in-process at boot with `dlopen`, so it does not run as a separate process. The store acts as a driver: it runs the store commit rule over PostgreSQL and reports facts. Core owns domain records, claims, retention, fences and epochs.

- **Shared, multi-node store.** One PostgreSQL database serves a fleet of Busbar nodes, so the whole fleet agrees on every committed record.
- **Opaque records.** The store keeps namespaces of opaque keys and values and never decodes them. Only core knows what a record means. Do not run reporting queries or ETL against the native tables. Read through Busbar instead.
- **Store kind operations:** `read`, `scan`, `commit`, `clock` and `info`.
- **No socket of its own.** The store reaches PostgreSQL only through the host's Need steps (OPEN, STARTTLS, WRITE, READ, CLOSE) in the `operator-infrastructure` egress class. Core owns the socket and its pool. At `check`, the store declares every endpoint the `url` names as an `ENDPOINT`, so core judges each one before anything dials.
- **Pooled connections, statements cached per connection.** Core pools the sockets. The store keeps each connection's prepared statements in a bounded per-instance LRU, keyed by the pooled-connection id. If the store holds no state for a pooled connection, it resets it with `DISCARD ALL` before use. A dropped transaction is rolled back before its connection returns to the pool. A connection that fails or is not idle is closed instead of pooled.
- **Shared clock.** `clock` returns the database server's `clock_timestamp()`. Every node in a fleet reads the same authoritative time, and a commit's time guard is judged against that clock inside the commit.
- **Durability: Local.** Verified with a writable primary, `fsync=on`, `full_page_writes=on` and transaction-local `synchronous_commit=on`. This does not claim replica or quorum acknowledgement.

### Commit model

Each commit is one `READ COMMITTED` transaction. It runs these steps in order:

1. Takes transaction-scoped advisory locks over the request's namespaces, in the SDK's `prelude_order`. Each namespace is locked once: exclusive if the commit mutates it, shared otherwise. These are the only advisory locks the commit takes.
2. Locks the slot row. A slotted commit locks its existing slot row with `SELECT … FOR UPDATE`.
3. Evaluates the FENCEs, the time guard and the predicates.
4. Applies the mutations and bumps each mutated namespace's generation.

The store decodes no control record and knows nothing about writers, epochs or closure: core fences and judges. If a commit response is lost, the outcome is unknown, and core resolves it by reading back.

Commits are deduplicated by the caller's queue position, not by operation identity:

- A slotted commit names one of its writer's queue slots (below 65,536) and a sequence that increases with every lease.
- The `slots` table keeps one row per (writer, slot). The row holds the last evaluated sequence, its candidate fingerprint (the SHA-256 of the request, computed with the host's crypto), the verdict and the observation.
- A lower sequence answers `STALE`. An equal sequence replays the recorded verdict, or returns `OPID_CONFLICT` if the body differs. Neither case writes anything.
- Every evaluated verdict, conflicts included, is recorded together with the effects.
- A `DeleteRange` on the slot namespace deletes one writer's rows.
- A self-fenced commit skips the slot row.
- Nothing runs after a commit: there is no receipt, horizon or sweep.

### Physical format

The canonical physical format is version 4, recorded in `busbar_persistence_v4`.

- Logical addresses keep the complete binary namespace and key bytes. Point operations use a fixed SHA-256 locator index, check the complete address and refuse collisions.
- A second B-tree index (`records_by_key`) covers the namespace and the first 1,024 bytes of the key. Scans and range deletes use that index and check the complete prefix.
- Scans order results by the full raw key, including bytes past position 1,024, and use exclusive continuation keys.
- Keys of up to 1,024 bytes are fully ordered by that index. Among longer keys that share their first 1,024 bytes, each row a scan page returns reads and sorts that whole run, under the namespace's shared lock.
- Generations are exact eight-byte little-endian unsigned integers. Slot sequences and observations are stored as `int8`. A sequence above `i64::MAX` is refused before any read.
- A fresh database gets the native tables in one transaction. PostgreSQL must provide `gen_random_uuid()` for the initial identity.

The store logic is in [`store-postgres/src/native.rs`](store-postgres/src/native.rs) and [`store-postgres/src/door.rs`](store-postgres/src/door.rs). The migration is in [`store-postgres/src/migrate.rs`](store-postgres/src/migrate.rs).

## Configuration (Busbar 1.6.0)

Enable plugin loading, put the signed library (`.so`, `.dylib` or `.dll`) in the plugins folder, and select the store:

```yaml
plugins:
  enabled: true
  dir: plugins

store:
  module: postgres
  # Required for a database on a private, loopback or cluster address.
  private_reach: ["tcp://db.internal:5432"]
  settings:
    url: "postgres://busbar:<password>@db.internal:5432/busbar?sslmode=verify-full"
```

| Setting | Required | Default | Notes |
|---|---|---|---|
| `url` | yes | - | A libpq connection string in URL form (`postgres://user:<password>@host:5432/busbar?sslmode=require`) or keyword form (`host=... user=... password=... dbname=...`). `${VAR}` environment templates in `url` are expanded by core before the store receives the string; object secret references (such as `{env: DATABASE_URL}`) are not resolved for `store.settings`. To reach a database on a private, loopback or cluster address, list its exact `tcp://host:port` in the store's `private_reach`. `private_reach` is core's key and sits next to `module`, never inside `settings`. Without it, open fails with BUSBAR-5051. |

The JSON schema for the settings bag is [`store-postgres/src/settings.schema.json`](store-postgres/src/settings.schema.json).

### How settings are parsed

- **One key.** The store reads only `url`. At open, it logs and drops every other top-level key once, then returns a canonical bag that contains the original URL.
- **Shape.** Empty input is treated as `{}`. Settings must be a JSON object with a nonempty `url` string.
- **When validated.** The DSN is validated at `check` and at `open`.
- **Error messages.** Invalid settings produce errors that start with `invalid postgres plugin config: ` and state what is wrong with the DSN, never its password. Connection failures normally report `postgres connection unavailable`, and the host log records the cause at WARN (SQLSTATE or transport error, password redacted). A statement the server refuses names its SQLSTATE: a refused role or grant (28xxx, 42501) is `R_DENIED`, a read-only standby or other invalid transaction state (25xxx) is `F_UNAVAILABLE`, insufficient resources (53xxx) is `F_UPSTREAM`, and any other server error stays `postgres connection unavailable (SQLSTATE …)`. Transport-policy failures that contain BUSBAR-3142 include an explanation for the operator.

### TLS

| `sslmode` | Behavior |
|---|---|
| `require`, `verify-ca`, `verify-full`, or absent | Asks for TLS with an `SSLRequest`, for every host including loopback. Busbar's connector secures the connection using `outbound.tls`. |
| `disable` | Connects in plaintext. Busbar's host decides whether to allow this, not the store. Busbar 1.6.0 allows it only when the instance has an explicit `insecure_transport: { accept: plaintext, reason: "..." }`. |
| `prefer`, `allow` | Refused with BUSBAR-3142 as opportunistic, because an on-path attacker can strip them to plaintext. |

- By default, the connector verifies the certificate chain and the server name.
- For a private CA, add it under `outbound.tls.trust_anchors`.
- To pin the server's key, add an entry under `outbound.tls.destinations` with `verify: pin` and a nonempty `pin_spki_sha256` list. Pinning skips chain and name verification.
- `advanced.tls` is accepted as a compatibility alias for `outbound.tls`, with a warning.
- If the server declines TLS, the connect fails with BUSBAR-3142, and the error prints the line that would accept plaintext. A failed TLS handshake is refused.
- A `host` that is a directory path is a Unix socket. The store states it as `unix:<dir>/.s.PGSQL.<port>`, without TLS, and core judges it as an operator-configured path.

### Credentials and authentication

The store captures the DSN password before it parses the public connection options:

- It keeps the original password bytes, the SASLprep-prepared bytes and the redaction aliases in buffers that are wiped on drop.
- It builds cleartext, MD5 or SCRAM proof frames in wiped buffers and sends them over the host connection.
- It reuses the captured credential when reconnecting.

**Authentication floor:**

- The default floor allows SCRAM-SHA-256 and servers that require no authentication.
- To allow a weaker method explicitly, set `require_auth=password`, `require_auth=md5`, or a comma-separated list.
- A list may contain `password`, `md5`, `scram-sha-256`, `gss`, `sspi` and `none`, or consist entirely of negated names. An explicit list also governs servers that require no authentication.
- Implemented methods are password, MD5, SCRAM-SHA-256 and none. The `gss` and `sspi` names are accepted in lists, but the store cannot negotiate GSS, SSPI or SCRAM-PLUS.

### Connection-string options

**Honored:**

- `host`, `hostaddr` and `port`. Each accepts a comma-separated list of endpoints. Under TLS (the default), specifying `host` together with a different `hostaddr` is refused.
- `user`, `password`, `dbname`, `application_name` and `options`. Every connection names itself `busbar-1.6`; a url's `application_name` is sent after that prefix, as `busbar-1.6:<name>`, so the 1.5.5 data step's live-writer check recognizes every 1.6 connection.
- `target_session_attrs`: `any` or `read-write`. `read-write` is checked again on a pooled connection, so a demoted server moves the op to the next endpoint. `read-only` is refused, because the store needs a writable primary.
- `require_auth`, as described above.
- `channel_binding`: `disable` or `prefer`.
- `sslmode`: `disable`, `require`, `verify-ca` or `verify-full`. Absent means verified TLS, the same as `require`.
- `connect_timeout`: accepted for compatibility as a whole number of seconds, including zero and negative values. The host sets the dial and per-step timeouts independently of it. The pinned host connector falls back to a 10-second dial timeout.

**Other behavior:**

- The connection string must name `user` explicitly. libpq environment fallbacks such as `PGUSER`, `PGHOST`, `PGPASSWORD` and `PGSERVICE` are not read.
- The URL form starts with exactly `postgres://` or `postgresql://`. Any other scheme (`postgresql+psycopg2://`, `POSTGRES://`) or a url without one is refused.
- In the URL form, percent-encode `/`, `?` and `@` inside the user name and password. A url whose password is cut by a raw `/` is refused. An unknown option's name is withheld from the error when it could be part of a password.
- In the URL form, an IPv6 host must be in brackets, as in `postgres://user@[::1]:5432/busbar`. The keyword form takes it bare (`host=::1`).
- The store sends no startup `options` of its own, because poolers such as pgbouncer refuse them. A DSN's `options` value is passed through as written.
- Endpoint order: the first connection tries endpoints in the order given. Later operations try the last successful endpoint first, so they can reuse its pooled sessions. If it fails, the remaining endpoints are tried in the configured order.
- Every `read`, `scan`, `commit` and `clock` transaction begins with one simple-query batch: `BEGIN ISOLATION LEVEL READ COMMITTED`; `SET LOCAL lock_timeout = '30s'`; `SET LOCAL idle_in_transaction_session_timeout = '60s'`; `SET LOCAL synchronous_commit = on`. A single statement run outside a transaction has none of these bounds.

**Socket options must match what the connector does.** Busbar's connector owns the sockets. It dials every connection with TCP keepalive on, first probing after 60 s idle and then using the OS's interval and count. There is no per-store setting.

| Option | Accepted | Refused |
|---|---|---|
| `keepalives` | Any nonzero value (keepalive is always on) | `0` |
| `keepalives_idle` | `60`, or `0` or less | Any other positive value |
| `keepalives_interval` | `0` or less | Any positive value |
| `tcp_user_timeout` | `0` or less | Any positive value |
| `keepalives_count`, `keepalives_retries` | `0` | Any other value |
| `load_balance_hosts` | `disable` | `random` |
| `sslnegotiation` | `postgres` | `direct` |

A refusal names the unsupported option and describes what this implementation does instead. Nothing is silently ignored. The store also refuses, with an explanation:

- `channel_binding=require` (SCRAM-PLUS is not supported).
- `sslrootcert`, because Busbar sets trust (see [TLS](#tls)).
- Malformed values and unknown keywords.

## Upgrading from 1.5.5

### Review connection settings first

These options now fail validation, because the host connector does not implement them:

- A positive `keepalives_idle` other than `60`.
- A positive `keepalives_interval`.
- `keepalives_count`, `keepalives_retries` or `tcp_user_timeout`, except at the accepted values in the table above.
- `load_balance_hosts=random`.
- `sslnegotiation=direct`.

Earlier 1.6 development builds accepted these options with a DEBUG-only notice and then ignored them. The 1.5.5 driver applied socket tuning and random host selection where it supported them, so removing these options can change how connection failures are detected and how connections are spread across hosts.

- There is no automatic equivalent conversion. Review the fixed connector policy above before you remove or replace these options. If your deployment needs one of these behaviors, resolve that before upgrading.
- This validation runs before the store connects to or changes the database.
- Supported TLS modes and multi-host failover are still available. The host controls connection timeouts.

### Database format on first open

| Database found at open | Action |
|---|---|
| Busbar 1.5.5 store | Converted in place, in one transaction, by the 1.5.5 data step below |
| Format 3 | Adds the `records_by_key` scan index and advances the marker to 4 in one transaction, without rewriting records |
| Format 4 | One marker read, no write |
| Newer format than this build | Refused |
| Pre-release 1.6 format 1 (receipt era) or 2 (slot era without epoch rows) | Refused with an explanation. Recreate the database or run the 1.5.5 migration again. |

Tables that belong to other applications are left untouched.

### Rollout and rollback

1. Drain and stop every older store process before upgrading. A newer-format check cannot fence a process that is already open.
2. Reopen every node with this build.

The published v1.0.6 plugin used by Busbar 1.5.5 has no newer-format check. Do not reconnect older binaries to an upgraded database, and do not run store writers of mixed versions. To roll back, you need a pre-upgrade backup and the matching older build. Reopening the upgraded database with an older binary is not a rollback.

### The 1.5.5 data step

On every load path, `open` converts a Busbar 1.5.5 store in place, keyed on the store's own marker. Large 1.5.5 databases require a Busbar 1.6.0 core build with the extended open deadline and unbounded open step budget (earlier pre-release cores capped `open` at 30 s and 10,000 host steps). Everything happens in one `READ COMMITTED` transaction with `synchronous_commit = on` and the same bounds as every operation's transaction (`lock_timeout = '30s'`, `idle_in_transaction_session_timeout = '60s'`; only the advisory key below is waited for without a lock timeout), in this order:

1. **Advisory lock.** Takes the advisory key that 1.5.5's own migrate used. A 1.5.5 node booting alongside waits, and so does a peer's data step.
2. **Checks and locks before writing.** Checks for any other active session on the database whose `application_name` does not start with `busbar-1.6` (including live 1.5.5 writers and external tools). Takes exclusive locks on the nine legacy relations with a 10-second lock timeout: `credentials`, `store_revision`, `denylist`, `audit_log`, `keys`, `usage_ledger`, `usage_windows`, `usage_metering` and `busbar_schema`.
3. **Credentials gate.** Asks the recoverable-credentials gate (`h.migrate_admit`) before writing any data, DDL or marker.
4. **Native tables.** Creates the native DDL.
5. **Core-kind tables.** Reads each source table once, unsorted, through a cursor whose pages hold at most 500 rows or 1 MiB (tables containing rows >= 1 MiB split narrow and wide rows into separate cursors so one wide row does not slow the rest of the table). Copies `credentials`, `store_revision`, `denylist` and `audit_log` to their R0 records.
6. **Other legacy tables.** Copies `keys`, `usage_ledger`, `usage_windows` and `usage_metering` cell for cell, without interpreting them, as opaque legacy rows (table, then cells) in the import namespace.
   - Each legacy table starts with one row that names its role, its key cells and every column.
   - Core's migration reads these rows by name and assigns their meaning.
7. **Verification.** Verifies the copy in both directions.
8. **Import summary.** Writes the import summary.
9. **Renames.** Renames the 1.5.5 tables to `busbar155_*`. `busbar_schema` is renamed without being copied.
10. **Stub.** Installs a stub that makes 1.5.5's own open fail.
11. **Final check and commit.** Checks for live writers again, then commits.

<details>
<summary>Differences from Busbar 1.5.5</summary>

- **Diagnostic redaction.** Server diagnostics redact passwords throughout the connection and escape control characters.
- **Diagnostic length.** Diagnostics keep at most 4,096 source characters before escaping, plus a truncation suffix when needed. Escaping can make the final rendered text longer.
- **Message size limits.**
  - Before authentication, every message is limited to 30,000 bytes.
  - After authentication:

    | Message type | Limit |
    |---|---|
    | `DataRow` | 32 MiB |
    | `ErrorResponse`, `NoticeResponse`, `NotificationResponse`, `CopyData`, `RowDescription` | 1 MiB |
    | `ParameterDescription` | 262,146 bytes |
    | Other control messages | 30,000 bytes |

- **SCRAM iteration counts.** Valid legacy iteration counts from 1 through 100,000 are still accepted. Zero and counts with leading zeros are now refused as malformed RFC 5802 `posit-number` syntax. The former native parser accepted them and treated zero as one iteration.
- **Password preparation.** Passwords are prepared as PostgreSQL's own `pg_saslprep` prepares them when it stores a SCRAM verifier: RFC 3454's prohibited, unassigned (table A.1) and bidirectional tables applied to the mapped text before normalization, then current-Unicode NFKC. If preparation fails or produces an empty password, the original bytes are used, as the server does.
  - For example, U+1D2C is unassigned in table A.1, so a password that contains it keeps its original bytes although it would normalize to `A`. The CJK compatibility ideographs corrected after Unicode 3.2 (such as U+2F868) decompose as they do now. A password made only of U+00AD keeps its original bytes instead of becoming empty.
- **Socket options.** Socket tuning and `load_balance_hosts=random` are no longer applied, as described in [Review connection settings first](#review-connection-settings-first).
- **Settings bag.** The bag keeps exactly `url`. Any other key is dropped, reported once, and the canonical bag is returned.

</details>

## Building & Testing

The repository is a Cargo workspace of two crates:

- `store-postgres/` (`busbar-store-postgres`) contains all the SQL, schema and wire logic. It also carries the store's `PLUGIN` header, generated by `typed_plugin!`. A custom Busbar build can link this rlib statically and register `PLUGIN` as a row, so the build exports no symbol.
- `store-postgres-plugin/` (`busbar-store-postgres-plugin`) is the thin `cdylib` wrapper. It re-exports the logic crate and, behind the `dropped-in` feature, exports the header as the single C symbol `busbar_plugin` through `export!`.

Both crates forbid `unsafe`. The only Busbar dependency is `busbar-plugin-sdk`, a pinned Git dependency on [GetBusbar/busbar](https://github.com/GetBusbar/busbar). Building requires a Rust toolchain ([rustup](https://rustup.rs)). The pinned version is in [`rust-toolchain.toml`](rust-toolchain.toml).

Build the drop-in image, the release library with no dev units:

```sh
cargo build --release -p busbar-store-postgres-plugin --features dropped-in
```

This produces `target/release/libbusbar_store_postgres_plugin.so` (Linux), `libbusbar_store_postgres_plugin.dylib` (macOS) or `busbar_store_postgres_plugin.dll` (Windows).

CI exports `BUSBAR_PLUGIN_CDYLIB` to point at the built image, but the workspace's Rust tests drive the linked header (`Admitted::linked`) and do not load that file. The suite needs a PostgreSQL server in `BUSBAR_TEST_POSTGRES_URL`:

```sh
cargo build --release -p busbar-store-postgres-plugin --features dropped-in
BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_store_postgres_plugin.so" \
BUSBAR_TEST_POSTGRES_URL="postgres://busbar:busbar@127.0.0.1:5432/busbar" \
cargo test --workspace
```

The cluster test links the plugin crate directly, so it needs no image path. Its harness appends `sslmode=disable` to the URL, so this test runs over local plaintext and does not exercise TLS:

```sh
BUSBAR_TEST_POSTGRES_URL="postgres://busbar:busbar@127.0.0.1:5432/busbar" \
cargo test -p busbar-store-postgres-plugin --test rc1_cluster
```

Test layout:

| Location | Contents |
|---|---|
| `store-postgres/src` | Host-free unit tests: DSN and credential capture, SCRAM framing, the receive buffer, request decoding, metadata and statement parameters |
| `store-postgres/tests/` | Policy tests: `no_abi_names.rs`, `unsafe_forbid_policy.rs`, `pin_project_lite_policy.rs`, `dependency_policy.rs` |
| `store-postgres-plugin/tests/` | Scripted host tests: `rc1_promises.rs`, `wire_golden.rs`, `crypto_seam.rs`, `rc1_cluster.rs`, `r2_audit.rs` |
| [`testing/conformance/cases.toml`](testing/conformance/cases.toml) | Conformance cases |
| [`testing/native/`](testing/native/postgres-init.sh) | Scripts that initialize and verify a native PostgreSQL instance |

The suites that drive a real PostgreSQL server (the store suite, C-STORE-COMMIT and C-POOL-STATE (b)) need a live database. [ASSERTION-MIGRATION.md](ASSERTION-MIGRATION.md) records which assertions moved and why. Read [CONTRIBUTING.md](CONTRIBUTING.md) before contributing, and follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues through [SECURITY.md](SECURITY.md), not through public issues.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
