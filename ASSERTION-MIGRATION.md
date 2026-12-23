# Assertion migration (W1-P-STORE-POSTGRES, MIN-3 port)

Every test the repo held before the port, judged under TEST-VALUE: kept (and where it runs now), reshaped, or
dropped with its reason. A wanted assertion is never weakened; what cannot run host-free moves to QA with the
case named, not deleted silently.

Tests drive the plugin only through `busbar-plugin-test` (the safe test host: no `unsafe`, none of the loader back
doors R131 scans for). Nothing is compiled locally; GitLab CI builds, lints and tests.

## Native host consumer (source candidate; CI qualification pending)

`tests/native_host.rs` runs the existing ten-case `StoreHarness` suite over this plugin's
normal host I/O via `FakeNeeds::with_sockets`. The job provisions distinct empty databases
in `BUSBAR_TEST_POSTGRES_CASES_FILE` (JSON object from exact suite case ids to libpq DSNs)
and explicit PEM CA roots in `BUSBAR_TEST_POSTGRES_CA_FILE`. Each DSN selects one numeric
loopback endpoint, TLS, and a certificate-valid server name (`hostaddr` may supply the
numeric dial address). Missing cases, repeated database identities, missing trust and TLS
failures fail the test. No suite case or assertion is selected away; the existing endpoint,
refusal and socket-lifecycle checks remain mandatory. Missing provisioning fails in CI.

This requires the coordinated SDK source pin and the facade's dev-only `test-seal` and
`target-sockets` features. Source wiring is not evidence that native CI or full 1.5.5
migration/restore qualification passed; those still require exact coordinator-owned runs.

## Kept, host-free (`store-postgres/src`)

| Test file | State |
|---|---|
| `tests/pgwire.rs` (connection string, endpoints, hostaddr, sslmode, `prefer`/`allow` BUSBAR-3142 text, declined-TLS text, socket options, `require_auth`, SCRAM server-first/-final grammar, message limits, row/error Debug redaction, percent decoding) | kept. Reshaped: the `connect_timeout` pair now asserts only the whole-second grammar (the host's own dial and step timeouts bound a connect, there is no per-store bound); the Unix-socket refusals became `a_socket_directory_host_is_a_unix_endpoint_in_every_url_form` (`unix:<dir>/.s.PGSQL.<port>`, no TLS, core judges it); the tracing-capture harness is gone with `tracing` (nothing logs any more). |
| `tests/receive.rs` (receive-buffer ownership and erasure) | kept unchanged. |
| `tests.rs` (captured DSN passwords redact peer echoes, server diagnostics escape and bound) | kept; the redaction now runs over the store's own wiping secure types. |
| `settings_schema_tests.rs` | kept; the schema now accepts the 1.5.x bag shape (round 31: it covers every bag `open` accepts) and carries no `x-busbar-secret`. |
| `credentials/capture_tests.rs`, `credentials/decode_tests.rs`, `credentials/saslprep.rs` tests | kept; the capture helper reads the wiping password directly (no chip observer). |

## New, host-free

| Test | What it holds |
|---|---|
| `tests/native_tests.rs` (request pieces) | `prelude_order` lock sets (N12, `lock_plan`), the time guard interval and its flags, a slot or sequence that cannot be recorded (a sequence past int8 refused before any read), the condition reads (an absence reads only the address, an exact value only at its length). The decode of a read, a scan page and a commit (N1, G1, G2, `decode_commit`) is the SDK's and is tested there. |
| `tests/native_tests.rs` | the metadata the store writes and judges (version 4, earlier versions decode so open refuses them by name, M4), `info` facts, failure to `Fail` class mapping (a server error keeps its SQLSTATE; a refused role or grant, a read-only standby and a full server are not "unavailable"), statement parameter counts, the scan page's row-by-row walk (its row and byte stop runs against a live server in QA), slot-row replay and judgement. |
| `cells.rs`, `wire.rs`, `secure.rs` unit tests | the R0 cell codec read back by the SDK's `Records`; the per-instance kept-session LRU (C-POOL-STATE rules (b), (e)); the wiping text and bytes. |
| `store-postgres-plugin/tests/conformance.rs` | `suites::migrate` refusal cases that need no server (no url, a non-text url, a blank url, not a connection string, `prefer`/`allow`, no user). |
| `store-postgres-plugin/tests/abi_scan.rs` | R131 (from STH-P, unchanged). |

## Dropped or moved to QA (with reason)

| Old test | Reason |
|---|---|
| `store-postgres/src/tests/auth.rs`, `tests/tls.rs` (fake server and in-test TLS proxy over the loader's connection table) | needed the loader's `ConnTable` (an R131 back door); TLS is now the host's STARTTLS, the store sends the SSLRequest only. The policy texts stay asserted in `tests/pgwire.rs`; the TLS handshake and the authentication exchange against a real server run in QA. |
| `credentials/transferred_tests.rs` (SCRAM, MD5, cleartext framing against an independent `ring` oracle) | the exchange now runs on the host's crypto (`h.pbkdf2_sha256`, `h.hmac`, `h.digest`), which a host-free test cannot call. The exchange is exercised against a real server in QA (SCRAM-SHA-256, plus `require_auth` refusals). The SCRAM grammar checks stay. |
| `v4/native_tests.rs`, `v4/lifecycle/native_tests.rs`, `tests/kept_product.rs`, `legacy/native_tests.rs` (live server through the loader) | the loader and its `Backend` shell are gone (the MIN-3 store has `read`/`scan`/`commit`/`clock`/`info` only). The M1 cases C-STORE-COMMIT (STORE-TRANSACTIONS §8 item 18), the slot-row transaction counters and the no-growth cases run in QA against a live server. |
| `tests/self_migrate.rs` (the 1.5.5 data step, 803 lines, live server) | the data step is `migrate.rs`, called from `open`; `suites::migrate` plus a live 1.5.5 fixture run it in QA (settled bag written back, a second open one marker read and no write; the red arms of MOB-P1). In this repo `store-postgres-plugin/tests/rc1_cluster.rs` migrates a seeded 1.5.5 schema (`tests/fixtures/{schema,seed}-1.5.5.sql`) to its commit on the CI server. The binary-written fixtures (`tests/fixtures/1.5.5`) are removed from this repo with the loader harness that read them; QA re-adds them beside the live test. |
| `source_interpretation/**`, `legacy/**` (historical readers) | deleted by IF §8.1: the old-format code is the `migrate` module, reachable only from `open`. Their tests went with them. |
| `store-postgres-plugin/tests/e2e.rs`, `conformance.rs` (old), `kernel_startup_kit.rs`, `no_retention.rs`, `reference_url.rs`, `former_names.rs`, `settings_schema.rs`, `support/**`, `common/**` | loader and kernel harnesses. `former_names` is the `plugin!` arm (C-ALIAS in core); `reference_url` is core's `D_REF_PATH` binding (C-REF-PATH) plus `describe` declaring `/url`; `kernel_startup_kit` needs epoch rows and is owed at W2-SW-STORE; the growth and boot cases are QA's. |
| `v4/lifecycle/**` (bootstrap, snapshot, control, guards, origin) | store lifecycle is core's now (fences, epochs, closure, initialization via `Absent(root)`); the store runs M1 and decodes no control record. |

## Not carried

`declares.json` (inert). `testing/settings/integer_token*.rs` (an orphan helper nothing included) is deleted.

## Shared Store custody and preparation

The regression-first request tests retain payload ownership after wiping the encoded input,
mutation input order, and mutation-only generation targets (including slot closure and excluding
read-only/generation-condition namespaces). Request/scan key comparisons use borrowed slices because
the SDK byte owner intentionally has no Eq implementation. The former private byte-owner test retains
its growth/content/copy assertion; its Debug expectation now names the SDK's length-only rendering.
Credential equality still compares secret contents through the existing constant-time comparison.

Shared `try_decode_commit`/`try_prelude_order` prepare commit metadata before backend work. Native
read/scan payloads copy directly from borrowed PostgreSQL columns into the shared byte owner; scan
budget admission precedes copying. `write_row` preserves RowRec+key||value and Writer Full mapping.
No SQL, physical format, fingerprint, replay/fence/predicate order, or native suite assertion changes.

This source candidate does not claim blanket custody completion: credential text ingestion still
uses the existing private SecureString and cold infallible capture/clone APIs; protocol framing and
receive storage (`pgwire.rs`, `pgwire/receive.rs`, `wire.rs`), migration buffers (`migrate.rs`, `cells.rs`),
canonical settings, and final SDK Reply/Out custody remain separately named boundaries. Allocation
failure/cancellation/freed-byte qualification requires CI; formatting is not runtime proof.
