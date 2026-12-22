# Contributing to busbar-store-postgres

Thanks for your interest in improving `busbar-store-postgres`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `store-postgres/` holds the plugin's logic and `store-postgres-plugin/` is the thin `cdylib` that packages it as a droppable `kind: store` plugin. busbar itself is a git dependency
that follows the engine tag in `.busbar-ref`, permanently `engine-green`; `Cargo.lock` records the exact commit. The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the pin); change them there, not here.

## This repo tests itself against busbar

Internal CI resolves the `engine-green` tag in `.busbar-ref` to one commit when a pipeline starts and
tests against that commit. It runs formatting,
strict Clippy, dependency checks and this repository's ordinary Rust tests. The tests drive the plugin through `busbar-plugin-test` (the safe test host: no `unsafe`, no loader back doors; R131 scans for them). CI exports the
absolute path of the release cdylib it built in its own step as `BUSBAR_PLUGIN_CDYLIB` (declared under
`[package.metadata.busbar.test-artifacts]`). The Rust tests in this repository do not read it: they drive the
linked header (`Admitted::linked`), so they do not check that the dropped-in library exists or exports
`busbar_plugin`. That check is left to tooling outside this repository's tests.

Keep product assertions in this repository. Exercise both the linked and the dropped-in image and retain negative
cases that distinguish a refused input or failed operation from success. There is no shared kind
script or generated host adapter. Configure any real service backends and existing test-only
features in this repository's registry entry; test-image features do not change production builds.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## GitLab CI runner commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p busbar-store-postgres-plugin --lib --features dropped-in --target-dir target/dropped-in
BUSBAR_PLUGIN_CDYLIB="$PWD/target/dropped-in/release/libbusbar_store_postgres_plugin.so" cargo test --release --workspace --locked
```

The README's Tests section names any live backend the full suite needs. Add or update
tests for any behavior change, and update the README when you change behavior or
config. Keep commits focused and describe what changed, why, and how it was verified.
