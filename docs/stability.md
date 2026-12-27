# Stability

What you can build on, from v0.6.0 on, and how it changes. Three surfaces are stable: the specification file, the command line and the hooks. Everything else in the repository can change in any release.

## What is stable

| Surface | Stable | Reference |
|---|---|---|
| Specification file | The keys and enum values in the reference, and their meaning. Files of earlier schema versions keep being read | [spec-format.md](spec-format.md) |
| Command line | The names of commands and options, the meaning of the values an option accepts, exit codes, and the keys, at every level, of the `--json` output of the commands listed in [cli.md](cli.md#json-output) | [cli.md](cli.md) |
| Hooks | The `zotz_sim::Hooks` trait and the types its methods use, `Simulator::with_hooks` and `Fleet::with_hooks`. In a generated simulator: `src/hooks.rs` with a `Behavior` that implements `Default` and `crate::handlers::Handlers` (with several channels, one `src/hooks/<channel>.rs` and `crate::handlers::<channel>::Handlers` for each), and the method names of that trait for the same specification | [hooks.md](hooks.md) |

## What is not

- **What Zotz infers.** A better detector gives another specification for the same capture: other fields, names and types. The format is stable, the result is not. Keep the specification file you have reviewed instead of inferring it again.
- **The simulator's answers.** The same specification and recording can get a better answer in a later version. The results of each version on the corpus are in [fidelity.md](fidelity.md#measured-on-the-corpus).
- **Text for people:** messages on the terminal, tables, `--help`, reports and the layout of generated code. Use `--json` and exit codes in scripts.
- **Other files and protocols:** relay recordings, session logs, event scripts, `--state-dir`, the target manifest, `zotz sims` configurations, the `--json` output of `zotz sims` and the MCP tools. A change that breaks them is in the changelog.
- **The Rust API** of the crates, except the hooks. The crates are not on crates.io.
- `zotz capture` (needs a build with the `live` feature) and the desktop interface in `gui/`.

## How it changes

- **Added in any release:** optional keys, enum values, commands, options, keys in `--json`, and hook methods with a default that changes nothing. A reader must ignore keys it does not know. In a hook, read fields by name (`closed.session`) instead of destructuring the whole struct, build values with their constructors (`HookReply::new`, `Rejection::silent`) instead of a struct literal, and give a `match` on `StreamCommand` or `WriteDecision` a `_` arm. Then a new field or variant does not break your code.
- **Renamed:** the old name of a command or option keeps working until the next major version, and using it prints a warning.
- **Removed, or given another meaning:** only in a new major version, with the steps to update in the changelog. While the project is before 1.0, a minor version can do it too, under the same condition.
- **Specification file:** an incompatible change raises `schema_version`, and Zotz upgrades older files when it reads them ([rules](spec-format.md#schema-version)).

A security fix can break these rules when there is no other way. The changelog then says what changed.

## How it is checked

The tests compare the commands and options of the executable with `crates/zotz/tests/cli_surface.txt` and compile a set of hooks that uses the hook API (`crates/zotz-sim/tests/hooks_surface.rs`). Specifications written by earlier releases are read in `crates/zotz-spec/tests/written_by.rs`, and CI runs the published 0.5.2 against the new version ([upgrading.md](upgrading.md#how-it-is-checked)). A pull request that changes one of these files changes a stable surface.

No test holds the full set of `--json` keys, the values an option accepts, positional arguments or the generated method names: a review has to catch a change there.
