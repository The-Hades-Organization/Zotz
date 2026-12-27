# Releasing

For maintainers. Each version is a tag on a commit of `main` whose CI is green; [`release.yml`](../.github/workflows/release.yml) does the rest.

## A version on GitHub

1. In one pull request: the version in `Cargo.toml` (`[workspace.package]` and the internal crates in `[workspace.dependencies]`), `Cargo.lock`, the same in `gui/`, the dated section in `CHANGELOG.md` (it becomes the release notes, so use full links), the version in both READMEs (for a candidate, only the status: the commands keep installing the stable version), and the figures of `python3 corpus/scripts/measure.py --zotz <binary> --release <date>`.
2. When `main` is green, push the tag `v<version>`. The workflow checks it against the version and the changelog, builds each binary on a machine of its own architecture (x86_64 and aarch64), tries it on a capture of the corpus, and publishes the release with `SHA256SUMS`. A version with `-`, such as `1.0.0-rc.1`, is published as a pre-release, and *latest* stays on the last stable one.
3. Download the files, check `SHA256SUMS` and run `zotz --version`.

## The crates on crates.io

Not done yet: the first publication is 1.0.0, by the owner of the project. `publish = false` in `Cargo.toml` keeps it from happening by accident. The `package` job of CI builds every crate from its package, without publishing.

A published version cannot be replaced or deleted, only yanked. For 1.0.0:

1. In the pull request of the version, change `publish = false` to `publish = true` in `Cargo.toml` (removing the line breaks the workspace, because every crate inherits it). Correct the texts that say the crates are not published (`git grep -n 'crates\.io'` finds them: this page, `docs/stability.md`, the comment in `Cargo.toml` and the `package` job), and add `cargo install zotz` to both READMEs.
2. After the GitHub release is checked, on the tag and with a clean checkout, run `cargo publish --workspace --dry-run`, and then `cargo publish --workspace` with a token that can publish new crates. Cargo uploads the crates in an order that respects their dependencies, such as:

   `zotz-spec`, `zotz-capture`, `zotz-infer`, `zotz-sim`, `zotz-emit`, `zotz-review`, `zotz-sims`, `zotz`

   Expect it to stop partway: by default crates.io accepts five new crates and then one every ten minutes, and there are eight. Do not run `--workspace` again, because it fails on the crates already published. Wait as long as crates.io says and publish the others one at a time with `cargo publish -p <crate>`, in the order above. Asking crates.io for a higher limit beforehand avoids it.
3. In an empty folder, check `cargo install zotz --locked` and `zotz --version`.
4. Revoke the token.

`emit simulator` keeps asking for `--zotz-path` or `--zotz-git`. Generating crates that depend on the published version is a separate change, possible once the version is out.
