# Upgrading to 1.0

1.0.0 has the same code as 0.6.3 and 1.0.0-rc.3. 1.0.1 only corrects what its [changelog](../CHANGELOG.md#101---2026-12-27) lists.

| You have | What to do |
|---|---|
| 1.0.0, 0.6.3 or 1.0.0-rc.3 | Install the new binary. Nothing has to be converted, and generated simulators can stay as they are |
| 0.6.2 or 1.0.0-rc.2 | The same, and read about the permissions of new files in [step 3](#steps). Look again at the files you masked: 1.0.0 finds [more forms](../CHANGELOG.md#063---2026-12-27). Build your generated simulators again ([step 5](#steps)): the old ones create logs and state with the default permissions of the system |
| 0.6.0, 0.6.1 or 1.0.0-rc.1 | The same as from 0.6.2, and read the *Security* section of [0.6.2](../CHANGELOG.md#062---2026-12-27). From 0.6.0, read also [0.6.1](../CHANGELOG.md#061---2026-12-27) |
| 0.5 | Everything below |

A generated simulator that names a tag in its `Cargo.toml` keeps that engine. To move it to 1.0.1, see step 5.

## From 0.5

What to do when you move from any 0.5 release to 0.6 or 1.0. From 0.4 or older, when the project was called Camazotz, read first the *Changed* section of [0.5.0](../CHANGELOG.md#050---2026-12-24).

Nothing has to be converted. These files of 0.5 work as they are:

| File | What to do |
|---|---|
| Specification (`spec.json`) | Nothing. The format is still `schema_version` 1 |
| Relay recording (`.cmzrelay`) and captures | Nothing |
| Generated simulator, and its `src/hooks.rs` | It keeps compiling. Build it again to get the fixes of the newer version (below) |

## Steps

1. **If you are on 0.5.1 or older**, read the *Security* section of [0.5.2](../CHANGELOG.md#052---2026-12-27). It says which generated crates to make again and which shared files to look at.
2. **Install the new binary** as the [README](../README.md#install) says, and check it with `zotz --version`.
3. **Look at your scripts:**
   - `mask --json` and `export --json` print only the JSON. A script that skipped the first line has to stop doing it.
   - `zotz sims config save --json` and `zotz sims config delete --json` print JSON. They printed text.
   - `--camazotz-path`, `--camazotz-git` and `--camazotz-rev` still work and print a warning. Use `--zotz-path`, `--zotz-git` and `--zotz-rev`.
   - A manifest with `decrypt_plugin` needs `--allow-manifest-plugin` in the command, since 0.6.2. Without it the command stops with exit code 2 and shows the program that the manifest asks for. Look at that program before you add the option, above all when the manifest came from someone else. `--decrypt-plugin` works as before.
   - A script that reads the text output finds control characters written as `\u001b`, since 0.6.2. The JSON output has the same values.
   - The files that Zotz creates can be read only by their owner (mode 0600), and the folders too (0700), since 0.6.3: specifications, recordings, captures, exports, reports, generated code, simulator logs and state. If another user or service reads them, change the permissions with `chmod` after the first run: a file or folder that already exists keeps its own when Zotz writes it again. A file with a new name on each run, such as the logs of `zotz sims run`, needs it each time, or a reader that runs as the same user. For the same reason, files made by earlier versions stay as they are, so close the ones that others should not read. The build files that `cargo` creates, and what you redirect with `>`, follow the `umask`.
4. **Look at simulators with several channels.** One whose ports collide now stops with an error instead of starting with some channels missing. Give each channel its own port with `--listen <channel>=<address>`. TCP channels can still share exactly the same address.
5. **Build your generated simulators again.** The engine is compiled into each executable, so an old executable keeps the old behaviour. There are two ways:
   - **Keep the crate and change the engine.** If its `Cargo.toml` points to a tag, change `rev` in both `zotz-sim` and `zotz-spec` to the new one. If it points to a folder, update that checkout to the new tag. Then run `cargo build --release` in the crate. The new executable is in `target/release/`: the one that `emit simulator --build` left in `bin/` stays old, so replace it or delete it.
   - **Generate it again.** Run the new `emit simulator` with every option of the first time (`--name`, `--role`, `--filter`, `--manifest` and the others, with `--zotz-rev` at the new tag), the same specification, recording and `-o`, and `--build --release`. It replaces the executable in `bin/` and keeps your hooks files, but writes `Cargo.toml` again, without the dependencies you had added for the hooks. If you have any, leave out `--build`, add them back, and then run `cargo build --release` as above.

## If the result changes

A newer version can infer another specification from the same capture: other fields, names and types. To keep a specification you have reviewed, keep its file and do not infer it again. [stability.md](stability.md) says what can change and what cannot.

To go back, install the binary of the earlier version from its [release](https://github.com/The-Hades-Organization/Zotz/releases); 0.5.0 has none and has to be built from its tag. A file that the newer version wrote can have optional keys that the older one ignores, and loses if it writes the file again, so keep a copy of the specifications you edit. From 1.0.1 to 1.0.0 or 0.6.3 no data is lost by the change, but `relay` erases again an earlier recording when it cannot start, and stops when the path of the recording is too long, unless you give `--control`. In 0.6.2 and 1.0.0-rc.2, new files have the default permissions of the system again, and `mask` misses the forms added in 0.6.3. In 0.6.1 and older, and in 1.0.0-rc.1, the security problems corrected in [0.6.2](../CHANGELOG.md#062---2026-12-27) come back too, and `--allow-manifest-plugin` does not exist: take it out of your scripts.

## How it is checked

CI runs [`corpus/scripts/upgrade.py`](../corpus/scripts/upgrade.py) with two published binaries, 0.5.2 and 1.0.0, each against the one just built. The old binary infers a specification from every capture of the corpus, records conversations with `relay` over TCP and UDP, and generates a simulator. The new one reads the specifications and the recordings and must read as many exchanges and give no lower fidelity than the old one for the same files. The simulator is compiled with the current crates, first as the old version wrote it, with hooks added, and then generated again over itself.

The check does not cover the files that are [not stable](stability.md#what-is-not), such as `--state-dir` and the configurations of `zotz sims`.
