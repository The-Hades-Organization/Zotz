<p align="center">
  <img src="assets/banner.svg" alt="Zotz: hear the echo, rebuild the device. Protocol spec, device simulator and fidelity score, inferred from pcap traffic. In Rust." width="100%">
</p>

# Zotz

**English** · [Português (Brasil)](README.pt-BR.md)

Zotz turns captured traffic into a device simulator. Give it a pcap of a device talking to its client. It infers the message types, the fields and the states of the conversation, then serves a simulator that answers in the device's place and measures how closely it matches the recording. It also writes a Wireshark dissector, a Kaitai Struct description and a Rust parser.

[Website](https://zotz-hades.vercel.app) · [Every command](docs/cli.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)

> **Status:** stable, version 1.0.1. The specification file, the command line and the hooks are [stable in 1.x](#compatibility-in-1x). Fidelity depends on the protocol: see the [measured results](#measured-results) and the [limits](#scope-and-limits) before relying on a simulator.

The project was called Camazotz until version 0.5.0. *Zotz* is the word for bat in several Mayan languages, and Camazotz is the bat god of Xibalba. A bat understands a space it cannot see from the echo that comes back; Zotz does the same with protocols.

If this tool is useful to you, consider leaving a ⭐: it helps other people find it.

## Install

On Linux, x86_64 or aarch64, download the binary of the [latest release](https://github.com/The-Hades-Organization/Zotz/releases/latest). It is static, so it needs neither Rust nor a particular glibc:

```sh
curl -fL --remote-name-all "https://github.com/The-Hades-Organization/Zotz/releases/latest/download/{zotz-x86_64-unknown-linux-musl,SHA256SUMS}" &&
sha256sum --check --ignore-missing SHA256SUMS &&
install -Dm755 zotz-x86_64-unknown-linux-musl ~/.local/bin/zotz
```

On aarch64, replace `x86_64` with `aarch64`. `~/.local/bin` has to be in your `PATH`. To update, run the same commands again and read the [upgrade guide](docs/upgrading.md).

With Rust 1.88 or newer and a C linker, you can also install it from crates.io:

```sh
cargo install zotz --locked
```

Or build it from the repository:

```sh
git clone --branch v1.0.1 https://github.com/The-Hades-Organization/Zotz zotz
cd zotz
cargo install --locked --path crates/zotz
```

The binary has every command, with these limits:

| To do this | You also need |
|---|---|
| Infer, simulate, measure, compare, review, write the dissector, the Kaitai description, the parser source and the reports | Nothing |
| `emit simulator` | The source of the Zotz crates, which the generated crate depends on: a clone (`--zotz-path DIR`), or the repository at a tag (`--zotz-git https://github.com/The-Hades-Organization/Zotz --zotz-rev v1.0.1`) |
| Compile the generated simulator (`emit simulator --build`, `sims build`) | Rust 1.88 or newer and a C linker. The executable that comes out needs neither, nor the source |
| `capture`, from a network interface | A build from the repository with `--features live` and libpcap. `relay` works in the binary |
| The desktop interface | A build from [`gui/`](docs/sims-manager.md#the-desktop-interface), with Rust 1.100 or newer and the system libraries listed there |

## Quick start

The examples use the captures of the repository. Clone it to follow them, unless you already did to build Zotz:

```sh
git clone --depth 1 --branch v1.0.1 https://github.com/The-Hades-Organization/Zotz zotz
cd zotz
```

Infer the protocol of a Modbus/TCP capture of the test corpus, and measure the simulator against it:

```sh
zotz infer corpus/modbus/capture.pcap -o spec.json
zotz fidelity --spec spec.json corpus/modbus/capture.pcap
```

The report has the result per level, and then per message type:

```
| Level | Check | Passed | Share |
|---|---|---|---|
| N0 | response identical to the recorded one | 145/147 | 98.6% |
| N1 | response equivalent field by field (dynamic fields checked by their rule) | 145/147 | 98.6% |
| N2 | request accepted by the state machine | 150/150 | 100.0% |
| N3 | read returns what was written | 12/12 | 100.0% |
| N4 | spontaneous messages at the recorded rhythm | 0/5 | 0.0% |
```

Serve the simulator:

```sh
zotz simulate --spec spec.json --recording corpus/modbus/capture.pcap --listen 127.0.0.1:5020
```

From another terminal, read seven input registers with transaction id `0x0063`:

```sh
python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 5020))
s.sendall(bytes.fromhex("0063 0000 0006 03 04 0085 0007"))
print(s.recv(256).hex(" "))'
```

```
00 63 00 00 00 11 03 04 0e 47 1c 5e 58 66 07 96 79 ee 1a be d6 e3 c9
```

The registers are the recorded ones, and the transaction id is the one just sent.

The other outputs come from the same specification:

```sh
zotz emit dissector --spec spec.json --capture corpus/modbus/capture.pcap -o modbus.lua
zotz emit simulator --spec spec.json --recording corpus/modbus/capture.pcap -o device-sim --zotz-path "$PWD" --build
```

The second command compiles the simulator, so it needs Rust. It leaves a standalone executable in `device-sim/bin/device-simulator`.

### With your own device

Use a pcap you already have, or put `relay` between the client and a device on your bench. Here the device is at `192.0.2.10:502`, and the client connects to `127.0.0.1:5020` instead:

```sh
zotz relay --listen 127.0.0.1:5020 --upstream 192.0.2.10:502 --role server -o session.rec
```

Use the client as usual, then stop `relay` with Ctrl+C. The recording takes the place of the capture:

```sh
zotz infer session.rec -o device.json
zotz fidelity --spec device.json session.rec
zotz simulate --spec device.json --recording session.rec --listen 127.0.0.1:5020
```

Zotz learns by comparing messages, so record each action several times, with different values. For UDP, add `--transport udp` to `relay`.

If the device is the side that connects, point the device at `relay`, give the address of your software in `--upstream` and use `--role client`. In `simulate`, use `--connect` with that address in place of `--listen`.

## What you get

| Output | Command |
|---|---|
| Specification in JSON: message types, fields, states, each inference with its confidence | `infer` |
| Running simulator, of one device or thousands | `simulate` |
| Simulator as a Rust crate and an executable, with hooks for your own behaviour | [`emit simulator`](docs/emit-simulator.md) |
| Fidelity report per level | [`fidelity`](docs/fidelity.md) |
| Wireshark dissector in Lua | [`emit dissector`](docs/dissector.md) |
| Kaitai Struct description, Rust `nom` parser, fuzzing grammar | [`emit kaitai`, `emit nom`, `emit fuzz`](docs/emit.md) |
| Report in Markdown and state diagram | `emit report`, `emit diagram` |
| Differences between two versions of a protocol | `compare` |
| Specification with your corrections: fields renamed, merged, split or reclassified in the terminal | [`review`](docs/review.md) |
| Copy of a capture, recording or specification with the credentials it recognises replaced | [`mask`, `export --sanitize`](#files-you-share-and-files-you-receive) |

[docs/cli.md](docs/cli.md) has an example of every command.

## How it works

```
capture ─► messages ─► message types ─► fields ─► field meaning ─► conversation state ─► specification
                                                                                            │
                                         simulate ◄── emit simulator ◄──────────────────────┤
                                            │                                               │
                                          diff ──► fidelity report                report, dissector
```

1. **Capture.** Read a `pcap`/`pcapng`, or record a live conversation with `relay`, a TCP or UDP proxy between the client and the device that knows the direction of every message.
2. **Infer.** Find message boundaries, group messages into types, split them into fields and classify each field (constant, length, counter, enumeration, string, checksum, timestamp, session id, echo). Every inference carries a confidence score.
3. **Simulate.** Serve the specification as a fake device, or as a fake client when the device is the one that dials out. `emit simulator` is the main output: it writes a Rust crate and, with `--build`, a ready executable with the same options as `simulate` ([docs/emit-simulator.md](docs/emit-simulator.md)).
4. **Measure.** Send the same sequence to the real target and to the simulator and compare, level by level.

## Fidelity levels

| Level | The simulator can |
|---|---|
| **N0 Replay** | Repeat recorded responses for identical requests |
| **N1 Dynamic fields** | Recompute counters, lengths, CRCs, timestamps and echoed session ids |
| **N2 Conversation state** | Follow handshake, authentication, keepalive and reconnection in the right order |
| **N3 Stateful data** | Keep what was written and return it in later reads |
| **N4 Timing and spontaneous events** | Honour intervals and timeouts and send messages nobody asked for |
| **N5 Behaviour** | React like the original to new input, through hooks a human fills in |

`zotz fidelity` measures N0 to N4. N5 is never inferred: a human writes it. Details in [docs/fidelity.md](docs/fidelity.md).

## Measured results

Share of the exchanges that pass at each level, on part of the [test corpus](corpus/README.md):

| Corpus | Protocol | N1 | N2 | N3 | N4 |
|---|---|---|---|---|---|
| `dns` | DNS over UDP | 100.0% | 100.0% | - | - |
| `modbus` | Modbus/TCP | 98.6% | 100.0% | 100.0% | 0.0% |
| `mqtt` | MQTT 3.1.1 | 98.1% | 90.5% | - | 0.0% |
| `textrpc-real` | Text with irregular headers, one session | 100.0% | 22.2% | - | - |
| `twover` (v1) | Binary with a length prefix | 66.8% | 100.0% | 100.0% | - |
| `tlsrpc` | Text lines in TLS, with the key log | 66.7% | 100.0% | - | - |
| `statusbyte` | Binary framed by status bytes | 47.2% | 100.0% | - | 0.0% |
| `bannerbin` | Binary, no length prefix, device speaks first | 22.6% | 0.0% | 38.3% | 58.3% |
| `mixseg` | Binary, request and response not paired by the inference | - | 0.7% | - | 95.3% |

`-` means that the level does not apply or could not be measured. In `modbus` and `statusbyte`, N4 is zero because Zotz left some recorded responses without their request and counted them as unprompted messages. Of the 31 corpus folders, 21 measure 100% in N1. The [full table](docs/fidelity.md#measured-on-the-corpus) has all of them, with the counts and the commands, and [issue 116](https://github.com/The-Hades-Organization/Zotz/issues/116) tracks the low figures.

These figures come from `zotz infer` followed by `zotz fidelity` on the same capture, with version 1.0.1. They say how well the simulator reproduces what was recorded, not how it answers requests that were never captured. Most of the corpus is synthetic, made for this project.

## When to use it

It fits when you have to test or integrate software against a device you do not have at hand, need many copies of a device for a load test, or want a first dissector or parser of an undocumented protocol.

It does not fit when the traffic is encrypted and you do not have the key, when the protocol already has a good simulator, or when the simulator must reproduce logic that never appears in the capture. That part you write in [hooks](docs/hooks.md).

## Related tools

| Tool | What it does | Difference |
|---|---|---|
| [Netzob](https://github.com/netzob/netzob) | Infers message formats and state machines, generates traffic as client or server, and fuzzes | A Python library, driven by scripts. It also does active inference, which Zotz does not. Last commit in January 2023 |
| [Pulsar](https://github.com/hgascon/pulsar) | Learns a model of a protocol from pcap, simulates it and fuzzes | Its focus is stateful fuzzing. Last commit in June 2022 |
| [tcpreplay](https://github.com/appneta/tcpreplay) | Sends the packets of a pcap back to the network | Replays packets; it does not infer the protocol to answer a new request |

Zotz measures its own simulator against the recording, level by level, and builds it as an executable. [docs/literature.md](docs/literature.md) has the research behind it and more tools.

## Simulator fleets and MCP

`zotz sims` manages a folder of generated simulators: it builds versions, runs fleets in the background and saves configurations ([docs/sims-manager.md](docs/sims-manager.md)). There is a desktop interface in `gui/`, and `zotz sims mcp` offers the same operations to an assistant over MCP ([docs/sims-mcp.md](docs/sims-mcp.md)). The MCP server manages simulators; it does not infer protocols.

## Crates

| Crate | Role |
|---|---|
| `zotz-capture` | pcap, stream reassembly, `relay` |
| `zotz-infer` | framing, types, fields, detectors, states |
| `zotz-spec` | specification model and serialization |
| `zotz-sim` | generic simulator and `diff` |
| `zotz-emit` | report, dissector, generated simulator crate |
| `zotz-review` | specification over a capture, and its manual review |
| `zotz-sims` | manager of generated simulators, MCP server |
| `zotz` | command line and terminal UI |

See [docs/architecture.md](docs/architecture.md).

## Files you share, and files you receive

Captures and specifications can carry passwords, serial numbers and addresses. Make a masked copy before you share one:

```sh
zotz mask capture.pcap -o masked.pcap
```

**`mask` does not find every secret.** It goes by the name of the key, so it misses, among others, `password|abc` and a secret under a name it does not know. For those you can write rules in a file and pass it with `--mask-file`. A value split between two UDP datagrams is missed even with a rule that looks for its key. Look for the values you know in the masked file before you share it. [docs/sanitizing.md](docs/sanitizing.md#check-the-file-before-you-share-it) lists what is not found.

With files from someone else:

- A `manifest.toml` can name a program that decrypts the capture. Zotz runs it only with `--allow-manifest-plugin`; without it, the command stops and shows what would run. Look at that program before you add the option.
- In a folder of simulators, only `zotz sims run` and `zotz sims build` run code from the folder. `emit simulator --build` also does, when its output folder already has a crate.

The files Zotz creates can be read only by your user (mode 0600, and 0700 for folders). What already exists keeps its permissions, and the files that `cargo` creates when it builds a simulator follow your `umask`.

## Compatibility in 1.x

The specification file, the command line and the hooks change incompatibly only in a new major version, or when a security fix leaves no other way. A command or option that is renamed keeps its old name until then.

What Zotz infers and what the simulator answers can change in any release, so keep the specification file you reviewed instead of inferring it again. The Rust API of the crates, the `--json` output of `zotz sims` and the MCP tools are not covered either. [docs/stability.md](docs/stability.md) has the full list.

Only the latest release of 1.x gets [security fixes](SECURITY.md). A generated simulator has the engine of the version that built it: build it again to get a fix.

## Scope and limits

- Encrypted traffic is only detected and reported, unless you have the key: `--tls-keylog` reads TLS 1.2 and 1.3 with a key log (`SSLKEYLOGFILE`), and `--decrypt-plugin` runs [a program of yours](docs/v0.3.0/decrypt.md#cipher-plugins) that decrypts.
- The internal logic of a device (N5) and anything that never appeared in a capture are not inferred.
- Zotz learns only from traffic that was recorded. Probing the device to learn more, and resending changed messages, do not exist yet; they are planned for [after 1.0](docs/roadmap.md#after-10). `diff`, `fidelity` and `accept` can send requests to a device: the one whose address you give or, with `--allow-active`, the first one that connects to the port you open.
- CI tests only Linux. Version 1.0 rests on automated tests, the corpus and a security audit that the project made itself; there was no period of use before it. `zotz capture` was compiled and read, but not tried.

## Responsible use

Capture only traffic you are authorised to capture. On production devices, capture passively; `relay`, `diff`, `accept`, and `fidelity` against a real device, belong on bench or staging equipment. A simulator must never present the identity (serial, MAC) of a real device in production. See [SECURITY.md](SECURITY.md).

## Development

Rust 1.88 or newer. The commands CI runs are listed in [CONTRIBUTING.md](CONTRIBUTING.md).

Test targets (reference simulators, captures, results) live outside the repository; see [docs/targets.md](docs/targets.md).

## Documentation

- [docs/cli.md](docs/cli.md): every command, with examples and exit codes.
- [docs/stability.md](docs/stability.md): what is stable and how it changes.
- [docs/upgrading.md](docs/upgrading.md): what to do when you come from an earlier version, and how to go back.
- [docs/roadmap.md](docs/roadmap.md): features by version.
- [docs/fidelity.md](docs/fidelity.md): fidelity levels and how they are measured.
- [docs/spec-format.md](docs/spec-format.md): the specification file.
- [docs/hooks.md](docs/hooks.md): behaviour you write yourself.
- [docs/review.md](docs/review.md): looking at a specification over a capture, and correcting it.
- [docs/architecture.md](docs/architecture.md): pipeline and crates.
- [docs/sims-manager.md](docs/sims-manager.md) and [docs/sims-mcp.md](docs/sims-mcp.md): the simulator manager, from the CLI, over MCP and as a desktop interface (`gui/`).
- [docs/sanitizing.md](docs/sanitizing.md): masking sensitive values in captures and specifications.
- [docs/targets.md](docs/targets.md): test targets, target manifest and validation routine.
- [docs/decisions.md](docs/decisions.md): decisions taken and open questions.
- [docs/literature.md](docs/literature.md): research and related tools.

## License

MIT. See [LICENSE](LICENSE).

## Disclaimer

Zotz observes, relays, replays and imitates network traffic. Use it only on equipment, networks and traffic that you own or are expressly authorised to work with. Capturing or intercepting communications, accessing devices or running active modes without that authorisation can be illegal where you are, and can breach contracts, licences or terms of service.

Do not use Zotz or the simulators it generates to:

- access, control or disrupt systems you are not authorised to use;
- bypass authentication, encryption, licensing or other protections;
- present a simulator to a production system as a real device, or under the identity (serial, MAC, credentials) of one;
- publish captures, specifications or reports that contain credentials, identities or data from third parties without their consent.

You are solely responsible for how you use Zotz and for complying with the laws, contracts and policies that apply to you. The software is provided "as is", without warranty of any kind; the authors and contributors are not liable for any damage, loss or legal consequence arising from its use or misuse (see [LICENSE](LICENSE)). Zotz is not affiliated with, endorsed by or sponsored by any device manufacturer or protocol owner.
