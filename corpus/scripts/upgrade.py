#!/usr/bin/env python3
"""Checks that a zotz binary takes over the files of an earlier release. Python standard library only.

    upgrade.py --old zotz-0.5.2 --new target/debug/zotz           specifications and relay recordings
    upgrade.py --old zotz-0.5.2 --new target/debug/zotz --build   also a generated simulator, compiled twice

The old binary writes everything: a specification of each capture of the corpus, relay recordings of a conversation
with its own simulator (TCP and UDP), and a simulator crate. The new binary reads them, and no figure may be lower
than the one the old binary gives for the same files. With --build the crate is compiled against this repository, first
as the old version wrote it, with hooks of its own, and then generated again over itself. Exit 3 when a check fails.
"""

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

from measure import CORPUS, MEASURES, ROOT, SERVER, cases, percent, run, share

TIMEOUT = 60
RECORDED = {"modbus": "tcp", "dns": "udp"}
# The README request: seven input registers, transaction id 0x0063.
REQUEST = bytes.fromhex("0063 0000 0006 03 04 0085 0007")
REPLY_BYTES = 23

HOOK_LINE = "hook: session 1 opened"
HOOKS = """use crate::handlers::Handlers;
use zotz_sim::SessionOpened;

#[derive(Default)]
pub struct Behavior;

impl Handlers for Behavior {
    fn session_opened(&self, opened: SessionOpened) {
        eprintln!("hook: session {} opened", opened.session);
    }
}
"""


def figures(zotz, spec, capture, options):
    report = json.loads(run([zotz, "fidelity", "--spec", spec, capture, *options, "--json"], {0, 4}))
    found = {level: share(report["total"].get(level)) for level in MEASURES[:-1]}
    found["request_keyed"] = share((report.get("request_keyed") or {}).get("total"))
    return {"exchanges": report["exchanges"], "left out": report["unpaired"], "levels": found}


def shown(value):
    return "-" if value is None else percent(value)


def lower(name, old, new):
    """What `new` reads or reproduces less of than `old`."""
    found = []
    if new["exchanges"] < old["exchanges"] or new["left out"] > old["left out"]:
        found.append(
            f"{name}: {old['exchanges']} exchanges, {old['left out']} left out"
            f" -> {new['exchanges']} exchanges, {new['left out']} left out"
        )
    for key, before in old["levels"].items():
        after = new["levels"][key]
        # As many checks as before, and no smaller share of them passed.
        if before and (not after or after[1] < before[1] or after[0] * before[1] < before[0] * after[1]):
            found.append(f"{name} {key}: {shown(before)} -> {shown(after)}")
    return found


@contextmanager
def running(command, announced):
    """Runs a server until the block ends. Gives the address it prints after `announced`, and a list that holds, after
    the block, the lines it printed later."""
    process = subprocess.Popen([str(part) for part in command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    watchdog = threading.Timer(TIMEOUT, process.kill)
    watchdog.start()
    drain, printed, before = None, [], []
    try:
        for line in process.stderr:
            before.append(line)
            if found := re.search(re.escape(announced) + r"\s*([0-9.]+:[0-9]+)", line):
                break
        else:
            sys.exit(f"{command[0]} {command[1]} ended without listening:\n{''.join(before)}")
        drain = threading.Thread(target=lambda: printed.extend(process.stderr.read().splitlines()))
        drain.start()
        yield found.group(1), printed
    finally:
        process.send_signal(signal.SIGINT)
        process.stdout.read()
        code = process.wait()
        watchdog.cancel()
        if drain:
            drain.join()
    if code:
        sys.exit(f"{command[0]} {command[1]}: exit {code} after Ctrl-C")


def specifications(old, new, work):
    problems, count = [], 0
    for name, capture, options in cases():
        spec = work / "spec.json"
        run([old, "infer", capture, *options, "-o", spec], {0, 4})
        problems += lower(name, figures(old, spec, capture, options), figures(new, spec, capture, options))
        count += 1
    print(f"specifications: {count} read")
    return problems


def recordings(old, new, work):
    problems = []
    for name, transport in RECORDED.items():
        capture, spec = CORPUS / name / "capture.pcap", work / f"{name}.json"
        recording = work / f"{name}.cmzrelay"
        # The path of a Unix socket has at most 107 bytes, and the work folder can be deep.
        control = Path("/tmp") / f"zotz-upgrade-{os.getpid()}-{name}.sock"
        run([old, "infer", capture, *SERVER, "-o", spec], {0})
        simulate = [old, "simulate", "--spec", spec, "--recording", capture, "--listen", "127.0.0.1:0"]
        with running([*simulate, "--log", work / f"{name}.log"], "simulator listening on") as (device, _):
            relay = [old, "relay", "--role", "server", "--transport", transport, "--listen", "127.0.0.1:0"]
            relay += ["--upstream", device, "-o", recording, "--control", control]
            with running(relay, "relay listening on") as (address, _):
                run([old, "mark", "--control", control, "upgrade"], {0})
                run([old, "diff", "--spec", spec, "--a", address, "--b", device, "--requests", capture], {0})
        before, after = figures(old, spec, recording, SERVER), figures(new, spec, recording, SERVER)
        if not before["levels"]["n1"]:
            problems.append(f"{name} recording: nothing to measure")
        problems += lower(f"{name} recording", before, after)
        run([new, "infer", recording, "--label", "upgrade", "-o", work / "labelled.json"], {0})
        print(f"recording over {transport}: N1 {shown(before['levels']['n1'])} -> {shown(after['levels']['n1'])}")
    return problems


def ask(crate, what):
    """Starts the compiled simulator and sends it one request: the reply is the recorded one, and the hook ran."""
    executable = crate / "bin" / "device-simulator"
    problems = []
    with running([executable, "--listen", "127.0.0.1:0"], "simulator listening on") as (address, printed):
        host, port = address.split(":")
        with socket.create_connection((host, int(port)), timeout=TIMEOUT) as client:
            client.sendall(REQUEST)
            reply = b""
            while len(reply) < REPLY_BYTES and (chunk := client.recv(256)):
                reply += chunk
    expected = REQUEST[:2] + bytes.fromhex("0000 0011 03 04 0e 471c 5e58 6607 9679 ee1a bed6 e3c9")
    if reply != expected:
        problems.append(f"{what}: answered {reply.hex(' ')}")
    if HOOK_LINE not in printed:
        problems.append(f"{what}: the hook did not run")
    return problems


def generated(old, new, work):
    capture, spec, crate = CORPUS / "modbus" / "capture.pcap", work / "generated.json", work / "crate"
    run([old, "infer", capture, *SERVER, "-o", spec], {0})
    emit = ["emit", "simulator", "--spec", spec, "--recording", capture, *SERVER, "-o", crate, "--zotz-path", ROOT]
    run([old, *emit], {0})
    hooks = crate / "src" / "hooks.rs"
    hooks.write_text(HOOKS)
    # The new command compiles; the sources are still the ones the old version wrote.
    target = Path(os.environ.get("CARGO_TARGET_DIR", work / "target"))
    environment = {**os.environ, "CARGO_TARGET_DIR": str(target)}
    built = subprocess.run(["cargo", "build"], cwd=crate, env=environment, check=False)
    if built.returncode:
        return ["the crate of the old version does not compile"]
    (crate / "bin").mkdir(exist_ok=True)
    (crate / "bin" / "device-simulator").write_bytes((target / "debug" / "device-simulator").read_bytes())
    (crate / "bin" / "device-simulator").chmod(0o755)
    problems = ask(crate, "crate of the old version")

    os.environ["CARGO_TARGET_DIR"] = str(target)
    run([new, *emit, "--build"], {0})
    if hooks.read_text() != HOOKS:
        problems.append("generating again changed the hooks file")
    problems += ask(crate, "crate generated again")
    print("generated simulator: compiled as it was and generated again")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--old", required=True, help="the binary of the earlier release")
    parser.add_argument("--new", required=True, help="the binary to check")
    parser.add_argument("--build", action="store_true", help="also compile a generated simulator (needs Rust)")
    args = parser.parse_args()
    old, new = Path(args.old).resolve(), Path(args.new).resolve()
    print(f"{run([old, '--version'], {0}).strip()} -> {run([new, '--version'], {0}).strip()}")
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        problems = specifications(old, new, work) + recordings(old, new, work)
        if args.build:
            problems += generated(old, new, work)
    for problem in problems:
        print(f"- {problem}")
    sys.exit(3 if problems else 0)


if __name__ == "__main__":
    main()
