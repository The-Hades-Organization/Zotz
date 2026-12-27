#!/usr/bin/env python3
"""Measures the fidelity of a zotz binary on the whole corpus.

For each capture the specification is inferred and the simulator is compared with the same capture, with the commands
of docs/fidelity.md. Python standard library only.

    measure.py --zotz target/release/zotz                   print the table
    measure.py --zotz target/release/zotz --write           write docs/fidelity/main.json and the table of
                                                            docs/fidelity.md
    measure.py --zotz target/release/zotz --release DATE    also write docs/fidelity/<version>.json
    measure.py --zotz target/release/zotz --check           exit 3 when a figure is not the one in
                                                            docs/fidelity/main.json, better or worse
"""

import argparse
import datetime
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "corpus"
RESULTS = ROOT / "docs" / "fidelity"
MAIN = RESULTS / "main.json"
PAGE = ROOT / "docs" / "fidelity.md"
START, END = "<!-- measure.py: start -->", "<!-- measure.py: end -->"

SERVER = ["--role", "server"]
CLIENT = ["--role", "client"]
MEASURES = ["n0", "n1", "n2", "n3", "n4", "request_keyed"]

# Rows that need more than `--role server` over `<folder>/capture.pcap`: name, file, options.
PLUGIN = ROOT / "examples" / "decrypt-plugins" / "xor_autokey.py"
SPECIAL = {
    "textrpc": [("textrpc", "capture.pcap", CLIENT)],
    "textrpc-keyed": [("textrpc-keyed", "capture.pcap", CLIENT)],
    "textrpc-real": [
        ("textrpc-real (single)", "single-session.cmzrelay", []),
        ("textrpc-real (multi)", "multi-session.cmzrelay", []),
    ],
    "tlsrpc": [
        ("tlsrpc, with the key log", "capture.pcap", [*SERVER, "--tls-keylog", str(CORPUS / "tlsrpc" / "keylog.txt")])
    ],
    "twover": [("twover (v1)", "v1/capture.pcap", SERVER), ("twover (v2)", "v2/capture.pcap", SERVER)],
    "xorlen": [
        ("xorlen, no key", "capture.pcap", SERVER),
        (
            "xorlen, with the decryption plugin",
            "capture.pcap",
            [
                *SERVER,
                "--decrypt-plugin",
                str(PLUGIN),
                "--decrypt-plugin-arg=--key",
                "--decrypt-plugin-arg=demo-key",
            ],
        ),
    ],
}


def cases():
    for folder in sorted(path for path in CORPUS.iterdir() if path.is_dir() and path.name != "scripts"):
        for name, file, options in SPECIAL.get(folder.name, [(folder.name, "capture.pcap", SERVER)]):
            yield name, folder / file, options


def run(command, allowed):
    done = subprocess.run([str(part) for part in command], capture_output=True, text=True, check=False)
    if done.returncode not in allowed:
        sys.exit(f"{' '.join(map(str, command))}: exit {done.returncode}\n{done.stderr}")
    return done.stdout


def share(level):
    """[passed, applicable], or None when the level was not measured."""
    if not level or not level.get("applicable"):
        return None
    return [level["passed"], level["applicable"]]


def measure(zotz, only):
    rows = []
    with tempfile.TemporaryDirectory() as work:
        spec = Path(work) / "spec.json"
        for name, capture, options in cases():
            if only and only not in name:
                continue
            # 4: no request type found. The specification is written all the same.
            run([zotz, "infer", capture, *options, "-o", spec], {0, 4})
            report = json.loads(run([zotz, "fidelity", "--spec", spec, capture, *options, "--json"], {0, 4}))
            row = {"name": name, "exchanges": report["exchanges"], "left_out": report["unpaired"]}
            for level in MEASURES[:-1]:
                row[level] = share(report["total"].get(level))
            row["request_keyed"] = share((report.get("request_keyed") or {}).get("total"))
            rows.append(row)
    return rows


def percent(value):
    # Never round up to 100%: a level with one failure is not complete.
    passed, applicable = value
    shown = 100 * passed / applicable
    if passed < applicable:
        shown = min(shown, 99.9)
    return f"{shown:.1f}% ({passed}/{applicable})"


def table(rows):
    lines = [
        "| Corpus | Exchanges | Left out | N0 | N1 | N2 | N3 | N4 | `request_keyed` |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        cells = ["-" if row[level] is None else percent(row[level]) for level in MEASURES]
        lines.append(f"| {row['name']} | {row['exchanges']} | {row['left_out']} | {' | '.join(cells)} |")
    return "\n".join(lines)


def text(value):
    return percent(value) if isinstance(value, list) else str(value)


def changes(before, after):
    """Every figure that differs between two lists of rows, in either direction."""
    known = {row["name"]: row for row in before}
    found = []
    for row in after:
        old = known.pop(row["name"], None)
        if old is None:
            found.append(f"{row['name']}: not in the recorded results")
            continue
        found.extend(
            f"{row['name']} {key}: {text(old.get(key))} -> {text(value)}"
            for key, value in row.items()
            if old.get(key) != value
        )
    found.extend(f"{name}: no longer measured" for name in known)
    return found


def document(head, rows):
    lines = ",\n".join(f"    {json.dumps(row)}" for row in rows)
    return f'{{\n{head}  "rows": [\n{lines}\n  ]\n}}\n'


def write(rows):
    page = PAGE.read_text()
    head, _, rest = page.partition(START)
    _, found, tail = rest.partition(END)
    if not found:
        sys.exit(f"{PAGE}: no {START} ... {END}")
    RESULTS.mkdir(exist_ok=True)
    MAIN.write_text(document("", rows))
    PAGE.write_text(f"{head}{START}\n{table(rows)}\n{END}{tail}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--zotz", required=True, help="the binary to measure")
    parser.add_argument("--only", help="measure only the rows whose name has this text")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--write", action="store_true")
    action.add_argument("--release", metavar="DATE", type=datetime.date.fromisoformat, help="YYYY-MM-DD")
    action.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.only and (args.write or args.release):
        parser.error("--write and --release take the whole corpus")

    zotz = Path(args.zotz).resolve()
    rows = measure(zotz, args.only)
    if not rows:
        parser.error(f"no row has `{args.only}` in its name")
    print(table(rows))

    if args.write or args.release:
        write(rows)
    if args.release:
        version = run([zotz, "--version"], {0}).split()[-1]
        head = f'  "version": "{version}",\n  "date": "{args.release}",\n'
        (RESULTS / f"{version}.json").write_text(document(head, rows))
    if args.check:
        before = json.loads(MAIN.read_text())["rows"]
        if args.only:
            before = [row for row in before if args.only in row["name"]]
        found = changes(before, rows)
        if found:
            print("\nDifferent from docs/fidelity/main.json:")
            for line in found:
                print(f"- {line}")
            print("If the change is intended, run this script with --write and explain it in the pull request.")
            sys.exit(3)


if __name__ == "__main__":
    main()
