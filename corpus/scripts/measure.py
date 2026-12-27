#!/usr/bin/env python3
"""Measures the fidelity of a zotz binary on the whole corpus.

For each capture the specification is inferred and the simulator is compared with the same capture, with the commands
of docs/fidelity.md. Python standard library only.

    measure.py --zotz target/release/zotz                 print the table
    measure.py --zotz target/release/zotz --write DATE    write docs/fidelity/<version>.json and the table of
                                                          docs/fidelity.md
    measure.py --zotz target/release/zotz --check         compare with the newest file of docs/fidelity/; exit 3 when a
                                                          level dropped
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / "corpus"
RESULTS = ROOT / "docs" / "fidelity"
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


def version_key(path):
    """1.0.0-rc.1 comes before 1.0.0."""
    numbers, _, suffix = path.stem.partition("-")
    return [int(part) for part in numbers.split(".")], not suffix, suffix


def changes(before, after):
    """Every level that went up or down between two lists of rows."""
    known = {row["name"]: row for row in before}
    found = []
    for row in after:
        old = known.pop(row["name"], None)
        if old is None:
            found.append(("new", f"{row['name']}: new in the corpus"))
            continue
        for level in MEASURES:
            was, now = old[level], row[level]
            if was == now:
                continue
            line = f"{row['name']} {level}: {percent(was) if was else '-'} -> {percent(now) if now else '-'}"
            if was is None:
                found.append(("new", line))
            elif now is None or now[0] * was[1] < was[0] * now[1]:
                found.append(("drop", line))
            else:
                found.append(("up", line))
    found.extend(("drop", f"{name}: no longer measured") for name in known)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--zotz", required=True, help="the binary to measure")
    parser.add_argument("--only", help="measure only the rows whose name has this text")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--write", metavar="DATE", help="date of the measure, YYYY-MM-DD")
    action.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.write and (args.only or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.write)):
        parser.error("--write takes a date (YYYY-MM-DD) and the whole corpus")

    zotz = Path(args.zotz).resolve()
    version = run([zotz, "--version"], {0}).split()[-1]
    rows = measure(zotz, args.only)
    print(table(rows))

    if args.write:
        RESULTS.mkdir(exist_ok=True)
        lines = ",\n".join(f"    {json.dumps(row)}" for row in rows)
        document = f'{{\n  "version": "{version}",\n  "date": "{args.write}",\n  "rows": [\n{lines}\n  ]\n}}\n'
        (RESULTS / f"{version}.json").write_text(document)
        page = PAGE.read_text()
        head, _, rest = page.partition(START)
        _, _, tail = rest.partition(END)
        if not tail:
            sys.exit(f"{PAGE}: no {START} ... {END}")
        PAGE.write_text(f"{head}{START}\nVersion {version}, {args.write}.\n\n{table(rows)}\n{END}{tail}")
    if args.check:
        baseline = max(RESULTS.glob("*.json"), key=version_key)
        before = json.loads(baseline.read_text())["rows"]
        if args.only:
            before = [row for row in before if args.only in row["name"]]
        found = changes(before, rows)
        print(f"\nAgainst {baseline.stem}: {len(found)} change(s)")
        for kind, line in found:
            print(f"- {kind}: {line}")
        if any(kind == "drop" for kind, _ in found):
            sys.exit(3)


if __name__ == "__main__":
    main()
