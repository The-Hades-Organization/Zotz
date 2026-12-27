//! Files that came from someone else: a manifest cannot run a program, and names cannot send sequences to the terminal.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const SEQUENCE: &str = "\u{1b}]52;c;eA==\u{7}\u{9b}2J";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zotz-received-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn zotz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args(args)
        .output()
        .expect("run the zotz binary")
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

#[cfg(unix)]
#[test]
fn a_manifest_runs_a_program_only_when_the_command_line_allows_it() {
    let dir = folder("manifest");
    let (ran, spec, manifest) = (dir.join("ran"), dir.join("spec.json"), dir.join("manifest.toml"));
    let written = format!(
        "id = \"t\"\n[[channel]]\nname = \"dns\"\nrole = \"server\"\ntransport = \"udp\"\nport = 53\n\
         expected_level = \"N1\"\ndecrypt_plugin = {{ path = \"/bin/sh\", args = [\"-c\", \"echo > {}\"] }}\n",
        ran.display()
    );
    std::fs::write(&manifest, &written).unwrap();
    let capture = root().join("corpus/dns/capture.pcap");
    let (capture, manifest) = (text(&capture), text(&manifest));
    let clean = dir.join("clean.json");
    assert!(zotz(&["infer", capture, "-o", text(&clean)]).status.success());

    for args in [
        vec!["infer", capture, "-o", text(&spec)],
        vec!["view", "--spec", text(&clean), capture],
        vec!["coverage", "--spec", text(&clean), capture],
        vec!["fidelity", "--spec", text(&clean), capture],
        vec![
            "simulate",
            "--spec",
            text(&clean),
            "--recording",
            capture,
            "--listen",
            "127.0.0.1:0",
        ],
    ] {
        let output = zotz(&[&args[..], &["--manifest", manifest]].concat());
        let message = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {message}");
        assert!(
            message.contains(&format!("/bin/sh -c 'echo > {}'", ran.display())),
            "{message}"
        );
        assert!(message.contains("--allow-manifest-plugin"), "{message}");
        assert!(!ran.exists(), "{args:?}");
    }
    assert!(!spec.exists());

    // `echo` does not speak the protocol, so the command still fails, but after running it.
    zotz(&[
        "infer",
        capture,
        "-o",
        text(&spec),
        "--manifest",
        manifest,
        "--allow-manifest-plugin",
    ]);
    assert!(ran.exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

fn rename(value: &mut Value, from: &str, to: &str) {
    match value {
        Value::String(text) if text == from => *text = to.to_owned(),
        Value::Array(items) => items.iter_mut().for_each(|item| rename(item, from, to)),
        Value::Object(entries) => entries.values_mut().for_each(|entry| rename(entry, from, to)),
        _ => {}
    }
}

#[test]
fn names_of_a_received_specification_reach_the_terminal_escaped() {
    let dir = folder("names");
    let (clean, hostile) = (dir.join("clean.json"), dir.join("hostile.json"));
    let capture = root().join("corpus/modbus/capture.pcap");
    let capture = text(&capture);
    assert!(zotz(&["infer", capture, "-o", text(&clean)]).status.success());
    let (other, textrpc) = (dir.join("other.json"), root().join("corpus/textrpc/capture.pcap"));
    assert!(zotz(&["infer", text(&textrpc), "-o", text(&other)]).status.success());
    let mut spec: Value = serde_json::from_str(&std::fs::read_to_string(&clean).unwrap()).unwrap();
    let id = spec["messages"][0]["id"].as_str().unwrap().to_owned();
    let field = spec["messages"][0]["fields"][0]["name"].as_str().unwrap().to_owned();
    rename(&mut spec, &id, &format!("{id}{SEQUENCE}"));
    rename(&mut spec, &field, &format!("{field}{SEQUENCE}"));
    spec["protocol"]["name"] = format!("p{SEQUENCE}").into();
    std::fs::write(&hostile, spec.to_string()).unwrap();
    let hostile = text(&hostile);

    for args in [
        vec!["view", "--spec", hostile, capture, "--color", "always"],
        vec!["coverage", "--spec", hostile, capture],
        vec!["coverage", "--spec", hostile, capture, "--json"],
        vec!["fidelity", "--spec", hostile, capture],
        vec!["fidelity", "--spec", hostile, capture, "--json"],
        vec!["compare", "--old", hostile, "--new", text(&other), "--json"],
        vec!["emit", "diagram", "--spec", hostile],
        vec!["view", "--spec", hostile, capture, "--type", SEQUENCE],
    ] {
        let output = zotz(&args);
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            printed.contains("52;c;eA=="),
            "{args:?} does not print the name: {printed}"
        );
        for sequence in ["\u{1b}]", "\u{7}", "\u{9b}"] {
            assert!(!printed.contains(sequence), "{args:?}: {printed:?}");
        }
        if args.contains(&"--json") {
            serde_json::from_slice::<Value>(&output.stdout).unwrap_or_else(|err| panic!("{args:?}: {err}"));
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
