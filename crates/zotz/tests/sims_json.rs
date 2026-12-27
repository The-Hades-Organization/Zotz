//! `zotz sims config` with `--json`: the standard output is one JSON document.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn config(dir: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args(["sims", "--root"])
        .arg(dir.join("sims"))
        .arg("config")
        .args(args)
        .arg("--json")
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("XDG_STATE_HOME", dir.join("state"))
        .output()
        .expect("run the zotz binary");
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let printed = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(&printed).unwrap_or_else(|err| panic!("{args:?}: {err}: {printed}"))
}

#[test]
fn given_json_when_saving_showing_and_deleting_a_configuration_then_the_output_is_json() {
    let dir = std::env::temp_dir().join(format!("zotz-sims-json-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let binary = dir.join("sims/sensor/v1.0.0/bin/sensor");
    std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
    std::fs::write(&binary, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();

    let saved = config(&dir, &["save", "night", "sensor", "--instances", "3"]);
    assert_eq!(saved["config"]["name"], "night", "{saved}");
    assert!(saved["changes"].is_array(), "{saved}");
    assert_eq!(config(&dir, &["show", "night"])["name"], "night");
    assert_eq!(config(&dir, &["delete", "night"])["deleted"], "night");
    assert_eq!(config(&dir, &["list"]), Value::Array(Vec::new()));

    std::fs::remove_dir_all(&dir).unwrap();
}
