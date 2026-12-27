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

/// Looking at a folder that came from someone else must not run what is in it: only `run` and `build` do.
#[test]
fn given_a_received_folder_when_inspecting_it_then_its_executable_does_not_run() {
    let dir = std::env::temp_dir().join(format!("zotz-sims-inspect-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let binary = dir.join("sims/sensor/v1.0.0/bin/sensor");
    std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
    let ran = dir.join("ran");
    std::fs::write(&binary, format!("#!/bin/sh\necho \"$@\" >> '{}'\n", ran.display())).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sims = |args: &[&str], input: &str| {
        let requests = dir.join("requests");
        std::fs::write(&requests, input).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_zotz"))
            .args(["sims", "--root"])
            .arg(dir.join("sims"))
            .args(args)
            .env("XDG_CONFIG_HOME", dir.join("config"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .stdin(std::fs::File::open(&requests).unwrap())
            .output()
            .expect("run the zotz binary");
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    sims(&["list"], "");
    sims(&["options", "sensor"], "");
    let plan = sims(&["plan", "sensor", "--set", "log=a;b"], "");
    assert!(plan.contains("--log 'a;b'"), "{plan}");
    sims(&["config", "save", "night", "sensor", "--set", "timing=none"], "");
    sims(&["config", "list"], "");
    let call = |id: u32, tool: &str, arguments: Value| {
        serde_json::json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments } })
        .to_string()
    };
    let version = serde_json::json!({ "version": "sensor" });
    let requests = [
        call(1, "sims_list", serde_json::json!({})),
        call(2, "sims_options", version.clone()),
        call(3, "sims_plan", version),
        call(
            4,
            "sims_config_save",
            serde_json::json!({ "name": "day", "version": "sensor" }),
        ),
        call(5, "sims_configs", serde_json::json!({})),
    ]
    .join("\n");
    let replies = sims(&["mcp"], &requests);
    assert_eq!(replies.lines().count(), 5, "{replies}");
    assert!(!replies.contains("\"isError\":true"), "{replies}");
    assert!(!ran.exists(), "{}", std::fs::read_to_string(&ran).unwrap());

    // The control: `run` does ask the executable what it accepts.
    sims(&["run", "sensor"], "");
    assert!(std::fs::read_to_string(&ran).unwrap().contains("--help"));
    std::fs::remove_dir_all(&dir).unwrap();
}
