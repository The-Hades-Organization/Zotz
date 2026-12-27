//! Files that hold captured traffic, or values taken from it, are created for their owner only.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn zotz(args: &[&str]) {
    let output = Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args(args)
        .output()
        .expect("run the zotz binary");
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

/// Every file and folder under `dir`.
fn all_in(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read the folder") {
        let path = entry.expect("read an entry").path();
        if path.is_dir() {
            found.extend(all_in(&path));
        }
        found.push(path);
    }
    found
}

#[test]
fn new_files_are_for_the_owner_and_old_ones_keep_their_permissions() {
    let dir = std::env::temp_dir().join(format!("zotz-output-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let capture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/dns/capture.pcap");
    let capture = capture.to_str().unwrap();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    let spec = path("spec.json");

    zotz(&["infer", capture, "-o", &spec]);
    zotz(&["mask", capture, "-o", &path("masked.pcap")]);
    zotz(&["mask", &spec, "-o", &path("masked.json")]);
    zotz(&["export", "--sanitize", capture, "-o", &path("exported.pcap")]);
    zotz(&["compare", "--old", &spec, "--new", &spec, "-o", &path("compared.txt")]);
    zotz(&["emit", "dissector", "--spec", &spec, "-o", &path("dissector.lua")]);
    zotz(&[
        "emit",
        "report",
        "--spec",
        &spec,
        "--capture",
        capture,
        "-o",
        &path("report.html"),
    ]);

    let recording = dir.join("session.rec");
    let mut relay = Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args([
            "relay",
            "--listen",
            "127.0.0.1:0",
            "--upstream",
            "127.0.0.1:9",
            "--role",
            "server",
            "-o",
        ])
        .arg(&recording)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the relay");
    let started = Instant::now();
    while !recording.exists() && started.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(20));
    }
    relay.kill().expect("stop the relay");
    relay.wait().expect("wait for the relay");

    let files = all_in(&dir);
    assert!(files.len() >= 8, "{files:?}");
    for file in files {
        assert_eq!(mode(&file), 0o600, "{}", file.display());
    }

    let shared = dir.join("spec.json");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o644)).unwrap();
    zotz(&["infer", capture, "-o", &spec]);
    assert_eq!(mode(&shared), 0o644);
    std::fs::remove_dir_all(&dir).unwrap();
}
