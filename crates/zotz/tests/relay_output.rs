//! `relay -o` replaces an earlier recording only when the relay starts.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Output, Stdio};
use std::time::{Duration, Instant};

const EARLIER: &[u8] = b"an earlier recording, longer than the header of a new one";
/// Signature, version, role and transport.
const HEADER_LEN: usize = 11;

/// A relay that started. It is stopped also when an assertion fails.
struct Running {
    child: Child,
    // Kept open, so that the relay never writes to a closed pipe.
    _stderr: BufReader<ChildStderr>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// An empty folder, with a short path for the control sockets.
fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zotz-out-{}-{name}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn relay(recording: &Path, listen: &str, extra: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zotz"));
    command
        .args([
            "relay",
            "--role",
            "server",
            "--upstream",
            "127.0.0.1:9",
            "--listen",
            listen,
            "-o",
        ])
        .arg(recording)
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

/// Waits until the relay is ready; gives what it printed when it ended instead.
fn started(mut child: Child) -> Result<Running, String> {
    let mut stderr = BufReader::new(child.stderr.take().expect("the stderr is piped"));
    let mut printed = String::new();
    while stderr.read_line(&mut printed).expect("read the stderr") > 0 {
        if printed.contains("mark actions with") {
            return Ok(Running { child, _stderr: stderr });
        }
    }
    assert!(!child.wait().expect("wait for the relay").success());
    Err(printed)
}

fn refused(command: &mut Command, reason: &str) {
    let Output { status, stderr, .. } = command.output().expect("run the relay");
    let stderr = String::from_utf8_lossy(&stderr);
    assert_eq!(status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(reason), "{stderr}");
}

/// Marks the action `login` and waits for it in the file: the relay answers before it writes.
fn mark(recording: &Path) {
    let written = || std::fs::read(recording).expect("read the recording").len();
    let before = written();
    let marked = Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args(["mark", "login", "-o"])
        .arg(recording)
        .output()
        .expect("run mark");
    assert!(marked.status.success(), "{}", String::from_utf8_lossy(&marked.stderr));
    let deadline = Instant::now() + Duration::from_secs(10);
    while written() == before
        || !std::fs::read(recording)
            .expect("read the recording")
            .ends_with(b"login")
    {
        assert!(Instant::now() < deadline, "the mark is not in the recording");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn given_a_port_in_use_when_relaying_then_the_earlier_recording_stays() {
    let dir = workdir("port");
    let recording = dir.join("session.rec");
    std::fs::write(&recording, EARLIER).unwrap();
    let busy = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = busy.local_addr().unwrap().to_string();

    refused(&mut relay(&recording, &address, &[]), "cannot listen");
    assert_eq!(std::fs::read(&recording).unwrap(), EARLIER);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn given_a_control_socket_that_does_not_open_when_relaying_then_the_earlier_recording_stays() {
    let dir = workdir("socket");
    let recording = dir.join("session.rec");
    std::fs::write(&recording, EARLIER).unwrap();
    std::fs::write(dir.join("session.rec.sock"), "not a socket").unwrap();

    refused(&mut relay(&recording, "127.0.0.1:0", &[]), "is not a socket");
    assert_eq!(std::fs::read(&recording).unwrap(), EARLIER);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn given_a_relay_recording_when_a_second_one_starts_on_the_file_then_it_is_refused_and_nothing_is_lost() {
    let dir = workdir("second");
    let recording = dir.join("session.rec");
    std::fs::write(&recording, EARLIER).unwrap();
    let first = started(relay(&recording, "127.0.0.1:0", &[]).spawn().expect("start the relay"));
    let first = first.unwrap_or_else(|printed| panic!("{printed}"));
    // A relay that starts replaces the file.
    assert_eq!(std::fs::read(&recording).unwrap().len(), HEADER_LEN);
    mark(&recording);
    let before = std::fs::read(&recording).unwrap();

    let reason = "another relay is already recording to this file";
    refused(&mut relay(&recording, "127.0.0.1:0", &[]), reason);
    let other = dir.join("other.sock");
    let other = ["--control", other.to_str().expect("test paths are UTF-8")];
    refused(&mut relay(&recording, "127.0.0.1:0", &other), reason);
    assert_eq!(std::fs::read(&recording).unwrap(), before);
    mark(&recording);

    // Killed, the relay leaves its socket behind, and the next one starts all the same.
    drop(first);
    let next = started(relay(&recording, "127.0.0.1:0", &[]).spawn().expect("start the relay"));
    drop(next.unwrap_or_else(|printed| panic!("{printed}")));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn given_relays_that_start_together_on_one_file_then_one_stays_and_its_socket_works() {
    let dir = workdir("together");
    let recording = dir.join("session.rec");
    let children: Vec<Child> = (0..8)
        .map(|_| relay(&recording, "127.0.0.1:0", &[]).spawn().expect("start a relay"))
        .collect();
    let running: Vec<Running> = children.into_iter().filter_map(|child| started(child).ok()).collect();
    assert_eq!(running.len(), 1);
    mark(&recording);
    drop(running);
    std::fs::remove_dir_all(dir).unwrap();
}
