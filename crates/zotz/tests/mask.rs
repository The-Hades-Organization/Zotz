//! `zotz mask` e `zotz export --sanitize` sobre uma captura sintética (valores fictícios).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use zotz_capture::{Capture, LinkType, SanitizedFrame, Timestamp, write_pcap};

/// Credencial e serial fictícios: só existem aqui, para provar que somem da saída.
const SECRET: &str = "hunter2-fake";
const SERIAL_LINE: &str = "mac=00:1b:44:11:3a:b7";

fn workdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-mask").join(name);
    std::fs::create_dir_all(&dir).expect("create the test work directory");
    dir
}

fn zotz(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args(args)
        .output()
        .expect("run the zotz binary")
}

fn as_str(path: &Path) -> &str {
    path.to_str().expect("test paths are UTF-8")
}

/// Quadro Ethernet + IPv4 + UDP (checksum UDP zero: opcional em IPv4) com `payload`.
fn udp_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![
        0x00, 0x1b, 0x44, 0x22, 0x4c, 0xd8, 0x00, 0x1b, 0x44, 0x11, 0x3a, 0xb7, 0x08, 0x00,
    ];
    let total = (20 + 8 + payload.len()) as u16;
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0, 1, 0x40, 0, 64, 17, 0, 0, 10, 20, 30, 40, 10, 20, 30, 50]);
    let mut checksum = 0u32;
    for pair in ip.chunks(2) {
        checksum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    while checksum > 0xFFFF {
        checksum = (checksum & 0xFFFF) + (checksum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&40001u16.to_be_bytes());
    frame.extend_from_slice(&7000u16.to_be_bytes());
    frame.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(payload);
    frame
}

fn synthetic_capture(path: &Path) {
    let payloads = [
        format!("login user=admin password={SECRET}\n"),
        format!("ident {SERIAL_LINE}\n"),
    ];
    let frames: Vec<SanitizedFrame> = payloads
        .iter()
        .enumerate()
        .map(|(index, payload)| {
            let data = udp_frame(payload.as_bytes());
            SanitizedFrame {
                timestamp: Timestamp {
                    seconds: index as u64,
                    nanos: 0,
                },
                original_len: data.len() as u32,
                data,
            }
        })
        .collect();
    let mut file = std::fs::File::create(path).expect("create the synthetic capture");
    write_pcap(&mut file, LinkType::Ethernet, &frames).expect("write the synthetic capture");
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle.as_bytes())
}

#[test]
fn export_sanitize_removes_values_and_reports_counts_only() {
    let dir = workdir("export");
    let input = dir.join("in.pcap");
    let output = dir.join("out.pcap");
    synthetic_capture(&input);

    let result = zotz(&[
        "export",
        "--sanitize",
        "--seed",
        "7",
        "-o",
        as_str(&output),
        as_str(&input),
    ]);

    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let printed = String::from_utf8_lossy(&result.stdout);
    assert!(printed.contains("credential:"), "{printed}");
    assert!(!printed.contains(SECRET), "{printed}");
    let sanitized = std::fs::read(&output).expect("read the sanitized capture");
    assert!(!contains(&sanitized, SECRET));
    assert!(!contains(&sanitized, "00:1b:44:11:3a:b7"));
    assert_eq!(
        Capture::open(&output)
            .expect("the reader opens the output")
            .packets()
            .expect("packets")
            .count(),
        2
    );
}

#[test]
fn export_without_sanitize_is_a_usage_error() {
    let dir = workdir("usage");
    let input = dir.join("in.pcap");
    synthetic_capture(&input);

    let result = zotz(&["export", "-o", as_str(&dir.join("out.pcap")), as_str(&input)]);

    assert_eq!(result.status.code(), Some(2));
}

#[test]
fn same_seed_gives_the_same_output() {
    let dir = workdir("seed");
    let input = dir.join("in.pcap");
    synthetic_capture(&input);
    let (first, second) = (dir.join("a.pcap"), dir.join("b.pcap"));

    for output in [&first, &second] {
        let result = zotz(&["mask", "--seed", "3", "-o", as_str(output), as_str(&input)]);
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    }

    assert_eq!(std::fs::read(first).unwrap(), std::fs::read(second).unwrap());
}

#[test]
fn mask_reports_json_without_values() {
    let dir = workdir("json");
    let input = dir.join("in.pcap");
    synthetic_capture(&input);

    for command in [&["mask"][..], &["export", "--sanitize"][..]] {
        let output = dir.join("out.pcap");
        let result = zotz(&[command, &["--json", "-o", as_str(&output), as_str(&input)]].concat());

        let printed = String::from_utf8_lossy(&result.stdout);
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        let document: serde_json::Value = serde_json::from_str(&printed).expect("the output is one JSON document");
        assert!(document["masked"].is_object(), "{printed}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("Wrote "));
        assert!(!printed.contains(SECRET), "{printed}");
    }
}

#[test]
fn mask_names_the_problem_of_a_specification_it_cannot_read() {
    let dir = workdir("newer-spec");
    let input = dir.join("newer.json");
    std::fs::write(&input, r#"{ "schema_version": 99 }"#).unwrap();

    let result = zotz(&["mask", "-o", as_str(&dir.join("out")), as_str(&input)]);

    assert_eq!(result.status.code(), Some(1));
    let printed = String::from_utf8_lossy(&result.stderr);
    assert!(printed.contains("unsupported schema version 99"), "{printed}");
}

#[test]
fn mask_rejects_an_unrecognised_input() {
    let dir = workdir("garbage");
    let input = dir.join("garbage.bin");
    std::fs::write(&input, b"not any supported file").unwrap();

    let result = zotz(&["mask", "-o", as_str(&dir.join("out")), as_str(&input)]);

    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("not a capture"));
}

/// The synthetic captures whose credentials and serials are XML elements.
#[test]
fn the_values_of_xml_elements_in_the_corpus_are_masked() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus");
    let dir = workdir("xml");
    for (name, tags) in [
        ("httpauth", &["<User>", "<Serial>"][..]),
        ("soapweb", &["<e:Token>"][..]),
    ] {
        let input = corpus.join(name).join("capture.pcap");
        let original = std::fs::read(&input).unwrap();
        let values = tags
            .iter()
            .flat_map(|tag| texts_after(&original, tag))
            .collect::<Vec<_>>();
        assert!(values.len() > 10, "{name}: {}", values.len());
        for command in [&["mask"][..], &["export", "--sanitize"][..]] {
            let output = dir.join(format!("{name}-{}.pcap", command[0]));
            let result = zotz(&[command, &["-o", as_str(&output), as_str(&input)]].concat());
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            let masked = std::fs::read(&output).unwrap();
            assert!(tags.iter().all(|tag| contains(&masked, tag)), "{name}: the tags stay");
            for value in &values {
                assert!(
                    !contains(&masked, value),
                    "{name}: {value} is in the output of {command:?}"
                );
            }
        }
    }
}

fn texts_after(data: &[u8], tag: &str) -> Vec<String> {
    data.windows(tag.len())
        .enumerate()
        .filter(|(_, window)| *window == tag.as_bytes())
        .map(|(at, _)| {
            let text = data[at + tag.len()..]
                .split(|byte| *byte == b'<')
                .next()
                .unwrap_or_default();
            String::from_utf8(text.to_vec()).expect("the values are text")
        })
        .collect()
}
