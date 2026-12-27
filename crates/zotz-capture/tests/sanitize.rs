//! Saneamento de capturas e gravações com tráfego sintético (valores, seriais e MACs fictícios).

use std::path::{Path, PathBuf};

use zotz_capture::{
    Capture, DeviceRole, Direction, LinkType, MaskRules, Masker, Record, RecordingReader, RecordingWriter,
    SanitizedFrame, Timestamp, export_sanitized, sanitize_capture, sanitize_recording, write_pcap,
};

const CLIENT: [u8; 4] = [10, 20, 30, 40];
const DEVICE: [u8; 4] = [10, 20, 30, 50];
const CLIENT_MAC: [u8; 6] = [0x00, 0x1b, 0x44, 0x11, 0x3a, 0xb7];
const DEVICE_MAC: [u8; 6] = [0x00, 0x1b, 0x44, 0x22, 0x4c, 0xd8];

fn sum(parts: &[&[u8]]) -> u16 {
    let mut total = 0u32;
    let bytes: Vec<u8> = parts.iter().flat_map(|part| part.iter().copied()).collect();
    for pair in bytes.chunks(2) {
        total += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    while total > 0xFFFF {
        total = (total & 0xFFFF) + (total >> 16);
    }
    total as u16
}

/// Quadro Ethernet + IPv4 + TCP com checksums corretos.
fn tcp_frame(from_client: bool, sequence: u32, payload: &[u8]) -> Vec<u8> {
    let (src, dst, src_mac, dst_mac, sport, dport) = if from_client {
        (CLIENT, DEVICE, CLIENT_MAC, DEVICE_MAC, 40001u16, 7000u16)
    } else {
        (DEVICE, CLIENT, DEVICE_MAC, CLIENT_MAC, 7000, 40001)
    };
    let mut frame = Vec::new();
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    let ip_sum = !sum(&[&ip]);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&sport.to_be_bytes());
    tcp.extend_from_slice(&dport.to_be_bytes());
    tcp.extend_from_slice(&sequence.to_be_bytes());
    tcp.extend_from_slice(&1u32.to_be_bytes());
    tcp.extend_from_slice(&[0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]);
    tcp.extend_from_slice(payload);
    let pseudo = [&src[..], &dst[..], &[0, 6], &(tcp.len() as u16).to_be_bytes()].concat();
    let tcp_sum = !sum(&[&pseudo, &tcp]);
    tcp[16..18].copy_from_slice(&tcp_sum.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&tcp);
    frame
}

fn frame_of(data: Vec<u8>, second: u64) -> SanitizedFrame {
    SanitizedFrame {
        timestamp: Timestamp {
            seconds: second,
            nanos: 500,
        },
        original_len: data.len() as u32,
        data,
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zotz-mask-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

/// Dois pedidos do cliente; o primeiro tem a credencial cortada entre dois segmentos.
fn synthetic_capture(path: &Path) -> Vec<Vec<u8>> {
    let first: &[u8] = b"LOGIN user=alice&password=hunter2xyz mac=aa:bb:cc:dd:ee:ff\r\n";
    let json: &[u8] = br#"{"cmd":"info","serial":"SN-4711-ABCD","token":"tok-abcdef-123"}"#;
    let again: &[u8] = b"LOGIN user=alice&password=hunter2xyz\r\n";
    let cut = 22; // no meio de `password=hunter2xyz`
    let mut seq = 1000u32;
    let mut payloads = Vec::new();
    let mut frames = Vec::new();
    for (chunk, second) in [(&first[..cut], 1u64), (&first[cut..], 2), (json, 3), (again, 4)] {
        frames.push(frame_of(tcp_frame(true, seq, chunk), second));
        payloads.push(chunk.to_vec());
        seq += chunk.len() as u32;
    }
    frames.push(frame_of(tcp_frame(false, 9000, b"OK device 10.20.30.50\r\n"), 5));
    payloads.push(b"OK device 10.20.30.50\r\n".to_vec());
    let mut file = std::fs::File::create(path).unwrap();
    write_pcap(&mut file, LinkType::Ethernet, &frames).unwrap();
    payloads
}

fn payload_of(frame: &[u8]) -> &[u8] {
    &frame[54..]
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

#[test]
fn masks_credentials_serial_and_mac_and_keeps_everything_else() {
    let input = scratch("in.pcap");
    let originals = synthetic_capture(&input);
    let capture = Capture::open(&input).unwrap();
    let mut masker = Masker::new(MaskRules::builtin(), 42);
    let out = sanitize_capture(&capture, &mut masker).unwrap();
    assert_eq!(out.frames.len(), originals.len());
    assert_eq!(out.stats.frames_dropped, 0);

    let joined: Vec<u8> = out
        .frames
        .iter()
        .take(4)
        .flat_map(|f| payload_of(&f.data).to_vec())
        .collect();
    for secret in [
        &b"alice"[..],
        b"hunter2xyz",
        b"aa:bb:cc:dd:ee:ff",
        b"SN-4711-ABCD",
        b"tok-abcdef-123",
    ] {
        assert!(!contains(&joined, secret), "original value survived");
    }
    // As chaves e a pontuação ficam, e cada payload mantém o tamanho.
    assert!(contains(&joined, b"LOGIN user="));
    assert!(contains(&joined, b"&password="));
    assert!(contains(&joined, br#""serial":""#));
    for (frame, original) in out.frames.iter().zip(&originals) {
        assert_eq!(payload_of(&frame.data).len(), original.len());
    }
}

#[test]
fn the_same_original_gets_the_same_fictitious_even_across_segments() {
    let input = scratch("consistent.pcap");
    synthetic_capture(&input);
    let capture = Capture::open(&input).unwrap();
    let out = sanitize_capture(&capture, &mut Masker::new(MaskRules::builtin(), 1)).unwrap();
    let stream = [payload_of(&out.frames[0].data), payload_of(&out.frames[1].data)].concat();
    let again = payload_of(&out.frames[3].data);
    let field = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes).into_owned();
        let start = text.find("password=").unwrap() + "password=".len();
        text[start..start + 10].to_string()
    };
    assert_eq!(field(&stream), field(again));
    // O endereço do dispositivo no payload e no cabeçalho são trocados, sem repetir o original.
    assert!(!contains(&out.frames[4].data, b"10.20.30.50"));
}

#[test]
fn different_seeds_give_different_fictitious_values() {
    let input = scratch("seeds.pcap");
    synthetic_capture(&input);
    let capture = Capture::open(&input).unwrap();
    let one = sanitize_capture(&capture, &mut Masker::new(MaskRules::builtin(), 1)).unwrap();
    let two = sanitize_capture(&capture, &mut Masker::new(MaskRules::builtin(), 2)).unwrap();
    assert_ne!(one.frames[3].data, two.frames[3].data);
}

#[test]
fn checksums_are_valid_and_the_output_is_readable_by_the_reader() {
    let input = scratch("sums.pcap");
    synthetic_capture(&input);
    let output = scratch("sums-out.pcap");
    let summary = export_sanitized(&input, &output, &mut Masker::new(MaskRules::builtin(), 9)).unwrap();
    assert_eq!(summary.frames.frames_out, 5);

    let reread = Capture::open(&output).unwrap();
    let mut seen = 0;
    for packet in reread.packets().unwrap() {
        let packet = packet.unwrap();
        let data = packet.data;
        // IPv4: soma do cabeçalho com o checksum dá 0xFFFF.
        assert_eq!(sum(&[&data[14..34]]), 0xFFFF, "ip checksum");
        let tcp = &data[34..];
        let pseudo = [&data[26..30], &data[30..34], &[0, 6], &(tcp.len() as u16).to_be_bytes()].concat();
        assert_eq!(sum(&[&pseudo, tcp]), 0xFFFF, "tcp checksum");
        seen += 1;
    }
    assert_eq!(seen, 5);
    // Nenhum endereço de enlace nem de rede original sai no arquivo.
    let bytes = std::fs::read(&output).unwrap();
    for original in [&CLIENT_MAC[..], &DEVICE_MAC[..], &CLIENT[..], &DEVICE[..]] {
        assert!(!contains(&bytes, original), "original address survived");
    }
}

#[test]
fn unsupported_frames_are_dropped_not_copied() {
    let input = scratch("arp.pcap");
    let mut arp = vec![0xFF; 6];
    arp.extend_from_slice(&CLIENT_MAC);
    arp.extend_from_slice(&0x0806u16.to_be_bytes());
    arp.extend_from_slice(&[0u8; 28]);
    let frames = vec![frame_of(arp, 1), frame_of(tcp_frame(true, 1, b"hello"), 2)];
    let mut file = std::fs::File::create(&input).unwrap();
    write_pcap(&mut file, LinkType::Ethernet, &frames).unwrap();
    let out = sanitize_capture(
        &Capture::open(&input).unwrap(),
        &mut Masker::new(MaskRules::builtin(), 3),
    )
    .unwrap();
    assert_eq!(out.stats.frames_in, 2);
    assert_eq!(out.stats.frames_dropped, 1);
    assert_eq!(out.frames.len(), 1);
}

#[test]
fn the_report_lists_classes_and_counts_but_never_values() {
    let input = scratch("report.pcap");
    synthetic_capture(&input);
    let mut masker = Masker::new(MaskRules::builtin(), 5);
    sanitize_capture(&Capture::open(&input).unwrap(), &mut masker).unwrap();
    let report = masker.report().render();
    assert!(report.contains("credential"), "{report}");
    assert!(report.contains("serial"), "{report}");
    for secret in ["alice", "hunter2xyz", "SN-4711-ABCD", "aa:bb:cc:dd:ee:ff"] {
        assert!(!report.contains(secret));
    }
}

fn write_recording(path: &Path, records: &[Record]) {
    let mut writer = RecordingWriter::new(std::fs::File::create(path).unwrap(), DeviceRole::Server).unwrap();
    for record in records {
        writer.write_record(record).unwrap();
    }
}

fn record(session: u64, direction: Direction, payload: &[u8]) -> Record {
    Record {
        session,
        timestamp_ns: 1_700_000_000_000_000_000,
        direction,
        payload: payload.to_vec(),
    }
}

#[test]
fn recordings_are_masked_per_stream_with_sizes_kept() {
    let input = scratch("in.cmz");
    let records = vec![
        record(1, Direction::ToDevice, b"PASS hunter2"),
        record(1, Direction::ToDevice, b"xyz\r\nNEXT\r\n"),
        record(2, Direction::ToDevice, b"PASS hunter2xyz\r\n"),
        record(1, Direction::FromDevice, b"+OK\r\n"),
    ];
    write_recording(&input, &records);
    let output = scratch("out.cmz");
    let mut masker = Masker::new(MaskRules::builtin(), 11);
    let summary = sanitize_recording(&input, &output, &mut masker).unwrap();
    assert_eq!(summary.records, 4);

    let mut reader = RecordingReader::new(std::fs::File::open(&output).unwrap()).unwrap();
    let mut out = Vec::new();
    while let Some(next) = reader.next_record().unwrap() {
        out.push(next);
    }
    assert_eq!(out.len(), records.len());
    for (masked, original) in out.iter().zip(&records) {
        assert_eq!(masked.payload.len(), original.payload.len());
        assert_eq!(
            (masked.session, masked.direction),
            (original.session, original.direction)
        );
    }
    assert!(out[1].payload.ends_with(b"\r\nNEXT\r\n"));
    let first = [&out[0].payload[5..], &out[1].payload[..3]].concat();
    assert_eq!(first, &out[2].payload[5..15]);
    assert_ne!(first, b"hunter2xyz");
    assert_eq!(out[3].payload, b"+OK\r\n");
}

#[test]
fn a_recording_exports_to_a_readable_pcap() {
    let input = scratch("export.cmz");
    write_recording(
        &input,
        &[
            record(1, Direction::ToDevice, b"PASS hunter2xyz\r\n"),
            record(1, Direction::FromDevice, &vec![b'x'; 3000]),
        ],
    );
    let output = scratch("export.pcap");
    export_sanitized(&input, &output, &mut Masker::new(MaskRules::builtin(), 4)).unwrap();
    let capture = Capture::open(&output).unwrap();
    let messages = capture
        .messages(zotz_capture::Options::new(DeviceRole::Server))
        .unwrap()
        .count();
    assert!(messages >= 2);
    assert!(!contains(&std::fs::read(&output).unwrap(), b"hunter2xyz"));
}

/// A segment of the client that opens a connection.
fn syn_frame(sequence: u32) -> Vec<u8> {
    let mut frame = tcp_frame(true, sequence, b"");
    frame[14 + 20 + 13] = 0x02;
    frame
}

/// The payloads of the frames after sanitizing them.
fn sanitized_payloads(name: &str, frames: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let path = scratch(name);
    let frames: Vec<SanitizedFrame> = (0..).zip(frames).map(|(at, data)| frame_of(data, at)).collect();
    write_pcap(&mut std::fs::File::create(&path).unwrap(), LinkType::Ethernet, &frames).unwrap();
    let mut masker = Masker::new(MaskRules::builtin(), 7);
    let sanitized = sanitize_capture(&Capture::open(&path).unwrap(), &mut masker).unwrap();
    std::fs::remove_file(&path).unwrap();
    sanitized
        .frames
        .into_iter()
        .map(|frame| frame.data[54..].to_vec())
        .collect()
}

const FIRST_PART: &[u8] = b"user=bob&pass";
const SECOND_PART: &[u8] = b"word=hunter2xyz\r\n";

#[test]
fn a_port_used_again_is_another_stream() {
    // The second connection starts far away, or over the numbers of the first one.
    for (name, second) in [("far", 3_000_000_000u32), ("near", 995), ("wrap", u32::MAX - 4)] {
        let payloads = sanitized_payloads(
            &format!("reuse-{name}.pcap"),
            vec![
                syn_frame(1000),
                tcp_frame(true, 1001, b"hello, this is the first connection\r\n"),
                syn_frame(second),
                syn_frame(second),
                tcp_frame(true, second.wrapping_add(1), FIRST_PART),
                tcp_frame(true, second.wrapping_add(1 + FIRST_PART.len() as u32), SECOND_PART),
            ],
        );
        assert_eq!(payloads[1], b"hello, this is the first connection\r\n", "{name}");
        assert!(
            payloads[4].starts_with(b"user=") && payloads[4].ends_with(b"&pass"),
            "{name}"
        );
        assert!(
            payloads[5].starts_with(b"word=") && payloads[5].ends_with(b"\r\n"),
            "{name}"
        );
        assert!(!contains(&payloads[5], b"hunter2xyz"), "{name}");
    }
}

#[test]
fn a_far_segment_does_not_split_the_rest_of_the_stream() {
    let far = 1000 + 1_500_000_000;
    let payloads = sanitized_payloads(
        "far-segment.pcap",
        vec![
            tcp_frame(true, 1000, FIRST_PART),
            tcp_frame(true, far, b"token=abcdef"),
            tcp_frame(true, 1000 + FIRST_PART.len() as u32, SECOND_PART),
        ],
    );
    assert!(!contains(&payloads[1], b"abcdef"));
    assert!(payloads[2].starts_with(b"word=") && !contains(&payloads[2], b"hunter2xyz"));
}

/// The parts of `password=S3cr3tAA&` around another frame: the value is masked whatever the order of the SYN.
#[test]
fn a_syn_out_of_place_does_not_split_a_stream() {
    let first = |sequence: u32| tcp_frame(true, sequence, b"password=S3c");
    let second = |sequence: u32| tcp_frame(true, sequence + 12, b"r3tAA&x=1");
    let from_server = |sequence: u32, payload: &[u8]| tcp_frame(false, sequence, payload);
    let mut syn_ack = tcp_frame(false, 5000, b"");
    syn_ack[14 + 20 + 13] = 0x12;
    let server = [from_server(5001, b"password=S3c"), from_server(5013, b"r3tAA&x=1")];
    for (name, frames) in [
        ("late", vec![first(1001), syn_frame(1000), second(1001)]),
        ("later", vec![first(1201), syn_frame(1000), second(1201)]),
        (
            "stray",
            vec![syn_frame(1000), first(1001), syn_frame(9_000_000), second(1001)],
        ),
        (
            "strays",
            vec![
                first(1001),
                syn_frame(77),
                syn_frame(88_000_000),
                syn_frame(1500),
                second(1001),
            ],
        ),
        (
            "reused",
            vec![
                syn_frame(100),
                tcp_frame(true, 101, b"x=1&"),
                second(5_000_001),
                syn_frame(5_000_000),
                first(5_000_001),
            ],
        ),
        (
            "stray before data",
            vec![
                syn_frame(100),
                syn_frame(900_000_000),
                tcp_frame(true, 101, b"x=1&"),
                syn_frame(5_000_000),
                second(5_000_001),
                first(5_000_001),
            ],
        ),
        (
            "server first",
            vec![syn_ack, server[0].clone(), syn_frame(1000), server[1].clone()],
        ),
    ] {
        let payloads = sanitized_payloads(&format!("syn-{name}.pcap"), frames);
        assert!(
            payloads.iter().any(|payload| payload.starts_with(b"password=")),
            "{name}"
        );
        for payload in &payloads {
            assert!(!contains(payload, b"S3c") && !contains(payload, b"r3tAA"), "{name}");
        }
    }
}

#[test]
fn a_connection_without_its_syn_starts_a_line() {
    let payloads = sanitized_payloads(
        "no-syn.pcap",
        vec![
            tcp_frame(true, 101, b"x=1&"),
            tcp_frame(true, 5_000_001, b"Authorization: Bearer S3cr3tAA\r\n"),
        ],
    );
    assert!(payloads[1].starts_with(b"Authorization: Bearer ") && !contains(&payloads[1], b"S3cr3tAA"));
}

#[test]
fn connections_with_the_same_numbers_keep_their_content() {
    let secret = b"user=bob&password=S3cr3tAA&x=1";
    let payloads = sanitized_payloads(
        "same-numbers.pcap",
        vec![
            syn_frame(100),
            tcp_frame(true, 101, secret),
            syn_frame(100),
            tcp_frame(true, 101, b"GET / HTTP/1.1"),
            tcp_frame(true, 115, b"\r\nHost: x\r\n"),
        ],
    );
    assert!(payloads[1].starts_with(b"user=") && payloads[1].ends_with(b"&x=1"));
    assert!(!contains(&payloads[1], b"S3cr3tAA"));
    assert_eq!(payloads[3], b"GET / HTTP/1.1");
    assert_eq!(payloads[4], b"\r\nHost: x\r\n");
}

#[test]
fn a_keep_alive_does_not_split_a_value() {
    let payloads = sanitized_payloads(
        "keep-alive.pcap",
        vec![
            tcp_frame(true, 1001, b"password=S3c"),
            tcp_frame(true, 1012, b"\0"),
            tcp_frame(true, 1013, b"r3tAA&x=1"),
        ],
    );
    assert!(payloads[0].starts_with(b"password=") && !contains(&payloads[0], b"S3c"));
    assert_eq!(payloads[1], b"\0");
    assert!(payloads[2].ends_with(b"&x=1") && !contains(&payloads[2], b"r3tAA"));
}

#[test]
fn a_value_is_found_in_either_of_two_connections_with_the_same_numbers() {
    let at = |sequence, payload: &[u8]| tcp_frame(true, sequence, payload);
    for (name, frames) in [
        (
            "short",
            vec![at(101, b"GET /\r\n"), at(101, b"password=S3c"), at(113, b"r3tAA&")],
        ),
        (
            "pair",
            vec![
                at(101, b"x=1&y=2\r\n"),
                at(101, b"x=9&"),
                at(105, b"password="),
                at(114, b"r3tAA&"),
            ],
        ),
        (
            "same start",
            vec![
                at(101, b"password=S3c"),
                at(113, b"xyzab&"),
                at(101, b"password=S3c"),
                at(113, b"r3tAA&"),
            ],
        ),
        (
            "probe",
            vec![at(101, b"password=S3c"), at(113, b"\0"), at(113, b"r3tAA&")],
        ),
    ] {
        let sizes: Vec<usize> = frames.iter().map(|frame| frame.len() - 54).collect();
        let payloads = sanitized_payloads(&format!("same-{name}.pcap"), frames);
        assert!(payloads.iter().map(Vec::len).eq(sizes), "{name}");
        for payload in &payloads {
            assert!(
                !contains(payload, b"S3c") && !contains(payload, b"r3tAA"),
                "{name}: {payload:?}"
            );
        }
    }
}
