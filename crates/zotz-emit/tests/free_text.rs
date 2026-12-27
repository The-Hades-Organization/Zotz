//! Ids, names, state ids and JSON paths are free text. In every output they stay inside the comment or the string literal
//! they are written in, whatever characters they have: the generated file has the same lines as with plain names, and
//! nothing of the text is left once comments and literals are taken out.

use std::process::Command;

use serde_json::{Value, json};
use zotz_emit::{
    DiagramFormat, DissectorOptions, FUZZ_DEFAULT_MAX_DEPTH, FuzzOptions, GeneratedFile, KaitaiOptions, NomOptions,
    ReportContext, SimulatorOptions, ZotzSource, generate_fuzz, generate_kaitai, generate_nom, generate_simulator,
    render_diagram, render_dissector, render_report,
};
use zotz_spec::{Direction, Spec, Structure, StructureShape};

/// The word to look for outside comments and literals. Identifiers derived from a name are lowercase, so they never
/// have it.
const WORD: &str = "LOOSE";

/// Text that would end a comment, a literal, a Markdown span or a YAML scalar.
const ODD: [&str; 19] = [
    "\nLOOSE",
    "\r\nLOOSE\r\n",
    "\rLOOSE",
    "\u{85}LOOSE",
    "\u{2028}LOOSE\u{2029}LOOSE",
    "\" LOOSE \"",
    "\\\" LOOSE \\\"",
    "\\",
    "' LOOSE: '",
    "` LOOSE `",
    "\n```\nLOOSE\n```\n",
    "*/ LOOSE /* **/ LOOSE",
    "\"\"\" LOOSE \"\"\"\" LOOSE",
    "]] LOOSE --[[ \u{202e} | LOOSE | <LOOSE>",
    "%%{init: {'themeCSS': 'LOOSE'}}%% LOOSE",
    "%%{LOOSE",
    "<img src=LOOSE onerror=LOOSE>",
    "]## LOOSE ##[ LOOSE",
    "![LOOSE](https://host.example/LOOSE.png) [LOOSE](http://host.example) www.host.example",
];

fn field(name: String, offset: usize, width: usize, extra: &Value) -> Value {
    let mut field = json!({
        "name": name, "offset": offset, "width": width, "endianness": "big",
        "class": "unknown", "confidence": 0.1, "evidence": [0],
    });
    let object = field.as_object_mut().expect("field is an object");
    for (key, value) in extra.as_object().expect("extra is an object") {
        object.insert(key.clone(), value.clone());
    }
    field
}

/// A specification with `odd` added to every free text the outputs write.
fn spec(odd: &str) -> String {
    let text = |plain: &str| format!("{plain}{odd}");
    json!({
        "schema_version": 1,
        "protocol": {
            "device_role": "server", "name": text("hand"), "port": 7000, "transport": "tcp",
            "decryption": {"method": "tls", "versions": [text("1.2 | 1.3")]},
        },
        "messages": [
            {
                "id": text("ask"), "direction": "client_to_device", "role": "request",
                "type_key": {"index": 0, "separator": 32, "value": text("GET")},
                "fields": [
                    field(text("path"), 0, 3, &json!({})),
                    field(text("mode"), 3, 5, &json!({})),
                    field(text("after a gap"), 20, 2, &json!({})),
                ],
            },
            {
                "id": text("answer"), "direction": "device_to_client", "role": "response",
                "responds_to": text("ask"),
                "fields": [
                    field(text("same"), 0, 3, &json!({
                        "class": "echo", "rule": {"kind": "echo", "request_field": 0},
                    })),
                    field(text("body"), 3, 5, &json!({})),
                ],
            },
            {
                "id": text("event"), "direction": "device_to_client", "role": "response",
                "initiative": {"basis": "first_of_session"},
                "fields": [field(text("what"), 0, 3, &json!({}))],
            },
        ],
        "bodies": [{
            "message": text("answer"), "field": 1, "kind": "json",
            "fields": [
                {"path": "$", "json_type": "object", "class": "unknown", "confidence": 0.9, "evidence": [0]},
                {
                    "path": text("$.key"), "json_type": "string", "class": "constant", "value": text("value"),
                    "confidence": 0.9, "evidence": [0],
                },
                {
                    "path": "$.copy", "json_type": "string", "class": "echo", "request_path": text("$.from"),
                    "confidence": 0.9, "evidence": [0],
                },
            ],
        }],
        "selectors": [{
            "message": text("ask"),
            "selectors": [
                {"kind": "field", "field": 0, "distinct_values": 2, "coverage": 0.9, "confidence": 0.8},
            ],
        }],
        "states": {
            "initial": text("s0"), "k": 2, "sessions": 1, "confidence": 0.5,
            "states": [{"id": text("s0")}, {"id": text("s1"), "tags": ["end"], "ends": 1}],
            "transitions": [{
                "from": text("s0"), "to": text("s1"), "message_type": text("ask"),
                "direction": "client_to_device", "count": 1, "evidence": [0],
            }],
            "notes": [text("few sessions")],
        },
    })
    .to_string()
}

fn load(odd: &str) -> Spec {
    Spec::from_json(&spec(odd)).unwrap_or_else(|err| panic!("the specification with {odd:?} loads: {err}"))
}

/// Compares each output of `render` for odd text with the same output for plain names.
fn assert_text_stays_put(render: impl Fn(&str) -> Vec<GeneratedFile>, strip: impl Fn(&str, &str) -> String) {
    let plain = render("");
    for odd in ODD {
        let files = render(odd);
        assert_eq!(files.len(), plain.len());
        for (file, reference) in files.iter().zip(&plain) {
            let contents = &file.contents;
            // Line ends of every kind, not only `\n`.
            let lines = |text: &str| {
                text.chars()
                    .filter(|c| matches!(c, '\n' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}'))
                    .count()
            };
            assert_eq!(
                lines(contents),
                lines(&reference.contents),
                "{odd:?} in {}\n{contents}",
                file.path
            );
            let left = strip(&file.path, contents);
            assert!(!left.contains(WORD), "{odd:?} in {}\n{left}", file.path);
        }
    }
}

fn file(path: &str, contents: String) -> Vec<GeneratedFile> {
    vec![GeneratedFile {
        path: path.to_owned(),
        contents,
        write_once: false,
    }]
}

/// Takes out double-quoted literals (backslash escapes) and what follows `comment` on each line.
fn without_literals(source: &str, comment: &str) -> String {
    let mut out = String::new();
    for line in source.lines() {
        let mut rest = line;
        while let Some(character) = rest.chars().next() {
            if rest.starts_with(comment) {
                break;
            }
            rest = &rest[character.len_utf8()..];
            if character != '"' {
                out.push(character);
                continue;
            }
            loop {
                let mut chars = rest.chars();
                let inside = chars.next().unwrap_or_else(|| panic!("open literal in {line}"));
                if inside == '\\' {
                    chars.next();
                }
                rest = chars.as_str();
                if inside == '"' {
                    break;
                }
            }
        }
        out.push('\n');
    }
    out
}

/// Takes out inline code of one backtick; what a table cell or a sentence holds is left.
fn without_code_spans(markdown: &str) -> String {
    markdown
        .lines()
        .map(|line| {
            assert!(line.matches('`').count() % 2 == 0 || line.starts_with("```"), "{line}");
            line.split('`').step_by(2).collect::<String>() + "\n"
        })
        .collect()
}

fn simulator_files(odd: &str) -> Vec<GeneratedFile> {
    let options = SimulatorOptions {
        name: "device".to_owned(),
        zotz: ZotzSource::Path("/src/zotz".to_owned()),
        recording: String::new(),
        manifest: None,
    };
    let mut files = generate_simulator(&spec(odd), &options).expect("generates");
    // The specification itself, embedded as data.
    files.retain(|file| file.path != "spec.json");
    files
}

#[test]
fn the_simulator_crate_keeps_odd_text_in_comments_and_literals() {
    assert_text_stays_put(simulator_files, |path, contents| {
        match path {
            "README.md" => without_code_spans(contents),
            "src/handlers.rs" | "src/hooks.rs" => without_literals(contents, "//"),
            // The other files have no text of the specification at all.
            _ => contents.to_owned(),
        }
    });
}

#[test]
fn the_nom_crate_keeps_odd_text_in_comments_and_literals() {
    let render = |odd: &str| {
        let options = NomOptions {
            name: Some("hand-parser".to_owned()),
            ..NomOptions::default()
        };
        generate_nom(&load(odd), &options).expect("generates").files
    };
    assert_text_stays_put(render, |_, contents| without_literals(contents, "//"));
}

/// Takes out single-quoted YAML scalars, where a quote is written twice.
fn without_yaml_scalars(line: &str) -> String {
    line.split('\'').step_by(2).collect()
}

#[test]
fn the_kaitai_file_keeps_odd_text_in_its_scalars() {
    let render = |odd: &str| {
        let options = KaitaiOptions {
            name: Some("hand".to_owned()),
        };
        generate_kaitai(&load(odd), &options).expect("generates").files
    };
    assert_text_stays_put(render, |_, contents| {
        contents
            .lines()
            .map(|line| {
                let value = line
                    .trim_start()
                    .strip_prefix("doc: '")
                    .and_then(|v| v.strip_suffix('\''));
                if let Some(doc) = value {
                    // The Kaitai compiler copies `doc` into comments and docstrings.
                    for closer in ["*/", "\"", "\\", "]#"] {
                        assert!(!doc.contains(closer), "{line}");
                    }
                    // Its HTML target copies `doc` as markup.
                    assert!(doc.split('<').skip(1).all(|after| after.starts_with(' ')), "{line}");
                }
                if let Some((case, _)) = line.trim_start().strip_prefix('\'').and_then(|v| v.rsplit_once("': ")) {
                    // A case is a string literal of the expression language.
                    let expression = case.replace("''", "'");
                    assert_eq!(without_literals(&expression, "\0"), "\n", "{line}");
                }
                without_yaml_scalars(line) + "\n"
            })
            .collect()
    });
}

#[test]
fn the_fuzzing_grammar_stays_valid_json_with_odd_text() {
    let render = |odd: &str| {
        let options = FuzzOptions {
            direction: Direction::DeviceToClient,
            max_depth: FUZZ_DEFAULT_MAX_DEPTH,
        };
        generate_fuzz(&load(odd), &options).expect("generates").files
    };
    assert_text_stays_put(render, |path, contents| {
        if path.ends_with(".md") {
            return without_code_spans(contents);
        }
        serde_json::from_str::<Value>(contents).unwrap_or_else(|err| panic!("{path}: {err}\n{contents}"));
        without_literals(contents, "\0")
    });
}

#[test]
fn the_dissector_keeps_odd_text_in_its_literals() {
    let render = |odd: &str| {
        let lua = render_dissector(&load(odd), &DissectorOptions::default()).expect("renders");
        file("hand.lua", lua)
    };
    // Literals first: the header has one inside a comment.
    assert_text_stays_put(render, |_, contents| without_literals(contents, "\0"));
}

#[test]
fn the_dissector_with_odd_text_parses_as_lua() {
    if Command::new("luac").arg("-v").output().is_err() {
        eprintln!("`luac` is not installed: skipping");
        return;
    }
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("free-text.lua");
    for odd in ODD {
        let lua = render_dissector(&load(odd), &DissectorOptions::default()).expect("renders");
        std::fs::write(&path, lua).expect("write the dissector");
        let output = Command::new("luac").arg("-p").arg(&path).output().expect("run luac");
        assert!(
            output.status.success(),
            "{odd:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn the_diagrams_keep_odd_text_in_their_labels() {
    let dot = |odd: &str| {
        file(
            "hand.dot",
            render_diagram(&load(odd), DiagramFormat::Dot).expect("renders"),
        )
    };
    assert_text_stays_put(dot, |_, contents| without_literals(contents, "\0"));
    let mermaid = |odd: &str| {
        let text = render_diagram(&load(odd), DiagramFormat::Mermaid).expect("renders");
        file("hand.mmd", text)
    };
    // Mermaid has no backslash escape: a quote always closes the label. Node ids keep letters and digits of the state id.
    assert_text_stays_put(mermaid, |_, contents| {
        // Mermaid looks for directives before it looks for labels.
        assert!(!contents.contains("%%"), "{contents}");
        contents
            .lines()
            .map(|line| {
                let outside: String = line.split('"').step_by(2).collect();
                let words: Vec<&str> = outside.split(' ').filter(|word| !word.starts_with("n_")).collect();
                words.join(" ") + "\n"
            })
            .collect()
    });
}

/// Rows and items of the report that hold the text in a sentence, not in inline code.
const REPORT_SENTENCES: [&str; 4] = ["- ", "| Framing |", "| Decryption |", "| field "];

#[test]
fn the_report_keeps_odd_text_on_its_line() {
    let render = |odd: &str| {
        let context = ReportContext {
            framing: Some(format!("length prefix{odd}")),
            ..ReportContext::default()
        };
        file("report.md", render_report(&load(odd), &context))
    };
    assert_text_stays_put(render, |_, contents| {
        let mut fences = 0;
        let mut left = String::new();
        for line in contents.lines() {
            if line.starts_with("```") {
                fences += 1;
                continue;
            }
            // The labels of the diagram hold the text itself.
            if fences == 1 {
                assert!(!line.contains("%%"), "the diagram takes no directive: {line}");
                continue;
            }
            let outside = without_code_spans(line);
            assert!(!outside.contains("<LOOSE") && !outside.contains("<img"), "{line}");
            assert!(!outside.contains("://") && !outside.contains("www."), "{line}");
            let links = outside.match_indices("](").all(|(at, _)| outside[..at].ends_with('\\'));
            assert!(links, "a link of the text is live: {line}");
            if !REPORT_SENTENCES.iter().any(|start| line.starts_with(start)) {
                left.push_str(&outside);
            }
        }
        let row = contents
            .lines()
            .find(|line| line.starts_with("| Decryption |"))
            .expect("has the row");
        assert!(row.starts_with("| Decryption | TLS 1.2 \\| 1.3"), "{row}");
        assert_eq!(fences, 2, "only the state diagram is fenced\n{contents}");
        left
    });
}

#[test]
fn messages_too_long_for_the_fuzzing_grammar_are_an_error() {
    let refused = |spec: &Spec| {
        let options = FuzzOptions {
            direction: Direction::ClientToDevice,
            max_depth: FUZZ_DEFAULT_MAX_DEPTH,
        };
        generate_fuzz(spec, &options)
            .expect_err("the messages do not fit")
            .to_string()
    };
    let mut far = load("");
    far.messages[0].fields[2].offset = 1_000_000_000_000;
    let message = refused(&far);
    assert!(
        message.contains("\"ask\"") && message.contains("1000000000002"),
        "{message}"
    );

    let mut record = load("");
    let mut wide = record.messages[0].fields[0].clone();
    // Each one fits; the record has two, in the same place.
    wide.width = 3 * 1024 * 1024;
    record.structures.push(Structure {
        message: "ask".to_owned(),
        field: 1,
        shape: StructureShape::Records {
            count_field: None,
            record: vec![wide.clone(), wide],
        },
    });
    assert!(refused(&record).contains("\"ask\""));

    let mut many = load("");
    many.messages[0].fields[2].offset = 1024 * 1024;
    for index in 1..5 {
        let mut copy = many.messages[0].clone();
        copy.id = format!("ask_{index}");
        many.messages.push(copy);
    }
    assert!(refused(&many).contains("\"ask_3\""));
}
