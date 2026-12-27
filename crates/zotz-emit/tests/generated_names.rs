//! Message type ids are free text, and some of them are names the generated file uses for itself or become the same
//! identifier. Every name is still defined once.

use std::collections::HashSet;

use serde_json::{Value, json};
use zotz_emit::{
    FUZZ_DEFAULT_MAX_DEPTH, FuzzOptions, GeneratedFile, NomOptions, SimulatorOptions, ZotzSource, generate_fuzz,
    generate_nom, generate_simulator,
};
use zotz_spec::{Direction, Spec};

const IDS: [&str; 12] = [
    "message",
    "named",
    "start",
    "session",
    "byte",
    "printable",
    "alnum",
    "digit",
    "a",
    "A",
    "a_2",
    "a!",
];

fn spec() -> String {
    let messages: Vec<Value> = IDS
        .iter()
        .enumerate()
        .map(|(index, id)| {
            json!({
                "id": id, "direction": "client_to_device", "role": "request",
                "opcode": {"offset": 0, "width": 1, "endianness": "big", "value": index},
                "fields": [
                    {
                        "name": "op", "offset": 0, "width": 1, "endianness": "big",
                        "class": "constant", "value": format!("{index:02x}"), "confidence": 0.9, "evidence": [0],
                    },
                    {
                        "name": "rest", "offset": 1, "width": 2, "endianness": "big",
                        "class": "unknown", "confidence": 0.1, "evidence": [0],
                    },
                ],
            })
        })
        .collect();
    json!({
        "schema_version": 1,
        "protocol": {"device_role": "server", "name": "hand", "port": 7000, "transport": "tcp"},
        "messages": messages,
    })
    .to_string()
}

fn load() -> Spec {
    Spec::from_json(&spec()).expect("the specification loads")
}

fn contents<'a>(files: &'a [GeneratedFile], path: &str) -> &'a str {
    let file = files.iter().find(|file| file.path == path);
    &file.unwrap_or_else(|| panic!("no {path}")).contents
}

/// The names with `part` defined in `source` with `fn`, each one once.
fn functions<'a>(source: &'a str, part: &str) -> HashSet<&'a str> {
    let mut names = HashSet::new();
    for line in source.lines() {
        let line = line.trim_start().trim_start_matches("pub ");
        let name = line
            .strip_prefix("fn ")
            .and_then(|rest| rest.split(['(', '<']).next())
            .filter(|name| name.contains(part));
        if let Some(name) = name {
            assert!(names.insert(name), "`{name}` is defined twice\n{source}");
        }
    }
    names
}

#[test]
fn the_simulator_has_one_method_per_type() {
    let options = SimulatorOptions {
        name: "device".to_owned(),
        zotz: ZotzSource::Path("/src/zotz".to_owned()),
        recording: String::new(),
        manifest: None,
    };
    let files = generate_simulator(&spec(), &options).expect("generates");
    let handlers = contents(&files, "src/handlers.rs");
    let trait_only = &handlers[..handlers.find("\nimpl").unwrap_or(handlers.len())];
    let methods = functions(trait_only, "_respond");
    for name in [
        "a_respond",
        "a_2_respond",
        "a_2_2_respond",
        "a_3_respond",
        "message_respond",
    ] {
        assert!(methods.contains(name), "{name} is missing from {methods:?}");
    }
}

#[test]
fn the_nom_crate_has_one_function_per_type() {
    let files = generate_nom(&load(), &NomOptions::default()).expect("generates").files;
    let functions = functions(contents(&files, "src/lib.rs"), "parse_");
    for name in ["parse_message", "parse_named", "parse_message_2", "parse_named_2"] {
        assert!(functions.contains(name), "{name} is missing from {functions:?}");
    }
}

#[test]
fn the_fuzzing_grammar_defines_every_symbol_once() {
    let options = FuzzOptions {
        direction: Direction::ClientToDevice,
        max_depth: FUZZ_DEFAULT_MAX_DEPTH,
    };
    let files = generate_fuzz(&load(), &options).expect("generates").files;
    let grammar = contents(&files, "grammar.json");
    // Reading the JSON would keep the last of two equal keys: look at the text.
    let mut symbols = HashSet::new();
    for line in grammar.lines() {
        if let Some((symbol, _)) = line
            .trim_start()
            .strip_prefix("\"<")
            .and_then(|rest| rest.split_once(">\":"))
        {
            assert!(symbols.insert(symbol), "<{symbol}> is defined twice\n{grammar}");
        }
    }
    let parsed: Value = serde_json::from_str(grammar).expect("JSON");
    let message = parsed["<message>"].as_array().expect("<message> has alternatives");
    assert_eq!(message.len(), IDS.len(), "every type is a message\n{grammar}");
}
