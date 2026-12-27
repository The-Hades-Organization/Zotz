//! The commands and options of the executable are a stable surface (docs/stability.md). `cli_surface.txt` lists them:
//! a line that leaves the list breaks someone's script, and a new one has to be added there.

use std::process::Command;

/// `help` comes from clap; `capture` is not stable (it needs the `live` feature).
const UNLISTED: [&str; 2] = ["help", "capture"];

/// Common Portuguese words that are not English ones: the comments of the older code are in Portuguese, and clap prints
/// the comments of the arguments and of their values.
const PORTUGUESE: &str = "ao cada cliente com da das de dispositivo dos ele em entre mais mensagem ou para pela pelo por \
                          que sem seu um uma";

fn help(path: &[String]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_zotz"))
        .args(path)
        .arg("--help")
        .output()
        .expect("run the zotz binary");
    assert!(output.status.success(), "{path:?} --help");
    String::from_utf8(output.stdout).expect("the help is UTF-8")
}

/// The commands that a help page lists.
fn subcommands(help: &str) -> Vec<&str> {
    help.lines()
        .skip_while(|line| *line != "Commands:")
        .skip(1)
        .take_while(|line| line.is_empty() || line.starts_with(' '))
        .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "help")
        .collect()
}

/// Adds to `found` the lines that are not in English in the help of `path` and of the commands under it. Gives how many
/// pages it read.
fn visit_text(path: &[String], found: &mut Vec<String>) -> usize {
    let help = help(path);
    for line in help.lines() {
        let portuguese = line
            .split_whitespace()
            .map(|word| word.trim_matches(|c: char| !c.is_alphanumeric()).to_lowercase())
            .any(|word| PORTUGUESE.split_whitespace().any(|known| known == word));
        if portuguese || !line.is_ascii() {
            found.push(format!("{}: {}", path.join(" "), line.trim()));
        }
    }
    1 + subcommands(&help)
        .into_iter()
        .map(|name| visit_text(&[path, &[name.to_owned()]].concat(), found))
        .sum::<usize>()
}

#[test]
fn the_help_of_every_command_is_in_english() {
    let mut found = Vec::new();
    let pages = visit_text(&[], &mut found);
    assert!(found.is_empty(), "not in English: {found:#?}");
    // More pages than stable commands: `capture` is read too.
    let commands = include_str!("cli_surface.txt")
        .lines()
        .filter(|line| !line.contains(" -"))
        .count();
    assert!(pages > commands, "{pages} pages for {commands} commands");
}

/// Adds `path` and the commands under it, each with its options, in the order of `--help`.
fn visit(path: &[String], surface: &mut Vec<String>) {
    let help = help(path);
    let command = std::iter::once("zotz")
        .chain(path.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ");
    surface.push(command.clone());

    let mut section = "";
    let mut children = Vec::new();
    for line in help.lines() {
        let text = line.trim_start();
        let indent = line.len() - text.len();
        if indent == 0 && !text.is_empty() {
            section = line;
        }
        if section == "Commands:" && indent == 2 {
            children.extend(text.split_whitespace().next().filter(|name| !UNLISTED.contains(name)));
        }
        // Descriptions are further in.
        if (indent == 2 || indent == 6) && text.starts_with('-') {
            let names: Vec<&str> = text
                .split_whitespace()
                .take_while(|word| word.starts_with('-'))
                .map(|word| word.split(['[', '=', ',']).next().unwrap_or(word))
                .collect();
            if !names.contains(&"--help") && !names.contains(&"--version") {
                surface.push(format!("{command} {}", names.join(", ")));
            }
        }
    }
    for child in children {
        let mut path = path.to_vec();
        path.push(child.to_owned());
        visit(&path, surface);
    }
}

#[test]
fn the_commands_and_options_are_the_listed_ones() {
    let mut surface = Vec::new();
    visit(&[], &mut surface);
    let listed: Vec<&str> = include_str!("cli_surface.txt").lines().collect();
    let gone: Vec<_> = listed
        .iter()
        .filter(|line| !surface.iter().any(|found| found == *line))
        .collect();
    assert!(gone.is_empty(), "no longer in the executable: {gone:#?}");
    let new: Vec<_> = surface.iter().filter(|line| !listed.contains(&line.as_str())).collect();
    assert!(new.is_empty(), "add to cli_surface.txt: {new:#?}");
}
