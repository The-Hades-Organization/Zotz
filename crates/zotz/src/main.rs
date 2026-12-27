//! Linha de comando `zotz`.

use std::process::ExitCode;

use clap::Parser;
use zotz_cli::cli::{Cli, dispatch};
use zotz_cli::error::EXIT_FAILURE;
use zotz_spec::text::for_terminal;

/// Options from before the project was renamed, still accepted as aliases, and the names that replace them.
const RENAMED_OPTIONS: [(&str, &str); 3] = [
    ("--camazotz-path", "--zotz-path"),
    ("--camazotz-git", "--zotz-git"),
    ("--camazotz-rev", "--zotz-rev"),
];

/// Clap does not say which alias was typed, so the arguments themselves are read.
fn warn_about_renamed_options() {
    for argument in std::env::args_os().skip(1) {
        let text = argument.to_string_lossy();
        let name = text.split('=').next().unwrap_or_default();
        if let Some((old, new)) = RENAMED_OPTIONS.iter().find(|(old, _)| *old == name) {
            eprintln!("warning: {old} is the old name of {new} and will be removed in a later major version");
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    warn_about_renamed_options();
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("error: cannot start the async runtime: {err}");
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    match runtime.block_on(dispatch(&cli.command)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // The message can quote a file, and a file must not send sequences to the terminal.
            eprintln!("error: {}", for_terminal(&err.to_string()));
            err.exit_code()
        }
    }
}
