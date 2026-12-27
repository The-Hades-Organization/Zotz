//! As opções que todo simulador gerado aceita, lidas da própria definição da linha de comando do simulador: o que o
//! gerenciador oferece é o que o simulador entende.

use std::io::Read;
use std::path::Path;
use std::process::{Command as Process, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use clap::{ArgAction, Args, Command};
use serde::Serialize;
use zotz_sim::cli::SimulateOptions;

use crate::catalog::Version;

/// Opções que o gerenciador monta ele mesmo (endereço e número de instâncias) ou que um executável com a gravação
/// embutida recusa (as que só servem para ler uma captura).
const MANAGED: [&str; 13] = [
    "listen",
    "connect",
    "instances",
    "filter",
    "manifest",
    "channel",
    "role",
    "udp-idle-ms",
    "tls-keylog",
    "decrypt-plugin",
    "decrypt-plugin-arg",
    "decrypt-plugin-timeout-ms",
    "allow-manifest-plugin",
];

/// How long the `--help` of a simulator may take, how much of it is read, and how often its end is checked.
const HELP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HELP_BYTES: u64 = 1 << 20;
const HELP_POLL: Duration = Duration::from_millis(5);

/// Opções que aparecem no modo simples da interface.
const SIMPLE: [&str; 6] = ["timing", "log-detail", "seed", "loose-match", "state-dir", "stats"];

/// Valores aceitos das opções cujo tipo não os lista para o `clap`.
const CHOICES: [(&str, &[&str]); 3] = [
    ("timing", &["recorded", "none", "scaled:0.5", "scaled:2"]),
    ("state-policy", &["lenient", "strict"]),
    ("log-detail", &["full", "sessions", "errors"]),
];

/// Uma opção do simulador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OptionSpec {
    /// O nome longo, sem `--`.
    pub name: String,
    /// O texto de ajuda do simulador.
    pub help: String,
    /// Liga ou recebe valor.
    pub kind: OptionKind,
    /// O valor que o simulador usa sem a opção.
    pub default: Option<String>,
    /// Valores sugeridos (para `timing`, exemplos: o modo `scaled:F` aceita qualquer F).
    pub choices: Vec<String>,
    /// Aparece no modo simples.
    pub simple: bool,
    /// Rótulo do valor no `--help` (`FILE`, `N`, `MS`...).
    pub value_name: Option<String>,
}

/// Se a opção liga um comportamento ou recebe um valor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionKind {
    /// Liga um comportamento (`--loose-match`).
    Flag,
    /// Recebe um valor (`--timing none`).
    Value,
    /// Recebe um valor e pode se repetir.
    Repeated,
}

/// As opções que o gerenciador oferece para todo simulador, na ordem do `--help`.
pub fn common_options() -> Vec<OptionSpec> {
    let command = SimulateOptions::augment_args(Command::new("simulator"));
    command
        .get_arguments()
        .filter_map(|arg| {
            let name = arg.get_long()?.to_owned();
            if MANAGED.contains(&name.as_str()) {
                return None;
            }
            let kind = match arg.get_action() {
                ArgAction::SetTrue => OptionKind::Flag,
                ArgAction::Append => OptionKind::Repeated,
                _ => OptionKind::Value,
            };
            let default = arg
                .get_default_values()
                .first()
                .map(|value| value.to_string_lossy().into_owned());
            let mut choices: Vec<String> = arg
                .get_possible_values()
                .iter()
                .map(|value| value.get_name().to_owned())
                .collect();
            if let Some((_, known)) = CHOICES.iter().find(|(option, _)| *option == name) {
                choices = known.iter().map(|value| (*value).to_owned()).collect();
            }
            Some(OptionSpec {
                help: arg.get_help().map(ToString::to_string).unwrap_or_default(),
                kind,
                default: default.filter(|_| kind != OptionKind::Flag),
                choices,
                simple: SIMPLE.contains(&name.as_str()),
                value_name: arg
                    .get_value_names()
                    .and_then(|names| names.first())
                    .map(ToString::to_string),
                name,
            })
        })
        .collect()
}

/// The common options to show for a version, without running anything: the ones this Zotz knows. An executable made by
/// an older one may not have all of them, which only the executable can tell ([`accepted_by`]).
pub fn for_version(_version: &Version) -> Vec<OptionSpec> {
    common_options()
}

/// The common options that the executable of the version accepts. **It runs the executable** (`--help`), so it is only
/// for whoever is about to start it. Without an executable, or without a help text to read, all of them.
pub fn accepted_by(version: &Version) -> Vec<OptionSpec> {
    let common = common_options();
    match version.binary() {
        Some(binary) => supported_by(&binary, common),
        None => common,
    }
}

/// `options` menos as que o `--help` de `program` não cita.
fn supported_by(program: &Path, options: Vec<OptionSpec>) -> Vec<OptionSpec> {
    let Some(help) = help_of(program, HELP_TIMEOUT) else {
        return options;
    };
    let named: std::collections::HashSet<&str> = help
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '=' | '<'))
        .filter_map(|word| word.strip_prefix("--"))
        .collect();
    options
        .into_iter()
        .filter(|option| named.contains(option.name.as_str()))
        .collect()
}

/// What `program --help` prints, up to a size and for a limited time; then the program is killed.
fn help_of(program: &Path, timeout: Duration) -> Option<String> {
    let mut child = Process::new(program)
        .arg("--help")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let (sender, text) = mpsc::channel();
    // On its own thread: a program that keeps the output open must not hold the caller.
    std::thread::spawn(move || {
        let mut help = Vec::new();
        let read = stdout.take(MAX_HELP_BYTES).read_to_end(&mut help);
        let _ = sender.send(read.is_ok().then_some(help));
    });
    let deadline = Instant::now() + timeout;
    let help = text.recv_timeout(timeout).ok().flatten();
    while help.is_some() && Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => {
                return help
                    .filter(|_| status.success())
                    .and_then(|help| String::from_utf8(help).ok());
            }
            Ok(None) => std::thread::sleep(HELP_POLL),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

/// A opção `name`, se está em `options`.
pub fn find<'a>(options: &'a [OptionSpec], name: &str) -> Option<&'a OptionSpec> {
    options.iter().find(|option| option.name == name)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use zotz_sim::{LogDetail, StatePolicy, TimingMode};

    use super::*;

    #[test]
    fn given_the_simulator_definition_when_listing_options_then_the_managed_ones_are_left_out() {
        let options = common_options();
        let names: Vec<&str> = options.iter().map(|option| option.name.as_str()).collect();
        for managed in MANAGED {
            assert!(!names.contains(&managed), "{managed} is set by the manager");
        }
        for expected in [
            "timing",
            "seed",
            "state-dir",
            "loose-match",
            "log-detail",
            "stats",
            "identity-seed",
        ] {
            assert!(names.contains(&expected), "{expected} is missing");
        }
    }

    #[test]
    fn given_an_option_with_a_default_when_listing_then_the_default_and_kind_come_from_the_simulator() {
        let options = common_options();
        let timing = find(&options, "timing").unwrap();
        assert_eq!(timing.default.as_deref(), Some("recorded"));
        assert_eq!(timing.kind, OptionKind::Value);
        assert!(timing.simple);
        let loose = find(&options, "loose-match").unwrap();
        assert_eq!(loose.kind, OptionKind::Flag);
        assert_eq!(loose.default, None);
        assert!(!loose.help.is_empty());
    }

    #[test]
    fn given_the_known_choices_when_parsing_them_then_the_simulator_accepts_each_one() {
        for value in CHOICES[0].1 {
            assert!(TimingMode::from_str(value).is_ok(), "timing {value}");
        }
        for value in CHOICES[1].1 {
            assert!(StatePolicy::from_str(value).is_ok(), "state-policy {value}");
        }
        for value in CHOICES[2].1 {
            assert!(LogDetail::from_str(value).is_ok(), "log-detail {value}");
        }
    }

    #[test]
    fn given_every_simple_option_when_listing_then_the_simulator_has_it() {
        let options = common_options();
        for name in SIMPLE {
            assert!(find(&options, name).is_some(), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn given_an_older_executable_when_filtering_options_then_the_ones_its_help_does_not_name_are_left_out() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("zotz-sims-help-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("old-sim");
        std::fs::write(
            &program,
            "#!/bin/sh\necho '      --timing <MODE>  Pacing'\necho '      --seed <N>'\necho '  -h, --help'\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let kept: Vec<String> = supported_by(&program, common_options())
            .into_iter()
            .map(|option| option.name)
            .collect();
        assert_eq!(kept, ["timing", "seed"]);
        let missing = supported_by(&dir.join("absent"), common_options());
        assert_eq!(missing.len(), common_options().len());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn given_an_executable_that_does_not_end_when_reading_its_help_then_it_is_killed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("zotz-sims-slow-help-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, script) in [("quiet", "exec sleep 60"), ("closed", "exec >&-; exec sleep 60")] {
            let program = dir.join(name);
            std::fs::write(&program, format!("#!/bin/sh\n{script}\n")).unwrap();
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
            let started = Instant::now();
            assert_eq!(help_of(&program, Duration::from_millis(300)), None, "{name}");
            assert!(started.elapsed() < Duration::from_secs(20), "{name}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
