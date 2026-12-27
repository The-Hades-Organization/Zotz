//! Canal de controle local do relay: é por ele que `zotz mark` marca o início de uma ação durante a gravação.
//!
//! O canal é um socket Unix no caminho dado em [`RelayConfig::control`](super::RelayConfig::control), com permissão
//! `0600` (só o dono fala com o relay). O protocolo é uma linha de texto por conexão:
//!
//! ```text
//! MARK <ação>\n   começa a ação (encerra a anterior)      ->  OK\n
//! END\n           encerra a ação aberta                    ->  OK\n
//! qualquer erro                                            ->  ERR <motivo>\n
//! ```
//!
//! A marca entra na gravação pela mesma fila dos blocos de tráfego, então a ordem do arquivo é a ordem em que o relay
//! viu as coisas, sem alinhar relógios. O relay é o dono do socket: cria ao subir e remove ao encerrar.

use std::fs::Permissions;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixSocket, UnixStream};
use tokio::sync::mpsc;

use super::Clock;
use super::recording::{Entry, MAX_ACTION, Mark, check_action};

/// Prazo para o cliente do canal mandar a linha e receber a resposta.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
/// Connections that wait to be accepted.
const BACKLOG: u32 = 128;
/// Mode of the control socket: only its owner uses it.
const MODE: u32 = 0o600;
/// Comando mais longo aceito: `MARK ` mais a maior ação mais o fim de linha.
const MAX_LINE: usize = "MARK ".len() + MAX_ACTION + 2;
/// Conexões de controle atendidas ao mesmo tempo; as excedentes são fechadas.
pub(super) const MAX_CONTROL_CONNECTIONS: usize = 8;

/// Comando do canal de controle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Começa a ação (a anterior termina).
    Mark(String),
    /// Encerra a ação aberta.
    End,
}

impl Command {
    fn to_line(&self) -> String {
        match self {
            Self::Mark(action) => format!("MARK {action}\n"),
            Self::End => "END\n".to_string(),
        }
    }

    fn parse(line: &str) -> Result<Self, String> {
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line == "END" {
            return Ok(Self::End);
        }
        match line.strip_prefix("MARK ") {
            Some(action) => check_action(action)
                .map(|()| Self::Mark(action.to_string()))
                .map_err(|e| e.to_string()),
            None => Err("unknown command (expected `MARK <action>` or `END`)".to_string()),
        }
    }
}

/// Falha de quem fala com o canal (`zotz mark`).
#[derive(Debug)]
pub enum ControlError {
    /// Não foi possível conectar: o relay não está rodando ou o caminho está errado.
    Connect(PathBuf, io::Error),
    /// A conversa falhou ou estourou o prazo.
    Io(io::Error),
    /// O relay recusou o comando.
    Refused(String),
    /// Nome de ação inválido (checado antes de conectar).
    InvalidAction(String),
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(path, e) => write!(f, "cannot reach a relay at {}: {e}", path.display()),
            Self::Io(e) => write!(f, "control channel error: {e}"),
            Self::Refused(reason) => write!(f, "the relay refused the command: {reason}"),
            Self::InvalidAction(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for ControlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(_, e) | Self::Io(e) => Some(e),
            Self::Refused(_) | Self::InvalidAction(_) => None,
        }
    }
}

/// A socket path as the system takes it. The address of a Unix socket holds about a hundred bytes, far less than a path
/// can have.
struct Address {
    path: PathBuf,
    /// The folder that `path` goes through, open for as long as `path` is used.
    _folder: Option<std::fs::File>,
}

impl Address {
    /// `path` itself when it fits. Otherwise, on Linux, the same file reached through its open folder, so that the socket
    /// stays where the user expects it, and not in some other folder.
    fn of(path: &Path) -> io::Result<Self> {
        if SocketAddr::from_pathname(path).is_ok() {
            return Ok(Self {
                path: path.to_path_buf(),
                _folder: None,
            });
        }
        #[cfg(target_os = "linux")]
        if let (Some(folder), Some(name)) = (path.parent(), path.file_name())
            && !folder.as_os_str().is_empty()
        {
            use std::os::fd::AsRawFd;

            let folder = std::fs::File::open(folder)?;
            let link = PathBuf::from(format!("/proc/self/fd/{}", folder.as_raw_fd()));
            let short = link.join(name);
            // Without `/proc`, or with a file name that is itself too long, there is no short path.
            if link.exists() && SocketAddr::from_pathname(&short).is_ok() {
                return Ok(Self {
                    path: short,
                    _folder: Some(folder),
                });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path is too long for a Unix socket; choose a shorter one with --control",
        ))
    }
}

pub(super) type Stream = UnixStream;

/// Creates the control socket with its final mode. It does not listen yet.
fn create_socket(path: &Path) -> io::Result<UnixSocket> {
    let socket = UnixSocket::new_stream()?;
    // On Linux the file takes the mode that the socket has when it is bound.
    let mode = std::fs::File::from(socket.as_fd().try_clone_to_owned()?).set_permissions(Permissions::from_mode(MODE));
    if cfg!(target_os = "linux") {
        mode?;
    }
    socket.bind(path)?;
    Ok(socket)
}

/// Socket do canal; remove o arquivo ao ser descartado.
pub(super) struct ControlListener {
    listener: UnixListener,
    path: PathBuf,
}

impl ControlListener {
    /// Cria o socket em `path`. Um socket que sobrou de um relay morto é removido; um que ainda responde é erro.
    pub(super) fn bind(path: &Path) -> io::Result<Self> {
        let address = Address::of(path)?;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ));
            }
            if std::os::unix::net::UnixStream::connect(&address.path).is_ok() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("another relay is already listening on {}", path.display()),
                ));
            }
            std::fs::remove_file(path)?;
        }
        let socket = create_socket(&address.path)?;
        // For the other systems, and for a `umask` that takes permissions from the owner.
        std::fs::set_permissions(path, Permissions::from_mode(MODE))?;
        Ok(Self {
            listener: socket.listen(BACKLOG)?,
            path: path.to_path_buf(),
        })
    }

    pub(super) async fn accept(&self) -> io::Result<Stream> {
        self.listener.accept().await.map(|(stream, _)| stream)
    }
}

impl Drop for ControlListener {
    fn drop(&mut self) {
        // Melhor esforço: se o arquivo já sumiu não há o que limpar.
        std::fs::remove_file(&self.path).ok();
    }
}

/// Atende uma conexão: lê um comando, grava a marca e responde.
pub(super) async fn serve(stream: Stream, clock: Clock, records: mpsc::Sender<Entry>) {
    // Falha de E/S com o cliente do canal não afeta a gravação; ele vê o erro do lado dele.
    tokio::time::timeout(CONTROL_TIMEOUT, serve_inner(stream, clock, records))
        .await
        .ok();
}

async fn serve_inner(stream: UnixStream, clock: Clock, records: mpsc::Sender<Entry>) -> io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    BufReader::new(read.take(MAX_LINE as u64)).read_line(&mut line).await?;
    let reply = match Command::parse(&line) {
        Err(reason) => format!("ERR {reason}\n"),
        Ok(command) => {
            let action = match command {
                Command::Mark(action) => Some(action),
                Command::End => None,
            };
            let mark = Mark {
                timestamp_ns: clock(),
                action,
            };
            match records.send(Entry::Mark(mark)).await {
                Ok(()) => "OK\n".to_string(),
                Err(_) => "ERR recording stopped\n".to_string(),
            }
        }
    };
    write.write_all(reply.as_bytes()).await?;
    write.shutdown().await
}

/// Manda um comando ao relay que escuta em `path` e espera a resposta.
pub async fn send_command(path: &Path, command: &Command) -> Result<(), ControlError> {
    if let Command::Mark(action) = command {
        check_action(action).map_err(|e| ControlError::InvalidAction(e.to_string()))?;
    }
    let talk = async {
        let unreachable = |e| ControlError::Connect(path.to_path_buf(), e);
        let address = Address::of(path).map_err(unreachable)?;
        let mut stream = UnixStream::connect(&address.path).await.map_err(unreachable)?;
        stream
            .write_all(command.to_line().as_bytes())
            .await
            .map_err(ControlError::Io)?;
        let mut reply = String::new();
        BufReader::new(stream.take(MAX_LINE as u64))
            .read_line(&mut reply)
            .await
            .map_err(ControlError::Io)?;
        Ok::<_, ControlError>(reply)
    };
    let reply = tokio::time::timeout(CONTROL_TIMEOUT, talk)
        .await
        .map_err(|_| ControlError::Io(io::Error::new(io::ErrorKind::TimedOut, "no answer from the relay")))??;
    let reply = reply.trim_end();
    match reply.strip_prefix("ERR ") {
        _ if reply == "OK" => Ok(()),
        Some(reason) => Err(ControlError::Refused(reason.to_string())),
        None => Err(ControlError::Refused(format!("unexpected answer `{reply}`"))),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn given_a_new_socket_when_created_then_it_already_has_its_final_mode() {
        let path = std::env::temp_dir().join(format!("zotz-mode-{}.sock", std::process::id()));
        std::fs::remove_file(&path).ok();
        let socket = create_socket(&path).expect("create the socket");
        let mode = std::fs::metadata(&path).expect("the socket").permissions().mode();
        drop(socket);
        std::fs::remove_file(&path).expect("remove the socket");
        assert_eq!(mode & 0o777, MODE);
    }
}
