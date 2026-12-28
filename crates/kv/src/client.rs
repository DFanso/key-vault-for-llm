//! Talking to the daemon from the CLI, starting it on demand.

use std::io;
use std::process::{Command, Stdio};
use std::time::Duration;

use kv_core::proto::{
    AgentRequest, AgentResponse, ControlCommand, ControlRequest, ControlResponse, MAX_RUN_CHUNK,
    RunCall, RunInput, RunOutput, SessionInfo,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio_util::io::simplex;

use crate::frame::{read_frame, write_frame};
use crate::ipc::{self, ClientStream};
use crate::paths::{Endpoint, Paths};

/// Connects to the endpoint. With `autostart`, a missing daemon is started
/// in the background and waited for, up to 5 seconds.
pub async fn connect(endpoint: &Endpoint, autostart: bool) -> io::Result<ClientStream> {
    match ipc::connect(endpoint).await {
        Ok(stream) => Ok(stream),
        Err(_) if autostart => {
            spawn_daemon()?;
            wait_for(endpoint).await
        }
        Err(e) => Err(e),
    }
}

/// Sends one agent request, starting the daemon if needed. With a session,
/// the connection first says which agent session is asking.
pub async fn agent(
    paths: &Paths,
    session: Option<&SessionInfo>,
    request: &AgentRequest,
) -> io::Result<AgentResponse> {
    let mut stream = connect(&paths.agent_endpoint(), true).await?;
    if let Some(session) = session {
        write_frame(&mut stream, &AgentRequest::Hello(session.clone())).await?;
    }
    exchange(&mut stream, request).await
}

/// How a program started with `run_stream` ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunEnd {
    /// It ended by itself; `signal` is set on Unix when a signal ended it.
    Exited {
        code: Option<i32>,
        signal: Option<i32>,
    },
    /// kv ended it, for this reason.
    Ended(String),
    /// The connection to the daemon broke first.
    Lost,
}

/// A program the daemon started for this client. Write its input to
/// `stdin` (shutting it down or dropping it closes the program's stdin),
/// read its scrubbed output from `stdout` and `stderr`, and learn from
/// `ended` how it ended. Dropping `guard` closes the connection, which makes
/// the daemon end the program.
pub struct RunStream {
    pub stdin: simplex::Sender,
    pub stdout: simplex::Receiver,
    pub stderr: mpsc::Receiver<Vec<u8>>,
    pub ended: oneshot::Receiver<RunEnd>,
    pub guard: RunGuard,
}

/// Stops the relay tasks, and so closes the connection, when dropped.
pub struct RunGuard(Vec<tokio::task::JoinHandle<()>>);

impl Drop for RunGuard {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Asks the daemon to start `handle`'s run command, starting the daemon
/// if needed. `Ok(Err(reply))` is the daemon's refusal.
pub async fn run_stream(
    paths: &Paths,
    session: Option<&SessionInfo>,
    handle: &str,
) -> io::Result<Result<RunStream, AgentResponse>> {
    let mut stream = connect(&paths.agent_endpoint(), true).await?;
    if let Some(session) = session {
        write_frame(&mut stream, &AgentRequest::Hello(session.clone())).await?;
    }
    let request = AgentRequest::Run(RunCall {
        handle: handle.to_owned(),
    });
    match exchange(&mut stream, &request).await? {
        AgentResponse::Started => {}
        refusal => return Ok(Err(refusal)),
    }
    let (mut from_daemon, mut to_daemon) = tokio::io::split(stream);
    // tokio-util's simplex, not tokio's: either half going away closes the
    // pipe, so a client that drops `stdin` ends the program's input, and
    // one that drops `stdout` doesn't leave the relay blocked on a full
    // buffer.
    let (stdin, mut input_reader) = simplex::new(MAX_RUN_CHUNK);
    let (mut output_writer, stdout) = simplex::new(MAX_RUN_CHUNK);
    let (stderr_sender, stderr) = mpsc::channel(16);
    let (end_sender, ended) = oneshot::channel();
    let input = tokio::spawn(async move {
        let mut buffer = vec![0; MAX_RUN_CHUNK];
        loop {
            let message = match input_reader.read(&mut buffer).await {
                Ok(0) | Err(_) => RunInput::CloseStdin,
                Ok(n) => RunInput::Stdin {
                    data: buffer[..n].to_vec(),
                },
            };
            let closing = message == RunInput::CloseStdin;
            if write_frame(&mut to_daemon, &message).await.is_err() || closing {
                return;
            }
        }
    });
    let output = tokio::spawn(async move {
        let end = loop {
            match read_frame::<_, RunOutput>(&mut from_daemon).await {
                Ok(Some(RunOutput::Stdout { data })) => {
                    let _ = output_writer.write_all(&data).await;
                }
                Ok(Some(RunOutput::Stderr { data })) => {
                    let _ = stderr_sender.send(data).await;
                }
                Ok(Some(RunOutput::Exited { code, signal })) => {
                    break RunEnd::Exited { code, signal };
                }
                Ok(Some(RunOutput::Ended { reason })) => break RunEnd::Ended(reason),
                Ok(None) | Err(_) => break RunEnd::Lost,
            }
        };
        let _ = output_writer.shutdown().await;
        let _ = end_sender.send(end);
    });
    Ok(Ok(RunStream {
        stdin,
        stdout,
        stderr,
        ended,
        guard: RunGuard(vec![input, output]),
    }))
}

/// Sends one control request, starting the daemon if `autostart` says to.
///
/// Every control request but a bare `lock` or `stop` carries something
/// secret: the passphrase, a session token, a Touch ID or Windows Hello
/// key, or secret values. Such a request goes only to a daemon running this
/// same kv (see [`verified`]), since anything running as the user could be
/// listening at the socket: started before the daemon, left there after
/// `kv stop`, or put there in place of a stale socket.
pub async fn control(
    paths: &Paths,
    request: &ControlRequest,
    autostart: bool,
) -> io::Result<ControlResponse> {
    let endpoint = paths.control_endpoint();
    let mut stream = connect(&endpoint, autostart).await?;
    verified(&stream, &endpoint, paths, request).await?;
    exchange(&mut stream, request).await
}

/// For `lock` and `stop`, and for `kv tui`, which must not start a daemon:
/// `Ok(None)` when no daemon is running, which is the only connect failure
/// that means there is nothing to do. Checked as [`control`] is.
pub async fn control_if_running(
    paths: &Paths,
    request: &ControlRequest,
) -> io::Result<Option<ControlResponse>> {
    let endpoint = paths.control_endpoint();
    let Some(mut stream) = connect_if_running(&endpoint).await? else {
        return Ok(None);
    };
    verified(&stream, &endpoint, paths, request).await?;
    exchange(&mut stream, request).await.map(Some)
}

/// Whether `request` may go to whatever holds the control socket without
/// first checking that it is the kv daemon: only a `lock` or `stop` with no
/// credential at all, which tells the other end nothing. They stay
/// unchecked so `kv stop` still ends a daemon left running from a kv binary
/// that has since been replaced, which the check cannot recognise.
fn carries_nothing_secret(request: &ControlRequest) -> bool {
    request.passphrase.is_none()
        && request.device.is_none()
        && request.token.is_none()
        && matches!(request.command, ControlCommand::Lock | ControlCommand::Stop)
}

/// Refuses to send `request` unless it carries nothing secret or the
/// process serving `stream` is the kv daemon for `paths` (see
/// `ipc::check_server`).
async fn verified(
    stream: &ClientStream,
    endpoint: &Endpoint,
    paths: &Paths,
    request: &ControlRequest,
) -> io::Result<()> {
    if carries_nothing_secret(request) {
        return Ok(());
    }
    ipc::check_server(stream, endpoint, &paths.runtime)
        .await
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "the process at the kv socket ({endpoint}) is not this kv's daemon: {e}; \
                     kv sent it nothing. If it is an older kv, run `kv stop`, otherwise \
                     stop that process, and try again"
                ),
            )
        })
}

/// Sends one agent request without starting the daemon: `Ok(None)` when none
/// is running. For `kv tray`, which asks every second and must not keep a
/// daemon alive, or start one after `kv stop`.
pub async fn agent_if_running(
    paths: &Paths,
    request: &AgentRequest,
) -> io::Result<Option<AgentResponse>> {
    let Some(mut stream) = connect_if_running(&paths.agent_endpoint()).await? else {
        return Ok(None);
    };
    exchange(&mut stream, request).await.map(Some)
}

async fn connect_if_running(endpoint: &Endpoint) -> io::Result<Option<ClientStream>> {
    match ipc::connect(endpoint).await {
        Ok(stream) => Ok(Some(stream)),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

async fn exchange<Req: Serialize, Resp: DeserializeOwned>(
    stream: &mut ClientStream,
    request: &Req,
) -> io::Result<Resp> {
    write_frame(stream, request).await?;
    read_frame(stream).await?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the kv daemon closed the connection",
        )
    })
}

async fn wait_for(endpoint: &Endpoint) -> io::Result<ClientStream> {
    let mut last_error = None;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        match ipc::connect(endpoint).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = Some(e),
        }
    }
    let detail = last_error.map(|e| e.to_string()).unwrap_or_default();
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("the kv daemon did not start ({endpoint}): {detail}"),
    ))
}

/// Starts `kv daemon` detached from this process. If another client starts
/// one at the same moment, the loser exits when it finds the lock file held.
fn spawn_daemon() -> io::Result<()> {
    // After an update, the new kv: on Linux the running one's own path
    // may name a replaced file.
    let mut command = Command::new(crate::update::swap::running_exe()?);
    command
        .args(["daemon", "--autostart"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
        // A console of its own that is never shown, rather than none: the
        // toast notifications of a daemon started with DETACHED_PROCESS
        // never appeared (seen on Windows 11), so approvals went
        // unannounced. Either way the daemon outlives the terminal that
        // started it.
        command.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        stop_inheriting_std_handles();
    }
    command.spawn().map(drop)
}

/// Windows gives a child every inheritable handle, including this process's
/// own stdin, stdout and stderr, which are often a caller's pipes. A daemon
/// holding them would keep the caller waiting for output until it exits.
#[cfg(windows)]
fn stop_inheriting_std_handles() {
    use windows_sys::Win32::Foundation::{
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: GetStdHandle returns this process's own handle, or null or
        // INVALID_HANDLE_VALUE when there is none. Clearing the inherit flag
        // only changes what future children receive.
        unsafe {
            let handle = GetStdHandle(which);
            if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}
