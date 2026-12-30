//! Messages exchanged with the daemon over its two local sockets.
//!
//! Agent-socket responses are built from `HandleInfo`, status data and
//! scrubbed output, and no agent message type has a field that holds a
//! secret value. Control requests carry the vault passphrase, or a session
//! token that `kv tui` got for it, because every control command except
//! `lock` and `stop` must prove the user is present.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::policy::{Mode, Policy};
use crate::secret::{AuthPlacement, HandleInfo, Secret, SecretKind, SecretText, SecretValue};
use crate::share::SharesView;
use crate::vault::DeviceKind;

/// Largest frame either side accepts, in bytes. Room for the output caps
/// below even when every byte is JSON-escaped as `\u00XX`.
pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

/// Largest HTTP response body, and largest stdout or stderr from `exec`,
/// returned to an agent, in bytes. Longer output is cut and marked
/// `truncated`.
pub const MAX_OUTPUT_LEN: usize = 256 * 1024;

/// Largest `data` in one `RunInput` or `RunOutput` frame, in bytes. Larger
/// output is split across frames.
pub const MAX_RUN_CHUNK: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentRequest {
    /// Names the agent session for the rest of the connection, so approvals
    /// can show who is asking and session grants can apply. Gets no reply.
    Hello(SessionInfo),
    ListHandles,
    Status,
    HttpRequest(HttpCall),
    Exec(ExecCall),
    DbQuery(DbCall),
    DbConnect(ConnectCall),
    /// Asks the user to add a handle. Answered at once; the user finishes
    /// it in `kv tui`.
    RequestHandle(HandleRequest),
    Run(RunCall),
    /// Makes a request code to send to someone who has a secret this vault
    /// needs.
    RequestShare(ShareRequestCall),
    /// Seals a handle to someone else's request code. Always waits for the
    /// user.
    SendShare(SendShareCall),
    /// Opens a share sealed to one of this vault's requests and saves it as
    /// a handle.
    ReceiveShare(ReceiveShareCall),
}

/// A request for someone else's secret. The note and name go into the code,
/// which anyone in the chat can read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRequestCall {
    /// What is wanted, such as "the staging database URL".
    #[serde(default)]
    pub note: String,
    /// Who is asking, as the other side should see it.
    #[serde(default)]
    pub from: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendShareCall {
    /// The `kv-request:v1:` code, or a message containing it.
    pub request: String,
    pub handle: String,
    /// The handle name to suggest to the receiver; defaults to `handle`.
    #[serde(default)]
    pub name: Option<String>,
    /// Who is sending, as the receiver should see it.
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveShareCall {
    /// The `kv-share:v1:` text, or a message containing it.
    pub share: String,
    /// The handle name to save it as; defaults to the sender's suggestion.
    #[serde(default)]
    pub name: Option<String>,
}

/// Starts the handle's `run` command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunCall {
    pub handle: String,
}

/// From the client to a running program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunInput {
    Stdin {
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },
    /// The client has nothing more to write; the program sees end of input.
    CloseStdin,
}

/// From a running program to the client, scrubbed. Ends with exactly one
/// `Exited` or `Ended`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunOutput {
    Stdout {
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },
    Stderr {
        #[serde(with = "base64_bytes")]
        data: Vec<u8>,
    },
    /// The program ended by itself. `signal` is set on Unix when a signal
    /// ended it.
    Exited {
        code: Option<i32>,
        signal: Option<i32>,
    },
    /// kv ended the program, for `reason`.
    Ended { reason: String },
}

/// Bytes as a base64 string, so program output that is not UTF-8 survives
/// the JSON frame.
mod base64_bytes {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

/// A handle an agent would like the user to add. It has no field for a
/// value or a mode: the user types the secret and decides the policy in
/// `kv tui`. Unknown fields are refused, so a value sent by mistake is an
/// error rather than silently dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandleRequest {
    pub name: String,
    pub kind: SecretKind,
    #[serde(default)]
    pub description: String,
    /// Why the agent needs it, shown to the user.
    #[serde(default)]
    pub reason: String,
    /// http: where the token goes.
    #[serde(default)]
    pub auth: Option<AuthPlacement>,
    /// http: the service's address should stay hidden behind a base URL.
    #[serde(default)]
    pub base_url: bool,
    /// http: hosts the token may be sent to.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// env: names of the variables the handle should set.
    #[serde(default)]
    pub env_vars: Vec<String>,
    /// env: programs allowed to receive them.
    #[serde(default)]
    pub allowed_cmds: Vec<String>,
}

/// Who is asking, as `kv mcp` reports it. The id is random per `kv mcp`
/// process; the client name comes from the MCP client and is self-reported.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub id: String,
    pub client: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpCall {
    pub handle: String,
    pub method: String,
    /// A full URL, or a path such as `/v1/items` for handles whose
    /// `takes_path` is true.
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecCall {
    /// `env` handles whose variables are injected.
    pub handles: Vec<String>,
    /// Program and arguments. Never run through a shell.
    pub argv: Vec<String>,
    /// Absolute working directory.
    pub cwd: PathBuf,
    /// Defaults to 60 seconds; at most 600.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// One query or Redis command, run by the daemon on its own connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbCall {
    pub handle: String,
    /// SQL for `postgres` handles, which may hold several statements; a
    /// command line such as `HGETALL user:1` for `redis` handles.
    pub query: String,
    /// Defaults to 30 seconds; at most 300.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

/// A loopback connection URL for a database handle, for tools that need a
/// connection of their own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectCall {
    pub handle: String,
    /// How long the URL works: 900 seconds by default, at most 3600.
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentResponse {
    Handles {
        handles: Vec<HandleInfo>,
    },
    Status {
        status: Status,
    },
    Http(HttpReply),
    Exec(ExecReply),
    Rows(RowsReply),
    Redis(RedisReply),
    Lease(LeaseReply),
    /// The handle request is waiting for the user in `kv tui`.
    Requested {
        name: String,
    },
    /// The handle's program is running. From here on the connection
    /// carries `RunInput` frames to the daemon and `RunOutput` frames back.
    Started,
    /// A request code to send to whoever has the secret.
    ShareRequested {
        code: String,
        safety_code: String,
        expires_in_secs: u64,
    },
    /// A handle sealed to someone's request: text to send back to them.
    /// Only their vault can open it.
    ShareSealed {
        share: String,
        /// The safety code of the request it was sealed to.
        safety_code: String,
    },
    /// A share opened and saved as a handle.
    ShareReceived {
        handle: Box<HandleInfo>,
        /// Who the sender said they were. Not verified.
        from: String,
        note: String,
        safety_code: String,
    },
    Error {
        code: AgentErrorCode,
        message: String,
    },
}

/// A scrubbed HTTP response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Decoded as UTF-8, with invalid bytes replaced.
    pub body: String,
    pub truncated: bool,
}

/// Scrubbed output of a finished or killed program.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecReply {
    /// `None` if the program was killed or ended by a signal.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// What a Postgres query returned, scrubbed: one result per statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowsReply {
    pub results: Vec<ResultSet>,
    /// Rows were left out to stay under `MAX_OUTPUT_LEN`.
    pub truncated: bool,
    /// Such as a read-only handle whose role can write.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Values in Postgres's text format; `None` is NULL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultSet {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    /// From the command tag, for statements that report a count.
    pub rows_affected: Option<u64>,
}

/// A Redis reply as JSON, scrubbed: strings, numbers, null, and arrays;
/// maps become arrays of `[key, value]` pairs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisReply {
    pub value: serde_json::Value,
    pub truncated: bool,
}

/// A loopback URL with a lease token in place of the password. kv checks
/// the token, connects with the real credentials and passes the traffic
/// on, scrubbed. Connections close when the lease ends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseReply {
    pub url: String,
    pub expires_in_secs: u64,
    /// Such as a read-only handle whose role can write.
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub vault_exists: bool,
    pub locked: bool,
    /// Present only while unlocked.
    pub handle_count: Option<usize>,
    /// Seconds until the idle timeout locks the vault, while unlocked.
    pub locks_in_secs: Option<u64>,
    /// Agent requests waiting for a decision in `kv tui`.
    #[serde(default)]
    pub pending_approvals: usize,
    /// Devices that can unlock the vault besides the passphrase.
    #[serde(default)]
    pub devices: Vec<DeviceKind>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentErrorCode {
    NoVault,
    VaultLocked,
    BadRequest,
    UnknownHandle,
    PolicyDenied,
    /// No decision in time, or too many requests already waiting.
    ApprovalTimeout,
    ApprovalDenied,
    UpstreamError,
}

impl AgentErrorCode {
    /// The code as it appears on the wire, e.g. `vault_locked`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoVault => "no_vault",
            Self::VaultLocked => "vault_locked",
            Self::BadRequest => "bad_request",
            Self::UnknownHandle => "unknown_handle",
            Self::PolicyDenied => "policy_denied",
            Self::ApprovalTimeout => "approval_timeout",
            Self::ApprovalDenied => "approval_denied",
            Self::UpstreamError => "upstream_error",
        }
    }
}

/// The key a device produced for its slot in the vault, as hex.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceCredential {
    pub id: String,
    pub key: SecretText,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ControlRequest {
    /// Required by every command except `lock` and `stop`. For `init` it is
    /// the new passphrase.
    pub passphrase: Option<SecretText>,
    /// A key from Touch ID or Windows Hello, accepted instead of the
    /// passphrase by every command except `init`, `change_passphrase` and
    /// `enroll_device`.
    #[serde(default)]
    pub device: Option<DeviceCredential>,
    /// A token from `open_session`, accepted instead of the passphrase by
    /// every command except `init`, `open_session` and `change_passphrase`.
    /// `overview` accepts only a token.
    #[serde(default)]
    pub token: Option<SecretText>,
    pub command: ControlCommand,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlCommand {
    /// Creates the vault. `insecure_fast_kdf` uses cheap Argon2 settings and
    /// exists only for tests.
    Init {
        #[serde(default)]
        insecure_fast_kdf: bool,
    },
    Unlock,
    Lock,
    /// Locks the vault and shuts the daemon down.
    Stop,
    Add {
        secret: Secret,
        #[serde(default)]
        replace: bool,
    },
    Remove {
        name: String,
    },
    SetPolicy {
        name: String,
        patch: PolicyPatch,
    },
    /// Changes a handle's description or value and keeps its policy. The
    /// value must be of the same kind; an http value without a base URL
    /// keeps the base URL the handle has.
    Update {
        name: String,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        value: Option<SecretValue>,
    },
    /// Changes some variables of an `env` handle and keeps the others as
    /// they are: `set` adds or replaces, `remove` takes out by name. The
    /// user need not see or type the values they keep.
    EditVars {
        name: String,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        set: BTreeMap<String, SecretText>,
        #[serde(default)]
        remove: Vec<String>,
    },
    ChangePassphrase {
        new_passphrase: SecretText,
    },
    /// Unlocks if needed and replies with a session token that works until
    /// the vault locks. Needs the passphrase.
    OpenSession,
    /// Status, handles and waiting requests in one reply, for `kv tui` to
    /// poll. Not counted as use of the vault and not audited.
    Overview,
    /// `overview`, from a client that shows each waiting request as a
    /// notification the user can answer, as `kv tray` does on macOS. While
    /// one has asked within the last few seconds, the daemon posts no
    /// notification of its own for a new request, so none shows twice.
    NotifyingOverview,
    /// The daemon's status and the notices it holds for this client to
    /// post, from a client that posts them under kv's own name with buttons,
    /// as `kv tray` does on macOS through kv.app. Needs no credential, so it
    /// works while the vault is locked: neither carries anything secret.
    /// While one has asked within the last few seconds, the daemon queues
    /// its notices for it instead of posting them itself; once it stops
    /// asking, the daemon posts what is left. Not counted as use, so it
    /// does not keep a locked daemon running, and not audited.
    NotifyingStatus,
    /// Answers a request waiting for approval.
    Decide {
        id: u64,
        verdict: Verdict,
    },
    /// Turns down a handle request.
    DismissRequest {
        id: u64,
    },
    /// Lets a device unlock the vault, replacing any of the same kind. Needs
    /// the passphrase. `data` and `key` are hex: what the device keeps in
    /// the vault header, and the key it produced.
    EnrollDevice {
        kind: DeviceKind,
        id: String,
        data: String,
        key: SecretText,
    },
    RemoveDevice {
        kind: DeviceKind,
    },
    /// The value of a handle that came from a share, for the user to read.
    RevealShare {
        handle: String,
    },
    /// The value of any handle, for the user to read. Needs a session token
    /// and, every time, the passphrase or a device key as well: an unlocked
    /// vault says only that the user was there once, not that they are now.
    RevealHandle {
        handle: String,
    },
    /// The file a `file` handle received through a share holds, for the
    /// user to save. Answered like `RevealShare`: only for a value kv
    /// received, never one the user added.
    ExportFile {
        handle: String,
    },
    /// Drops an open share request, with its key, or a received or sent
    /// record.
    ForgetShare {
        id: String,
    },
    /// Makes a share request from kv's window, for the user to send by
    /// hand.
    RequestShare(ShareRequestCall),
    /// Seals a handle to a request code the user pasted into kv's window.
    /// The user asking is the approval, so nothing waits on the Approvals
    /// tab.
    SendShare(SendShareCall),
    /// Opens a share the user pasted into kv's window and saves it as a
    /// handle.
    ReceiveShare(ReceiveShareCall),
}

/// The user's answer to a request waiting for approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    AllowOnce,
    /// Allows this request, and the same handles from the same agent session
    /// for each handle's `grant_ttl`.
    AllowSession,
    Deny,
    /// Denies, and sets the handles to `mode: deny`.
    DenyAlways,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlResponse {
    Done {
        #[serde(default)]
        warnings: Vec<String>,
    },
    Session {
        token: SecretText,
    },
    Overview {
        overview: Overview,
    },
    /// The answer to `notifying_status`.
    Notices {
        status: Status,
        notices: Vec<Notice>,
    },
    /// A handle's value, for the user.
    Revealed {
        handle: String,
        fields: Vec<RevealedField>,
    },
    /// A received file's bytes, for the user to save exactly as they are.
    File {
        handle: String,
        /// The file's base name.
        file_name: String,
        /// SHA-256 of the bytes, in lowercase hex.
        sha256: String,
        /// The bytes as standard padded base64.
        data: SecretText,
    },
    /// A request code to send to whoever has the secret.
    ShareRequested {
        code: String,
        safety_code: String,
        expires_in_secs: u64,
    },
    /// A handle sealed to someone's request: text to send back to them.
    /// Only their vault can open it.
    ShareSealed {
        share: String,
        /// The safety code of the request it was sealed to.
        safety_code: String,
        /// Who made the request, as they said. Not verified.
        to: String,
        /// What they asked for.
        asked_for: String,
    },
    /// A share opened and saved as a handle.
    ShareReceived {
        handle: Box<HandleInfo>,
        /// Who the sender said they were. Not verified.
        from: String,
        note: String,
        safety_code: String,
    },
    Error {
        code: ControlErrorCode,
        message: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlErrorCode {
    NoVault,
    VaultExists,
    PassphraseRequired,
    WrongPassphrase,
    /// The device key does not open the vault: the device was set up again
    /// elsewhere, removed, or the passphrase changed since.
    WrongDeviceKey,
    TooManyAttempts,
    UnknownHandle,
    HandleExists,
    Invalid,
    BadRequest,
    Internal,
    /// The session token is unknown, or the vault locked since it was issued.
    SessionEnded,
}

/// Everything `kv tui` shows, from one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overview {
    pub status: Status,
    pub handles: Vec<HandleInfo>,
    #[serde(default)]
    pub approvals: Vec<Approval>,
    #[serde(default)]
    pub handle_requests: Vec<RequestedHandle>,
    /// Read-only Postgres handles whose role turned out to have write
    /// access, by handle name.
    #[serde(default)]
    pub role_warnings: BTreeMap<String, String>,
    /// Open share requests, and shares received and sent. No keys or values.
    #[serde(default)]
    pub shares: SharesView,
}

/// Something the daemon would have shown as a desktop notification,
/// handed to the client that posts them (see `notifying_status`). Agent
/// text in it has been made safe to show. Never holds a value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub kind: NoticeKind,
    pub title: String,
    pub body: String,
}

/// What a notice is about, which says what a click on it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NoticeKind {
    /// An agent was refused because the vault is locked.
    UnlockNeeded,
    /// The request `id` is still waiting for approval, about half its
    /// time gone.
    Reminder { id: u64 },
    /// Requests timed out with no answer.
    Missed,
    /// An agent asked the user to add a handle.
    HandleRequested,
    /// A share was saved as a handle.
    ShareReceived,
}

/// One part of a revealed value: the token, a URL or a variable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevealedField {
    pub label: String,
    pub value: SecretText,
}

/// A handle request waiting for the user. Agent text has been made safe to
/// show.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedHandle {
    pub id: u64,
    /// Self-reported by the MCP client.
    pub client: Option<String>,
    pub request: HandleRequest,
}

/// A request waiting for approval. Text that came from the agent has
/// control characters replaced and is cut to a safe length.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub id: u64,
    /// Self-reported by the MCP client.
    pub client: Option<String>,
    /// `http_request`, `exec`, `db_query` or `db_connect`.
    pub tool: String,
    /// The handles that need approval.
    pub handles: Vec<String>,
    /// Method and URL, the argv as a JSON array, the query, or how long a
    /// lease would last.
    pub detail: String,
    /// Working directory, for `exec`.
    pub cwd: Option<String>,
    /// The environment variables the program would get, for `exec` and
    /// `run`: names only, never values. Shown so the user sees what is
    /// injected, not only the command.
    #[serde(default)]
    pub env_vars: Vec<String>,
    /// The extra headers an `http_request` sets, by name only: their
    /// values are the agent's text and can be long. Joined with ", ".
    #[serde(default)]
    pub headers: Option<String>,
    /// For an `http_request` with a body: its size in bytes and how it
    /// starts, such as `512 bytes: {"name":…`.
    #[serde(default)]
    pub body: Option<String>,
    /// Whether `allow_session` can grant anything: the request named its
    /// agent session, and nothing shown about it had to be cut.
    pub can_grant: bool,
    /// What `allow_session` would cover, such as `GET requests to
    /// https://api.github.com`: only requests like this one. None when
    /// `can_grant` is false, or from an older daemon.
    #[serde(default)]
    pub session_scope: Option<String>,
    pub expires_in_secs: u64,
}

/// What a session grant from kv 2.0.3 or older covers: those daemons send
/// no `session_scope`.
pub const OLDER_DAEMON_SCOPE: &str = "any use of the handle (older kv daemon)";

impl Approval {
    /// What "Allow for this session" would cover, to show beside it: the
    /// daemon's `session_scope`, or `OLDER_DAEMON_SCOPE` from a daemon that
    /// sends none, since that is what it grants. None when the request
    /// can't be allowed for the session.
    pub fn grant_covers(&self) -> Option<&str> {
        if !self.can_grant {
            return None;
        }
        Some(
            self.session_scope
                .as_deref()
                .filter(|scope| !scope.is_empty())
                .unwrap_or(OLDER_DAEMON_SCOPE),
        )
    }
}

/// A partial policy update: only the fields that are `Some` change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPatch {
    #[serde(default)]
    pub mode: Option<Mode>,
    #[serde(default)]
    pub allowed_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub allow_plain_http: Option<bool>,
    #[serde(default)]
    pub allowed_methods: Option<Vec<String>>,
    #[serde(default)]
    pub read_only: Option<bool>,
    #[serde(default)]
    pub allowed_cmds: Option<Vec<String>>,
    /// `env`: a new `run` command; an empty list clears it.
    #[serde(default)]
    pub run: Option<Vec<String>>,
    #[serde(default, with = "humantime_serde")]
    pub grant_ttl: Option<Duration>,
}

impl PolicyPatch {
    pub fn apply(&self, policy: &mut Policy) {
        if let Some(mode) = self.mode {
            policy.mode = mode;
        }
        if let Some(hosts) = &self.allowed_hosts {
            policy.allowed_hosts = hosts.clone();
        }
        if let Some(plain) = self.allow_plain_http {
            policy.allow_plain_http = plain;
        }
        if let Some(methods) = &self.allowed_methods {
            policy.allowed_methods = methods.clone();
        }
        if let Some(read_only) = self.read_only {
            policy.read_only = read_only;
        }
        if let Some(cmds) = &self.allowed_cmds {
            policy.allowed_cmds = cmds.clone();
        }
        if let Some(argv) = &self.run {
            policy.run = (!argv.is_empty()).then(|| argv.clone());
        }
        if let Some(ttl) = self.grant_ttl {
            policy.grant_ttl = ttl;
        }
    }
}
