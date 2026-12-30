//! Daemon state and request handling, kept free of sockets and clocks so it
//! can be tested directly.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kv_core::VaultError;
use kv_core::crypto::{KdfParams, SymmetricKey, fill_random};
use kv_core::db::{RedisRefusal, check_redis, pg_read_only_violation, split_command};
use kv_core::envvars::{self, MAX_ENV_VARS, MAX_VALUE_LEN, MAX_VALUES_LEN};
use kv_core::policy::{
    Decision, DenyReason, Mode, Operation, Policy, evaluate, http_target, is_host_entry,
    program_name, validate_run,
};
use kv_core::proto::{
    AgentErrorCode, AgentRequest, AgentResponse, Approval, ConnectCall, ControlCommand,
    ControlErrorCode, ControlRequest, ControlResponse, DbCall, DeviceCredential, ExecCall,
    HandleRequest, HttpCall, NoticeKind, Overview, PolicyPatch, ReceiveShareCall, RequestedHandle,
    RevealedField, RunCall, SendShareCall, SessionInfo, ShareRequestCall, Status, Verdict,
};
use kv_core::scrub::{self, MAX_TOTAL_COST, MIN_SECRET_LEN, Scrubber};
use kv_core::secret::{
    AuthPlacement, Secret, SecretKind, SecretText, SecretValue, file_env_var, validate_handle,
};
use kv_core::share::{self, OpenRequest, Received, Sent, ShareError, ShareRequest, SharedSecret};
use kv_core::vault::{DeviceKind, DeviceSlot, Vault, device_slots};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::notices::{Notices, Plain};
use crate::audit::{Audit, Use};
use crate::broker::files::{self, JobFile};
use crate::broker::lease::{DEFAULT_TTL, MAX_LEASES, MAX_TTL};
use crate::broker::{ConnectJob, DbJob, ExecJob, HttpJob, Leases, RoleChecks, RunJob};
use crate::throttle::Throttle;

const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_EXEC_TIMEOUT: Duration = Duration::from_secs(600);
// A starting daemon removes job folders older than this, so no job may run
// that long.
const _: () = assert!(files::STALE_AFTER.as_secs() > 2 * MAX_EXEC_TIMEOUT.as_secs());
const DEFAULT_DB_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DB_TIMEOUT: Duration = Duration::from_secs(300);

/// Headers kv sets itself, that would change how the request is framed, or
/// that would let a response carry a secret past the scrubber: compressed,
/// or cut into pieces too short to match.
const RESERVED_HEADERS: [&str; 13] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "accept-encoding",
    "range",
    "if-range",
];

/// Headers many frameworks and gateways read as the real method, which would
/// get around `allowed_methods` or a session grant for another method.
const METHOD_OVERRIDES: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// Open `kv tui` sessions kept at once; the oldest is dropped beyond this.
const MAX_SESSIONS: usize = 16;

/// How long after a client's last `notifying_overview` the daemon still
/// counts on it to show new requests as notifications. `kv tray` asks every
/// second; once it stops (it quit, or lost its session) the daemon goes
/// back to posting its own.
const NOTIFIER_FRESH: Duration = Duration::from_secs(5);

/// Requests that may wait for approval at once. More are refused, so an
/// agent cannot flood the approval list or the notifications.
const MAX_PENDING: usize = 32;

/// How much of a waiting request's detail, working directory or header
/// names the user sees. A request with more cannot be allowed for the
/// session, since the user did not see all of it.
const SHOWN_DETAIL: usize = 300;
/// How much of a request body the user sees, after its size.
const SHOWN_BODY: usize = 200;

/// Programs started through `run` at once, counting those waiting for
/// approval.
const MAX_RUNS: usize = 32;

/// Handle requests kept for the user at once.
const MAX_HANDLE_REQUESTS: usize = 16;
const MAX_REQUESTED_HOSTS: usize = 4;

/// How long a share request stays open for an answer.
pub const SHARE_REQUEST_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Share requests open at once.
const MAX_SHARE_REQUESTS: usize = 16;
/// Received and sent shares remembered, each; the oldest go first.
const MAX_SHARE_RECORDS: usize = 100;
/// Most hosts or methods a received share keeps.
const MAX_SHARED_LIST: usize = 16;

/// Argon2 settings for `kv init --insecure-fast-kdf`. Tests only.
const TEST_KDF: KdfParams = KdfParams {
    m_kib: 8,
    t: 1,
    p: 1,
};

#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// Lock the vault after it has not been used for this long.
    pub idle_lock: Duration,
    /// Exit after receiving no requests for this long while locked.
    pub locked_exit: Duration,
    /// How long a request waits for a decision in `kv tui`.
    pub approval_wait: Duration,
    /// What to show as desktop notifications (`KV_NOTIFY`).
    pub notify: crate::notify::Level,
    /// The sound they play (`KV_NOTIFY_SOUND`).
    pub sound: crate::notify::Sound,
    /// Linux: leave listen() on the control socket to a child process, so
    /// clients of this non-dumpable daemon can read who listens (see
    /// `ipc::bind_with_listener_process`). Set by `kv daemon`; a daemon
    /// inside another program, as in tests, listens itself.
    pub listener_process: bool,
    /// How long an agent's call refused because the vault is locked waits
    /// for the user to unlock it, then runs (`KV_UNLOCK_WAIT`). Zero
    /// answers `vault_locked` at once. Only with notifications on, so the
    /// user learns why the call waits.
    pub unlock_wait: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            idle_lock: Duration::from_secs(8 * 60 * 60),
            locked_exit: Duration::from_secs(10 * 60),
            approval_wait: Duration::from_secs(60),
            notify: crate::notify::Level::Off,
            sound: crate::notify::Sound::default(),
            listener_process: false,
            unlock_wait: Duration::ZERO,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum After {
    Continue,
    Stop,
}

pub struct Daemon {
    vault_path: PathBuf,
    vault: Option<Vault>,
    throttle: Throttle,
    audit: Audit,
    settings: Settings,
    /// Last use of the unlocked vault. Drives the idle lock.
    last_used: Instant,
    /// The same moment on the wall clock. `Instant` stops while the machine
    /// sleeps, so the idle lock also checks this.
    last_used_wall: SystemTime,
    /// Last request of any kind. Drives the exit while locked.
    last_request: Instant,
    /// Built from the unlocked secrets on first use; cleared whenever they
    /// may have changed.
    scrubber: Option<Arc<Scrubber>>,
    /// Tokens of open `kv tui` sessions. Cleared whenever the vault locks.
    sessions: Vec<SecretText>,
    /// Requests waiting for a decision, oldest first.
    approvals: Vec<Pending>,
    next_approval: u64,
    /// "Allow for the session" decisions. Cleared whenever the vault locks.
    grants: Vec<Grant>,
    /// Answers for requests withdrawn while they waited, for the server to
    /// pick up. Oldest are dropped past `MAX_PENDING`.
    ended: BTreeMap<u64, AgentResponse>,
    /// Handles agents asked the user to add, oldest first. They hold no
    /// secrets, so they outlast a lock.
    handle_requests: Vec<RequestedHandle>,
    next_request: u64,
    /// What the user is told about things waiting on them, and where it
    /// goes (see `notices`).
    notices: Notices,
    /// Read-only Postgres handles whose role has been checked since the
    /// vault was unlocked. Forgotten when the handle changes.
    role_checks: RoleChecks,
    /// Open `db_connect` leases. All end when the vault locks; a handle's
    /// end when it changes.
    leases: Leases,
    /// Programs started through `run`. All end when the vault locks; a
    /// handle's end when it changes.
    runs: Leases,
    /// When a client that shows waiting requests as notifications of its
    /// own last asked for the overview (see `has_notifier`).
    notifier_seen: Option<Instant>,
}

/// A handle sealed to someone's request, not yet let out.
struct Sealed {
    share: String,
    safety_code: String,
    /// Who made the request and what they asked for, made safe to show.
    to: String,
    asked_for: String,
    /// What to record once it goes out.
    sent: Sent,
}

/// A request waiting for approval, as the daemon keeps it.
struct Pending {
    id: u64,
    tool: &'static str,
    /// The handles that need approval.
    ask: Vec<String>,
    /// Every handle in the request, for the audit log.
    handles: String,
    summary: String,
    detail: String,
    cwd: Option<String>,
    env_vars: Vec<String>,
    headers: Option<String>,
    body: Option<String>,
    client: Option<String>,
    session: Option<String>,
    /// Whether "allow for the session" may grant anything. Sending a share
    /// never can: each one waits for the user. Nor can a request whose
    /// shown text had to be cut.
    grantable: bool,
    /// What "allow for the session" would cover; none for a share.
    scope: Option<Scope>,
    /// For a share, what to record once the user allows it.
    sent: Option<Sent>,
    /// The line its notification said, for the reminder.
    notice: String,
    queued: Instant,
    expires: Instant,
    /// Dropping it without sending tells the waiting request the vault
    /// locked.
    reply: oneshot::Sender<Verdict>,
}

struct Grant {
    session: String,
    handle: String,
    /// Only requests like the one allowed (see `Scope`).
    scope: Scope,
    until: Instant,
}

/// What "allow for the session" covers: requests like the one the user
/// saw, so allowing a harmless request never lets a different one
/// through unseen. Anything outside it asks again.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope {
    /// `http_request`: the same method to the same origin (scheme, host and
    /// port), on any path. `named` is false for a base_url handle, whose
    /// address the prompt does not show.
    Http {
        method: String,
        origin: String,
        named: bool,
    },
    /// `exec`: the same command, program and arguments exactly, in the same
    /// working directory: the same `make deploy` elsewhere runs another
    /// Makefile.
    Exec { argv: Vec<String>, cwd: PathBuf },
    /// `db_query`, `db_connect` and `run`, by tool: allowing queries does
    /// not allow a connection URL. A `run` handle starts one fixed command.
    Tool(&'static str),
}

impl Scope {
    fn http(method: &str, url: &url::Url, named: bool) -> Self {
        Self::Http {
            method: method.to_ascii_uppercase(),
            origin: url.origin().ascii_serialization(),
            named,
        }
    }

    /// What the prompt says "allow for the session" covers.
    fn describe(&self) -> String {
        match self {
            Self::Http {
                method,
                origin,
                named: true,
            } => format!("{method} requests to {origin}"),
            Self::Http { method, .. } => format!("{method} requests to the handle's address"),
            Self::Exec { .. } => "this exact command in this directory".into(),
            Self::Tool("db_query") => "any query".into(),
            Self::Tool("db_connect") => "new connection URLs".into(),
            Self::Tool("run") => "starting it again".into(),
            Self::Tool(tool) => format!("{tool} requests"),
        }
    }
}

/// What `prepare` knows about a request that has to wait for approval.
struct Ask {
    tool: &'static str,
    ask: Vec<String>,
    handles: String,
    summary: String,
    detail: String,
    cwd: Option<String>,
    /// The variables the program would get, for `exec` and `run`.
    env_vars: Vec<String>,
    /// The extra header names, for `http_request`.
    headers: Vec<String>,
    /// The body's size and start, for `http_request`, already made
    /// printable.
    body: Option<String>,
    grantable: bool,
    /// What "allow for the session" would cover; none for a share.
    scope: Option<Scope>,
    sent: Option<Sent>,
}

/// An authorized request waiting for the user. The server waits on
/// `verdict` for at most `wait`, then runs `then` if allowed.
pub struct Waiting {
    pub id: u64,
    pub verdict: oneshot::Receiver<Verdict>,
    /// The job to run once allowed, already marked as approved.
    pub then: Prepared,
    pub wait: Duration,
    /// One line for the desktop notification. Never contains a value.
    pub notice: String,
}

/// The outcome of an agent request: either an answer now, or authorized
/// work for the broker to run without holding the daemon lock.
pub enum Prepared {
    Reply(AgentResponse),
    Http(Box<HttpJob>),
    Exec(Box<ExecJob>),
    Db(Box<DbJob>),
    Connect(Box<ConnectJob>),
    Run(Box<RunJob>),
    Wait(Box<Waiting>),
}

struct Failure {
    code: ControlErrorCode,
    message: String,
}

fn fail(code: ControlErrorCode, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}

fn internal(error: impl std::fmt::Display) -> Failure {
    fail(ControlErrorCode::Internal, error.to_string())
}

impl Daemon {
    pub fn new(vault_path: PathBuf, audit: Audit, settings: Settings, now: Instant) -> Self {
        Self {
            vault_path,
            vault: None,
            throttle: Throttle::default(),
            audit,
            settings,
            last_used: now,
            last_used_wall: SystemTime::now(),
            last_request: now,
            scrubber: None,
            sessions: Vec::new(),
            approvals: Vec::new(),
            next_approval: 0,
            handle_requests: Vec::new(),
            next_request: 0,
            notices: Notices::new(settings.notify),
            role_checks: RoleChecks::default(),
            leases: Leases::default(),
            runs: Leases::with_limit(MAX_RUNS),
            ended: BTreeMap::new(),
            grants: Vec::new(),
            notifier_seen: None,
        }
    }

    /// Whether a client with a session is showing each new request as a
    /// notification the user can answer, so the daemon need not post one.
    pub fn has_notifier(&self, now: Instant) -> bool {
        self.vault.is_some()
            && self
                .notifier_seen
                .is_some_and(|seen| now.saturating_duration_since(seen) < NOTIFIER_FRESH)
    }

    pub fn is_unlocked(&self) -> bool {
        self.vault.is_some()
    }

    pub fn prepare(&mut self, request: AgentRequest, now: Instant) -> Prepared {
        self.prepare_in(None, request, now)
    }

    /// Like `prepare`, for a request from a named agent session.
    pub fn prepare_in(
        &mut self,
        session: Option<&SessionInfo>,
        request: AgentRequest,
        now: Instant,
    ) -> Prepared {
        // A status read is not use: `kv tray` asks every second, and must
        // not keep a locked daemon running.
        if !matches!(request, AgentRequest::Status) {
            self.last_request = now;
        }
        let tool = locked_tool(&request);
        let prepared = self.prepare_request(session, request, now);
        if let (Some(tool), Prepared::Reply(AgentResponse::Error { code, .. })) = (tool, &prepared)
            && *code == AgentErrorCode::VaultLocked
        {
            let client = session.map(|s| printable(&s.client, 64));
            self.notices.locked_call(client.as_deref(), tool, now);
        }
        prepared
    }

    fn prepare_request(
        &mut self,
        session: Option<&SessionInfo>,
        request: AgentRequest,
        now: Instant,
    ) -> Prepared {
        match request {
            AgentRequest::Hello(_) => Prepared::Reply(agent_error(
                AgentErrorCode::BadRequest,
                "hello may only open a connection",
            )),
            AgentRequest::Status => Prepared::Reply(AgentResponse::Status {
                status: self.status(now),
            }),
            AgentRequest::ListHandles => {
                let response = match &self.vault {
                    Some(vault) => {
                        self.last_used = now;
                        self.last_used_wall = SystemTime::now();
                        AgentResponse::Handles {
                            handles: vault.secrets().iter().map(Secret::info).collect(),
                        }
                    }
                    None => self.locked_error(),
                };
                self.audit
                    .record("agent", "list_handles", None, agent_outcome(&response));
                Prepared::Reply(response)
            }
            AgentRequest::HttpRequest(call) => self.prepare_http(call, session, now),
            AgentRequest::Exec(call) => self.prepare_exec(call, session, now),
            AgentRequest::DbQuery(call) => self.prepare_db(call, session, now),
            AgentRequest::DbConnect(call) => self.prepare_connect(call, session, now),
            AgentRequest::Run(call) => self.prepare_run(call, session, now),
            AgentRequest::RequestHandle(request) => {
                let name = printable(&request.name, 63);
                let response = self.request_handle(session, request);
                self.audit.record(
                    "agent",
                    "request_handle",
                    Some(&name),
                    agent_outcome(&response),
                );
                Prepared::Reply(response)
            }
            AgentRequest::RequestShare(call) => {
                let response = self.request_share(call, now);
                self.audit
                    .record("agent", "request_share", None, agent_outcome(&response));
                Prepared::Reply(response)
            }
            AgentRequest::SendShare(call) => self.prepare_send_share(call, session, now),
            AgentRequest::ReceiveShare(call) => {
                let response = self.receive_share(call, now);
                let saved = match &response {
                    AgentResponse::ShareReceived { handle, from, .. } => {
                        // The user did not see it happen; a share saved
                        // from kv's window needs no notice.
                        let name = &handle.name;
                        let text = if from.is_empty() {
                            format!("A shared secret was saved as {name}.")
                        } else {
                            format!("A secret shared by {from} was saved as {name}.")
                        };
                        self.notices.announce(
                            NoticeKind::ShareReceived,
                            "kv: shared secret received",
                            text.clone(),
                            text,
                            now,
                        );
                        Some(handle.name.as_str())
                    }
                    _ => None,
                };
                self.audit
                    .record("agent", "receive_share", saved, agent_outcome(&response));
                Prepared::Reply(response)
            }
        }
    }

    /// The notices for the server to post itself, now.
    pub fn take_plain_notices(&mut self) -> Vec<Plain> {
        self.notices.take_plain()
    }

    /// Hands notices no client took in time to the server, and tells of
    /// requests that timed out once that is due. The server calls it every
    /// second.
    pub fn notice_tick(&mut self, now: Instant) {
        self.notices.tick(now);
    }

    /// Whether a client is taking the daemon's notices to post them itself
    /// (see `ControlCommand::NotifyingStatus`).
    pub fn has_notice_taker(&self, now: Instant) -> bool {
        self.notices.has_taker(now)
    }

    /// Reminds the user of request `id`, about halfway through its wait, if
    /// it still waits: kv tray posts its notification again, otherwise the
    /// server gets a plain one. Returns whether it still waits.
    pub fn remind(&mut self, id: u64, now: Instant) -> bool {
        let Some(pending) = self.approvals.iter().find(|p| p.id == id) else {
            return false;
        };
        let left = pending.expires.saturating_duration_since(now);
        let left = left.as_secs() + u64::from(left.subsec_nanos() > 0);
        let text = format!("{} About {left} s left.", pending.notice);
        self.notices.announce(
            NoticeKind::Reminder { id },
            "kv: still waiting",
            text.clone(),
            text,
            now,
        );
        true
    }

    /// Makes a key pair for a share request and keeps it in the vault.
    fn request_share(&mut self, call: ShareRequestCall, now: Instant) -> AgentResponse {
        if self.vault.is_none() {
            return self.locked_error();
        }
        self.touch(now);
        let vault = self.vault.as_mut().expect("checked above");
        let unix = unix_now();
        let mut shares = vault.shares().clone();
        shares.requests.retain(|r| !r.is_expired(unix));
        if shares.requests.len() >= MAX_SHARE_REQUESTS {
            return agent_error(
                AgentErrorCode::BadRequest,
                format!(
                    "{MAX_SHARE_REQUESTS} share requests are open already; cancel the ones no \
                     longer needed on the Shares tab of kv's window"
                ),
            );
        }
        let request = OpenRequest::new(
            printable(&call.note, 200),
            printable(&call.from, 64),
            unix,
            SHARE_REQUEST_TTL.as_secs(),
        );
        let response = AgentResponse::ShareRequested {
            code: request.code(),
            safety_code: request.safety_code(),
            expires_in_secs: SHARE_REQUEST_TTL.as_secs(),
        };
        shares.requests.push(request);
        match vault.replace_shares(shares) {
            Ok(()) => response,
            Err(e) => agent_error(
                AgentErrorCode::UpstreamError,
                format!("could not save the vault: {e}"),
            ),
        }
    }

    /// Seals a handle to someone's request code. The sealed text goes back
    /// only once the user allows it; a session grant never covers it.
    fn prepare_send_share(
        &mut self,
        call: SendShareCall,
        session: Option<&SessionInfo>,
        now: Instant,
    ) -> Prepared {
        let decoded = ShareRequest::decode(&call.request);
        let safety = decoded
            .as_ref()
            .map(ShareRequest::safety_code)
            .unwrap_or_default();
        let summary = format!("to request {safety}");
        let refuse = |daemon: &Self, decision, response| {
            daemon.refuse("send_share", &call.handle, &summary, decision, response)
        };
        let sealed = match self.seal_share(&call, decoded) {
            Ok(sealed) => sealed,
            Err((decision, response)) => return refuse(self, decision, response),
        };
        if self.approvals.len() >= MAX_PENDING {
            return refuse(self, "denied", too_many_waiting());
        }
        self.touch(now);
        let mut detail = format!("send {} to request {safety}", call.handle);
        // A file is named, sized and given its fingerprint, so the user knows
        // what leaves and the receiver can check the same one arrived.
        if let Some(Secret {
            value: value @ SecretValue::File { file_name, .. },
            ..
        }) = self
            .vault
            .as_ref()
            .and_then(|vault| vault.get(&call.handle))
            && let (Some(len), Some(fingerprint)) = (value.file_len(), value.file_fingerprint())
        {
            detail.push_str(&format!(
                " (the file {file_name}, {len} bytes, fingerprint {fingerprint})"
            ));
        }
        if !sealed.to.is_empty() {
            detail.push_str(&format!(" from {}", sealed.to));
        }
        if !sealed.asked_for.is_empty() {
            detail.push_str(&format!(", who asked for: {}", sealed.asked_for));
        }
        let job = Prepared::Reply(AgentResponse::ShareSealed {
            share: sealed.share,
            safety_code: sealed.safety_code,
        });
        let ask = Ask {
            tool: "send_share",
            scope: None,
            ask: vec![call.handle.clone()],
            handles: call.handle.clone(),
            summary: summary.clone(),
            detail,
            cwd: None,
            env_vars: Vec::new(),
            headers: Vec::new(),
            body: None,
            grantable: false,
            sent: Some(sealed.sent),
        };
        self.queue(ask, job, session, now)
    }

    /// Seals a handle for the user in kv's window and records it as sent.
    /// The sealed text goes only to the user, who passes it on, so asking
    /// is the approval.
    fn send_share_by_hand(&mut self, call: &SendShareCall) -> Result<ControlResponse, Failure> {
        // Seal first: it checks the handle, its mode and the request code,
        // so only a share that exists is recorded. Then record, and hand
        // the share back only once that is saved: if the save fails the
        // user never sees the share, so nothing has left the vault and the
        // Sent list stays true.
        let sealed = self
            .seal_share(call, ShareRequest::decode(&call.request))
            .map_err(|(_, response)| control_failure(response))?;
        let vault = self
            .vault
            .as_mut()
            .ok_or_else(|| fail(ControlErrorCode::SessionEnded, SESSION_ENDED))?;
        record_sent(vault, sealed.sent)
            .map_err(|e| internal(format!("could not save the vault: {e}")))?;
        Ok(ControlResponse::ShareSealed {
            share: sealed.share,
            safety_code: sealed.safety_code,
            to: sealed.to,
            asked_for: sealed.asked_for,
        })
    }

    /// Seals `call.handle` to the request in `decoded`, or says why not,
    /// with the decision for the audit log.
    fn seal_share(
        &self,
        call: &SendShareCall,
        decoded: Result<ShareRequest, ShareError>,
    ) -> Result<Sealed, (&'static str, AgentResponse)> {
        let bad = |message: String| ("invalid", agent_error(AgentErrorCode::BadRequest, message));
        let Some(vault) = &self.vault else {
            return Err(("locked", self.locked_error()));
        };
        let Some(secret) = vault.get(&call.handle) else {
            return Err(("invalid", unknown_handle(vault, &call.handle)));
        };
        let request = decoded.map_err(|e| bad(e.to_string()))?;
        if secret.policy.mode == Mode::Deny {
            let message = format!("{} is set to deny, so it cannot be shared", call.handle);
            return Err(("policy", agent_error(AgentErrorCode::PolicyDenied, message)));
        }
        // What the other vault would refuse is refused here, before it goes.
        if let Err(failure) = validate_value(&secret.value) {
            return Err(bad(format!(
                "{} cannot be shared: {}",
                call.handle, failure.message
            )));
        }
        let risky = risky_vars(&secret.value);
        if !risky.is_empty() {
            return Err(bad(format!(
                "{} sets {}, which change how a program runs or where it connects, so kv does \
                 not share it; remove them from the handle to share the rest",
                call.handle,
                envvars::list(&risky)
            )));
        }
        let name = call
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(&secret.name)
            .to_owned();
        if validate_handle(&name).is_err() {
            return Err(bad(
                "name is up to 63 lowercase letters, digits, - and _, starting with a \
                 letter or digit"
                    .into(),
            ));
        }
        let note = printable(&call.note, 200);
        let shared = SharedSecret {
            name,
            description: secret.description.clone(),
            value: secret.value.clone(),
            allowed_hosts: secret.policy.allowed_hosts.clone(),
            allow_plain_http: secret.policy.allow_plain_http,
            allowed_methods: secret.policy.allowed_methods.clone(),
            read_only: secret.policy.read_only,
            from: printable(&call.from, 64),
            note: note.clone(),
        };
        let share = share::seal(&request, &shared).map_err(|e| bad(e.to_string()))?;
        let safety_code = request.safety_code();
        let to = printable(&request.from, 64);
        let sent = Sent {
            id: share::new_id(),
            handle: call.handle.clone(),
            kind: secret.kind(),
            safety_code: safety_code.clone(),
            to: to.clone(),
            note,
            sent_at: 0,
        };
        Ok(Sealed {
            share,
            safety_code,
            to,
            asked_for: printable(&request.note, 200),
            sent,
        })
    }

    /// Opens a share sealed to one of this vault's requests and saves it as
    /// a new handle in ask mode. Never replaces a handle, and keeps no
    /// program the sender's handle could run or hand its values to.
    fn receive_share(&mut self, call: ReceiveShareCall, now: Instant) -> AgentResponse {
        let bad = |message: String| agent_error(AgentErrorCode::BadRequest, message);
        if self.vault.is_none() {
            return self.locked_error();
        }
        self.touch(now);
        let unix = unix_now();
        let vault = self.vault.as_mut().expect("checked above");
        let mut shares = vault.shares().clone();
        let (index, shared) = match share::open(&call.share, &shares.requests) {
            Ok(opened) => opened,
            Err(e) => return bad(e.to_string()),
        };
        let request = shares.requests.remove(index);
        if request.is_expired(unix) {
            let _ = vault.replace_shares(shares);
            return bad("the request this share answers has expired; make a new one".into());
        }
        let name = call
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(&shared.name)
            .to_owned();
        if validate_handle(&name).is_err() {
            return bad(format!(
                "{:?} is not a handle name; save the share under another name (lowercase \
                 letters, digits, - and _)",
                printable(&name, 63)
            ));
        }
        if vault.get(&name).is_some() {
            return bad(format!(
                "a handle named {name} exists already; save the share under another name"
            ));
        }
        let from = printable(&shared.from, 64);
        let note = printable(&shared.note, 200);
        let description = match printable(shared.description.trim(), 300) {
            text if text.is_empty() && from.is_empty() => "received through a share".to_owned(),
            text if text.is_empty() => format!("shared by {from}"),
            text => text,
        };
        let policy = Policy {
            mode: Mode::Ask,
            allowed_hosts: shared
                .allowed_hosts
                .iter()
                .map(|host| host.trim().to_owned())
                .filter(|host| is_host_entry(host))
                .take(MAX_SHARED_LIST)
                .collect(),
            allowed_methods: shared
                .allowed_methods
                .iter()
                .filter(|method| check_method(method).is_ok())
                .take(MAX_SHARED_LIST)
                .cloned()
                .collect(),
            read_only: shared.read_only,
            ..Policy::default()
        };
        let secret = Secret {
            name: name.clone(),
            description,
            value: shared.value,
            policy,
            created_at: 0,
            updated_at: 0,
            from_share: Some(true),
        };
        if let Err(failure) = validate_value(&secret.value).and_then(|()| validate_secret(&secret))
        {
            return bad(format!("the share holds {}", failure.message));
        }
        // A program kv starts with this handle gets its variables, so the
        // sender must not pick ones that load code or redirect traffic.
        let risky = risky_vars(&secret.value);
        if !risky.is_empty() {
            return bad(format!(
                "the share sets {}, which change how a program runs or where it connects, so kv \
                 does not take it; ask the sender to leave them out",
                envvars::list(&risky)
            ));
        }
        if let Err(failure) = check_scrub_budget(vault, &secret) {
            return bad(failure.message);
        }
        let kind = secret.kind();
        if let Err(e) = vault.upsert(secret) {
            return bad(e.to_string());
        }
        let value_digest = vault
            .get(&name)
            .map(|s| share::value_digest(&s.value))
            .unwrap_or_default();
        let safety_code = request.safety_code();
        shares.received.push(Received {
            id: share::new_id(),
            handle: name.clone(),
            kind,
            from: from.clone(),
            note: note.clone(),
            safety_code: safety_code.clone(),
            received_at: unix,
            value_digest,
        });
        keep_newest(&mut shares.received);
        let previous = std::mem::replace(vault.shares_mut(), shares);
        if let Err(e) = vault.save() {
            vault.remove(&name);
            *vault.shares_mut() = previous;
            return agent_error(
                AgentErrorCode::UpstreamError,
                format!("could not save the vault: {e}"),
            );
        }
        let info = vault
            .get(&name)
            .map(Secret::info)
            .expect("the handle was just saved");
        self.scrubber = None;
        self.handle_changed(&name, now);
        if self.leases.count() > 0 || self.runs.count() > 0 {
            let scrubber = self.scrubber();
            self.leases.set_scrubber(scrubber.clone());
            self.runs.set_scrubber(scrubber);
        }
        AgentResponse::ShareReceived {
            handle: Box::new(info),
            from,
            note,
            safety_code,
        }
    }

    /// Queues a handle for the user to add in `kv tui`, keeping only what
    /// fits its kind and making agent text safe to show.
    fn request_handle(
        &mut self,
        session: Option<&SessionInfo>,
        mut request: HandleRequest,
    ) -> AgentResponse {
        let bad = |message: String| agent_error(AgentErrorCode::BadRequest, message);
        if validate_handle(&request.name).is_err() {
            return bad(
                "a handle name is up to 63 lowercase letters, digits, - and _, starting with a letter or digit"
                    .into(),
            );
        }
        if let Some(vault) = &self.vault
            && vault.get(&request.name).is_some()
        {
            return bad(format!(
                "{} already exists; use it, or ask the user to change it in kv tui",
                request.name
            ));
        }
        let replaces = self
            .handle_requests
            .iter()
            .position(|r| r.request.name == request.name);
        if replaces.is_none() && self.handle_requests.len() >= MAX_HANDLE_REQUESTS {
            return bad(format!(
                "{MAX_HANDLE_REQUESTS} handle requests are already waiting; ask the user to open kv tui"
            ));
        }
        // Few enough to read in full in the form, which is where the user
        // decides where the token may go.
        let takes_hosts = matches!(request.kind, SecretKind::Http | SecretKind::Login);
        if takes_hosts && request.allowed_hosts.len() > MAX_REQUESTED_HOSTS {
            return bad(format!(
                "ask for at most {MAX_REQUESTED_HOSTS} hosts; the user can add more"
            ));
        }
        if takes_hosts
            && let Some(host) = request
                .allowed_hosts
                .iter()
                .find(|h| !is_host_entry(h.trim()))
        {
            return bad(format!(
                "{:?} is not a host or host:port in plain ASCII (use punycode for other letters)",
                printable(host, 253)
            ));
        }
        request.description = printable(&request.description, 300);
        request.reason = printable(&request.reason, 300);
        let list = |items: Vec<String>, keep: &dyn Fn(&str) -> bool, max: usize| -> Vec<String> {
            items
                .iter()
                .map(|item| printable(item.trim(), 253))
                .filter(|item| !item.is_empty() && keep(item))
                .take(max)
                .collect()
        };
        if request.kind == SecretKind::Http {
            request.auth = request.auth.map(|auth| match auth {
                AuthPlacement::Header { name, template } => AuthPlacement::Header {
                    name: printable(&name, 100),
                    template: printable(&template, 200),
                },
                AuthPlacement::Query { param } => AuthPlacement::Query {
                    param: printable(&param, 100),
                },
            });
        } else {
            request.auth = None;
            request.base_url = false;
        }
        if takes_hosts {
            request.allowed_hosts = list(request.allowed_hosts, &|_| true, MAX_REQUESTED_HOSTS);
        } else {
            request.allowed_hosts.clear();
        }
        if request.kind == SecretKind::Env {
            request.env_vars = list(
                request.env_vars,
                &|name| envvars::name_problem(name).is_none(),
                32,
            );
            // An agent picked these names, maybe on someone else's say-so:
            // refused as a share's would be, so the user is not asked to
            // fill in one that loads code into the program it is for.
            let risky = envvars::risky(request.env_vars.iter());
            if !risky.is_empty() {
                return bad(format!(
                    "{} change how a program runs or where it connects, so kv does not ask the \
                     user for them; leave them out, or ask the user to add them in kv's window",
                    envvars::list(&risky)
                ));
            }
            request.allowed_cmds = list(request.allowed_cmds, &|_| true, 16);
        } else if request.kind == SecretKind::Login {
            // A login's two variables are named after the handle.
            request.env_vars.clear();
            request.allowed_cmds = list(request.allowed_cmds, &|_| true, 16);
        } else {
            request.env_vars.clear();
            request.allowed_cmds.clear();
        }
        let name = request.name.clone();
        // A replacement keeps its id, so the user's selection and a
        // dismiss already on its way still find it.
        let id = match replaces {
            Some(index) => self.handle_requests[index].id,
            None => {
                self.next_request += 1;
                self.next_request
            }
        };
        let requested = RequestedHandle {
            id,
            client: session.map(|s| printable(&s.client, 64)),
            request,
        };
        match replaces {
            Some(index) => self.handle_requests[index] = requested,
            None => {
                self.handle_requests.push(requested);
                let asked = format!("An agent asked you to add {name}.");
                self.notices.announce(
                    NoticeKind::HandleRequested,
                    "kv: handle requested",
                    asked.clone(),
                    format!("An agent asked you to add {name}; open kv tui."),
                    Instant::now(),
                );
            }
        }
        AgentResponse::Requested { name }
    }

    /// Removes a handle request and returns its name.
    fn dismiss_request(&mut self, id: u64) -> Result<String, Failure> {
        let index = self
            .handle_requests
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| fail(ControlErrorCode::Invalid, "that handle request is gone"))?;
        Ok(self.handle_requests.remove(index).request.name)
    }

    fn prepare_http(
        &mut self,
        call: HttpCall,
        session: Option<&SessionInfo>,
        now: Instant,
    ) -> Prepared {
        let scrubber = self.log_scrubber();
        let summary = crate::audit::http_summary(&call.method, &call.url, scrubber.as_deref());
        let refuse = |daemon: &Self, decision, response| {
            daemon.refuse("http_request", &call.handle, &summary, decision, response)
        };
        let Some(vault) = &self.vault else {
            return refuse(self, "locked", self.locked_error());
        };
        let Some(secret) = vault.get(&call.handle).cloned() else {
            return refuse(self, "invalid", unknown_handle(vault, &call.handle));
        };
        let url = match http_target(&secret, &call.url) {
            Ok(url) => url,
            Err(reason @ (DenyReason::InvalidUrl(_) | DenyReason::InvalidPath(_))) => {
                return refuse(
                    self,
                    "invalid",
                    agent_error(AgentErrorCode::BadRequest, reason),
                );
            }
            Err(reason) => {
                return refuse(
                    self,
                    "policy",
                    agent_error(AgentErrorCode::PolicyDenied, reason),
                );
            }
        };
        if let Err(message) =
            check_method(&call.method).and_then(|()| check_headers(&secret, &call.headers))
        {
            return refuse(
                self,
                "invalid",
                agent_error(AgentErrorCode::BadRequest, message),
            );
        }
        let operation = Operation::Http {
            method: &call.method,
            url: url.as_str(),
        };
        let base_url = matches!(
            secret.value,
            SecretValue::Http {
                base_url: Some(_),
                ..
            }
        );
        let scope = Scope::http(&call.method, &url, !base_url);
        let (decision, ask) = match evaluate(&secret, &operation) {
            Decision::Allow => ("auto", false),
            Decision::Deny(reason) => {
                return refuse(
                    self,
                    "policy",
                    agent_error(AgentErrorCode::PolicyDenied, reason),
                );
            }
            // Many servers take a method-override header on a POST as the
            // method it names, so such a request is never covered by a
            // grant for its plain method.
            Decision::Ask => (
                "approved",
                overrides_method(&call.headers)
                    || !self.granted(session, &call.handle, &scope, now),
            ),
        };
        if ask && self.approvals.len() >= MAX_PENDING {
            return refuse(self, "denied", too_many_waiting());
        }
        self.touch(now);
        // The URL as it will be sent; for a base_url handle, the agent's
        // path, since the base path is part of the hidden address.
        let detail = match &secret.value {
            SecretValue::Http {
                base_url: Some(_), ..
            } => format!("{} {}", call.method, call.url),
            _ => format!("{} {}", call.method, url.as_str()),
        };
        // What else the request sends: header names, not their values, and
        // the start of the body.
        let headers = call.headers.keys().cloned().collect();
        let body = call.body.as_deref().map(body_preview);
        let handle = call.handle.clone();
        let job = Prepared::Http(Box::new(HttpJob {
            secret,
            url,
            call,
            scrubber: self.scrubber(),
            audit: self.audit.clone(),
            started: now,
            decision,
        }));
        if !ask {
            return job;
        }
        let ask = Ask {
            tool: "http_request",
            scope: Some(scope),
            ask: vec![handle.clone()],
            handles: handle,
            summary,
            detail,
            cwd: None,
            env_vars: Vec::new(),
            headers,
            body,
            grantable: true,
            sent: None,
        };
        self.queue(ask, job, session, now)
    }

    fn prepare_exec(
        &mut self,
        call: ExecCall,
        session: Option<&SessionInfo>,
        now: Instant,
    ) -> Prepared {
        let handles = call.handles.join(",");
        let summary = match (call.argv.first(), self.log_scrubber()) {
            (Some(program), Some(scrubber)) => crate::audit::scrubbed(program, &scrubber),
            (Some(program), None) => program.clone(),
            (None, _) => String::new(),
        };
        let refuse = |daemon: &Self, decision, response| {
            daemon.refuse("exec", &handles, &summary, decision, response)
        };
        let bad = |message: &str| agent_error(AgentErrorCode::BadRequest, message);
        let Some(vault) = &self.vault else {
            return refuse(self, "locked", self.locked_error());
        };
        let Some(program) = call.argv.first().filter(|p| !p.is_empty()) else {
            return refuse(
                self,
                "invalid",
                bad("argv must start with the program to run"),
            );
        };
        if call.handles.is_empty() {
            return refuse(self, "invalid", bad("exec needs at least one env handle"));
        }
        // Only the form is checked here: touching the disk under the daemon
        // lock could hang every request on a stalled network mount. The
        // runner checks that the directory exists.
        if !call.cwd.is_absolute() {
            return refuse(self, "invalid", bad("cwd must be an absolute path"));
        }
        let timeout = call
            .timeout_secs
            .map_or(DEFAULT_EXEC_TIMEOUT, Duration::from_secs);
        if timeout.is_zero() || timeout > MAX_EXEC_TIMEOUT {
            return refuse(
                self,
                "invalid",
                bad("timeout_secs must be between 1 and 600"),
            );
        }
        // A `{file:x}` in an argument is replaced by the path of x's file, so
        // x has to be one of the handles this exec uses.
        for argument in call.argv.iter().skip(1) {
            if let Some(stray) = files::placeholders(argument)
                .into_iter()
                .find(|named| !call.handles.iter().any(|h| h == named))
            {
                let message = format!(
                    "the arguments name {{file:{stray}}}, but {stray} is not one of the handles"
                );
                return refuse(self, "invalid", bad(&message));
            }
        }
        let scope = Scope::Exec {
            argv: call.argv.clone(),
            cwd: call.cwd.clone(),
        };
        let mut env = Vec::new();
        let mut job_files: Vec<JobFile> = Vec::new();
        let mut set_by: BTreeMap<String, &str> = BTreeMap::new();
        let mut asks = Vec::new();
        let mut asked = false;
        for name in &call.handles {
            let Some(secret) = vault.get(name) else {
                return refuse(self, "invalid", unknown_handle(vault, name));
            };
            if let Some(message) = received_risky(vault, secret) {
                return refuse(
                    self,
                    "policy",
                    agent_error(AgentErrorCode::PolicyDenied, message),
                );
            }
            match evaluate(secret, &Operation::Exec { program }) {
                Decision::Allow => {}
                Decision::Ask => {
                    asked = true;
                    if !self.granted(session, name, &scope, now) {
                        asks.push(name.clone());
                    }
                }
                Decision::Deny(reason) => {
                    let message = format!("{name}: {reason}");
                    return refuse(
                        self,
                        "policy",
                        agent_error(AgentErrorCode::PolicyDenied, message),
                    );
                }
            }
            for (var, value) in secret.value.exec_vars(name) {
                let key = if cfg!(windows) {
                    var.to_ascii_uppercase()
                } else {
                    var.clone()
                };
                if let Some(other) = set_by.insert(key, name) {
                    let message = if other == name.as_str() {
                        format!("{name} is listed twice")
                    } else {
                        format!("{other} and {name} both set {var}")
                    };
                    return refuse(self, "invalid", bad(&message));
                }
                env.push((var, value));
            }
            if let Some((file_name, bytes)) = secret.value.file_parts() {
                let env_var = file_env_var(name);
                let key = if cfg!(windows) {
                    env_var.to_ascii_uppercase()
                } else {
                    env_var.clone()
                };
                if let Some(other) = set_by.insert(key, name) {
                    let message = if other == name.as_str() {
                        format!("{name} is listed twice")
                    } else {
                        format!("{other} and {name} both set {env_var}")
                    };
                    return refuse(self, "invalid", bad(&message));
                }
                job_files.push(JobFile {
                    handle: name.clone(),
                    file_name,
                    bytes,
                    env_var,
                });
            } else if matches!(secret.value, SecretValue::File { .. }) {
                let message = format!("{name} does not hold a readable file");
                return refuse(
                    self,
                    "invalid",
                    agent_error(AgentErrorCode::UpstreamError, message),
                );
            }
        }
        if !asks.is_empty() && self.approvals.len() >= MAX_PENDING {
            return refuse(self, "denied", too_many_waiting());
        }
        self.touch(now);
        let detail = serde_json::to_string(&call.argv).unwrap_or_default();
        let cwd = call.cwd.display().to_string();
        let env_names: Vec<String> = env
            .iter()
            .map(|(name, _)| name.clone())
            .chain(job_files.iter().map(|file| file.env_var.clone()))
            .collect();
        let job = Prepared::Exec(Box::new(ExecJob {
            handles: call.handles,
            argv: call.argv,
            cwd: call.cwd,
            timeout,
            env,
            files: job_files,
            scrubber: self.scrubber(),
            audit: self.audit.clone(),
            started: now,
            decision: if asked { "approved" } else { "auto" },
        }));
        if asks.is_empty() {
            return job;
        }
        let ask = Ask {
            tool: "exec",
            scope: Some(scope),
            ask: asks,
            handles,
            summary,
            detail,
            cwd: Some(cwd),
            env_vars: env_names,
            headers: Vec::new(),
            body: None,
            grantable: true,
            sent: None,
        };
        self.queue(ask, job, session, now)
    }

    fn prepare_db(
        &mut self,
        call: DbCall,
        session: Option<&SessionInfo>,
        now: Instant,
    ) -> Prepared {
        let scrubber = self.log_scrubber();
        let summary = crate::audit::db_summary(&call.query, scrubber.as_deref());
        let refuse = |daemon: &Self, decision, response| {
            daemon.refuse("db_query", &call.handle, &summary, decision, response)
        };
        let bad = |message: String| agent_error(AgentErrorCode::BadRequest, message);
        let denied = |message: String| agent_error(AgentErrorCode::PolicyDenied, message);
        let Some(vault) = &self.vault else {
            return refuse(self, "locked", self.locked_error());
        };
        let Some(secret) = vault.get(&call.handle).cloned() else {
            return refuse(self, "invalid", unknown_handle(vault, &call.handle));
        };
        let timeout = call
            .timeout_secs
            .map_or(DEFAULT_DB_TIMEOUT, Duration::from_secs);
        if timeout.is_zero() || timeout > MAX_DB_TIMEOUT {
            return refuse(
                self,
                "invalid",
                bad("timeout_secs must be between 1 and 300".into()),
            );
        }
        if call.query.trim().is_empty() {
            return refuse(self, "invalid", bad("the query is empty".into()));
        }
        let decision = evaluate(&secret, &Operation::DbQuery);
        if let Decision::Deny(reason) = decision {
            return refuse(self, "policy", denied(reason.to_string()));
        }
        // The read-only guards run before any approval, so the user is
        // never asked about a query that would be refused anyway.
        let read_only = secret.policy.read_only;
        match &secret.value {
            SecretValue::Postgres { .. } if read_only => {
                if let Some(reason) = pg_read_only_violation(&call.query) {
                    return refuse(self, "policy", denied(reason.into()));
                }
            }
            SecretValue::Redis { .. } => {
                let args = match split_command(&call.query) {
                    Ok(args) => args,
                    Err(message) => return refuse(self, "invalid", bad(message)),
                };
                match check_redis(&args, read_only) {
                    Ok(()) => {}
                    Err(refusal @ RedisRefusal::Never(_)) => {
                        return refuse(self, "invalid", bad(refusal.to_string()));
                    }
                    Err(refusal @ RedisRefusal::NotRead(_)) => {
                        return refuse(self, "policy", denied(refusal.to_string()));
                    }
                }
            }
            _ => {}
        }
        let ask = decision == Decision::Ask
            && !self.granted(session, &call.handle, &Scope::Tool("db_query"), now);
        if ask && self.approvals.len() >= MAX_PENDING {
            return refuse(self, "denied", too_many_waiting());
        }
        self.touch(now);
        let handle = call.handle.clone();
        let detail = call.query.clone();
        let job = Prepared::Db(Box::new(DbJob {
            secret,
            call,
            timeout,
            scrubber: self.scrubber(),
            audit: self.audit.clone(),
            started: now,
            decision: if decision == Decision::Ask {
                "approved"
            } else {
                "auto"
            },
            role_checks: self.role_checks.clone(),
            role_stamp: self.role_checks.stamp(),
        }));
        if !ask {
            return job;
        }
        let ask = Ask {
            tool: "db_query",
            scope: Some(Scope::Tool("db_query")),
            ask: vec![handle.clone()],
            handles: handle,
            summary,
            detail,
            cwd: None,
            env_vars: Vec::new(),
            headers: Vec::new(),
            body: None,
            grantable: true,
            sent: None,
        };
        self.queue(ask, job, session, now)
    }

    fn prepare_connect(
        &mut self,
        call: ConnectCall,
        session: Option<&SessionInfo>,
        now: Instant,
    ) -> Prepared {
        let ttl = call.ttl_secs.map_or(DEFAULT_TTL, Duration::from_secs);
        let summary = format!("lease for {}s", ttl.as_secs());
        let refuse = |daemon: &Self, decision, response| {
            daemon.refuse("db_connect", &call.handle, &summary, decision, response)
        };
        let Some(vault) = &self.vault else {
            return refuse(self, "locked", self.locked_error());
        };
        let Some(secret) = vault.get(&call.handle).cloned() else {
            return refuse(self, "invalid", unknown_handle(vault, &call.handle));
        };
        if ttl.is_zero() || ttl > MAX_TTL {
            let message = "ttl_secs must be between 1 and 3600";
            return refuse(
                self,
                "invalid",
                agent_error(AgentErrorCode::BadRequest, message),
            );
        }
        let decision = evaluate(&secret, &Operation::DbConnect);
        if let Decision::Deny(reason) = decision {
            return refuse(
                self,
                "policy",
                agent_error(AgentErrorCode::PolicyDenied, reason),
            );
        }
        let ask = decision == Decision::Ask
            && !self.granted(session, &call.handle, &Scope::Tool("db_connect"), now);
        if ask && self.approvals.len() >= MAX_PENDING {
            return refuse(self, "denied", too_many_waiting());
        }
        let Some(ticket) = self.leases.open(&call.handle) else {
            let message = format!(
                "{MAX_LEASES} leases are open already; let one expire, or ask the user to lock \
                 the vault"
            );
            return refuse(
                self,
                "denied",
                agent_error(AgentErrorCode::PolicyDenied, message),
            );
        };
        self.touch(now);
        let scrubber = self.scrubber();
        self.leases.set_scrubber(scrubber);
        let handle = call.handle.clone();
        let job = Prepared::Connect(Box::new(ConnectJob {
            secret,
            ttl,
            ticket,
            scrubber: self.leases.subscribe(),
            audit: self.audit.clone(),
            started: now,
            decision: if decision == Decision::Ask {
                "approved"
            } else {
                "auto"
            },
            role_checks: self.role_checks.clone(),
            role_stamp: self.role_checks.stamp(),
        }));
        if !ask {
            return job;
        }
        let ask = Ask {
            tool: "db_connect",
            scope: Some(Scope::Tool("db_connect")),
            ask: vec![handle.clone()],
            handles: handle,
            summary,
            detail: format!(
                "a connection URL that works for {}",
                humantime::format_duration(ttl)
            ),
            cwd: None,
            env_vars: Vec::new(),
            headers: Vec::new(),
            body: None,
            grantable: true,
            sent: None,
        };
        self.queue(ask, job, session, now)
    }

    fn prepare_run(
        &mut self,
        call: RunCall,
        session: Option<&SessionInfo>,
        now: Instant,
    ) -> Prepared {
        let handle = call.handle;
        let refuse = |daemon: &Self, summary: &str, decision, response| {
            daemon.refuse("run", &handle, summary, decision, response)
        };
        let Some(vault) = &self.vault else {
            return refuse(self, "", "locked", self.locked_error());
        };
        let Some(secret) = vault.get(&handle).cloned() else {
            return refuse(self, "", "invalid", unknown_handle(vault, &handle));
        };
        if let Some(message) = received_risky(vault, &secret) {
            return refuse(
                self,
                "",
                "policy",
                agent_error(AgentErrorCode::PolicyDenied, message),
            );
        }
        let program = secret
            .policy
            .run
            .as_ref()
            .and_then(|argv| argv.first())
            .map(|p| program_name(p))
            .unwrap_or_default();
        let decision = evaluate(&secret, &Operation::Run);
        if let Decision::Deny(reason) = decision {
            return refuse(
                self,
                &program,
                "policy",
                agent_error(AgentErrorCode::PolicyDenied, reason),
            );
        }
        let ask =
            decision == Decision::Ask && !self.granted(session, &handle, &Scope::Tool("run"), now);
        if ask && self.approvals.len() >= MAX_PENDING {
            return refuse(self, &program, "denied", too_many_waiting());
        }
        let Some(ticket) = self.runs.open(&handle) else {
            let message = format!(
                "{MAX_RUNS} programs are running through kv already; stop one, or ask the user \
                 to lock the vault"
            );
            return refuse(
                self,
                &program,
                "denied",
                agent_error(AgentErrorCode::PolicyDenied, message),
            );
        };
        self.touch(now);
        let scrubber = self.scrubber();
        self.runs.set_scrubber(scrubber);
        let env = match &secret.value {
            SecretValue::Env { vars } => vars
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            _ => Vec::new(),
        };
        let job_env_names: Vec<String> = env.iter().map(|(name, _)| name.clone()).collect();
        let job = Prepared::Run(Box::new(RunJob {
            handle: handle.clone(),
            argv: secret.policy.run.clone().unwrap_or_default(),
            env,
            ticket,
            scrubber: self.runs.subscribe(),
            audit: self.audit.clone(),
            started: now,
            decision: if decision == Decision::Ask {
                "approved"
            } else {
                "auto"
            },
        }));
        if !ask {
            return job;
        }
        let ask = Ask {
            tool: "run",
            scope: Some(Scope::Tool("run")),
            ask: vec![handle.clone()],
            handles: handle,
            summary: program.clone(),
            detail: format!("starts {program}"),
            cwd: None,
            env_vars: job_env_names,
            headers: Vec::new(),
            body: None,
            grantable: true,
            sent: None,
        };
        self.queue(ask, job, session, now)
    }

    fn granted(
        &self,
        session: Option<&SessionInfo>,
        handle: &str,
        scope: &Scope,
        now: Instant,
    ) -> bool {
        session.is_some_and(|session| {
            self.grants.iter().any(|g| {
                g.session == session.id && g.handle == handle && g.scope == *scope && g.until > now
            })
        })
    }

    /// Adds `job` to the requests waiting for approval.
    fn queue(
        &mut self,
        ask: Ask,
        job: Prepared,
        session: Option<&SessionInfo>,
        now: Instant,
    ) -> Prepared {
        self.next_approval += 1;
        let id = self.next_approval;
        let client = session.map(|s| printable(&s.client, 64));
        let notice = format!(
            "{} wants to use {} ({}). Open kv tui to answer.",
            client.as_deref().unwrap_or("An agent"),
            printable(&ask.ask.join(", "), 120),
            ask.tool
        );
        let (reply, verdict) = oneshot::channel();
        // Allowing for the session covers later requests the user never
        // sees, so it needs this one seen in full.
        let mut cut = false;
        let mut shown = |text: &str| {
            let (text, was_cut) = printable_cut(text, SHOWN_DETAIL);
            cut |= was_cut;
            text
        };
        let detail = shown(&ask.detail);
        let cwd = ask.cwd.map(|cwd| shown(&cwd));
        let headers = (!ask.headers.is_empty()).then(|| shown(&ask.headers.join(", ")));
        self.approvals.push(Pending {
            id,
            tool: ask.tool,
            ask: ask.ask,
            handles: ask.handles,
            summary: ask.summary,
            detail,
            cwd,
            env_vars: ask
                .env_vars
                .iter()
                .map(|name| envvars::shown(name))
                .collect(),
            headers,
            body: ask.body,
            client,
            session: session.map(|s| s.id.clone()),
            grantable: ask.grantable && !cut,
            scope: ask.scope,
            sent: ask.sent,
            notice: notice.clone(),
            queued: now,
            expires: now + self.settings.approval_wait,
            reply,
        });
        Prepared::Wait(Box::new(Waiting {
            id,
            verdict,
            then: job,
            wait: self.settings.approval_wait,
            notice,
        }))
    }

    /// Drops what was decided about a handle that was added, changed or
    /// removed: its grants, its role check, its leases, and the requests
    /// waiting on it, which hold its old value and policy and so may not
    /// run.
    fn handle_changed(&mut self, name: &str, now: Instant) {
        self.grants.retain(|g| g.handle != name);
        self.role_checks.forget(name);
        self.leases.end_handle(name);
        self.runs.end_handle(name);
        let (stale, kept) = std::mem::take(&mut self.approvals)
            .into_iter()
            .partition(|p: &Pending| p.handles.split(',').any(|h| h == name));
        self.approvals = kept;
        for pending in stale {
            self.record_unanswered(&pending, "withdrawn", "handle_changed", now);
            self.ended.insert(
                pending.id,
                agent_error(
                    AgentErrorCode::PolicyDenied,
                    format!("{name} changed while the request waited; send it again"),
                ),
            );
            while self.ended.len() > MAX_PENDING {
                self.ended.pop_first();
            }
        }
    }

    /// Why a request stopped waiting without a decision, if it was
    /// withdrawn; `None` means the vault locked.
    pub fn take_ended(&mut self, id: u64) -> Option<AgentResponse> {
        self.ended.remove(&id)
    }

    /// Ends the wait for a request nobody answered, and returns its reply.
    /// `None` if it was already decided or the vault locked.
    pub fn expire(&mut self, id: u64, now: Instant) -> Option<AgentResponse> {
        let index = self.approvals.iter().position(|p| p.id == id)?;
        let pending = self.approvals.remove(index);
        self.record_unanswered(&pending, "denied", "approval_timeout", now);
        self.notices
            .missed(pending.client.as_deref(), &pending.ask, now);
        Some(agent_error(
            AgentErrorCode::ApprovalTimeout,
            format!(
                "no one approved the request within {}s",
                self.settings.approval_wait.as_secs()
            ),
        ))
    }

    /// Takes back a request whose agent hung up before anyone answered, so
    /// it can no longer be approved. Returns whether it was still waiting.
    pub fn withdraw(&mut self, id: u64, now: Instant) -> bool {
        let Some(index) = self.approvals.iter().position(|p| p.id == id) else {
            return false;
        };
        let pending = self.approvals.remove(index);
        self.record_unanswered(&pending, "denied", "cancelled", now);
        true
    }

    fn decide(&mut self, id: u64, verdict: Verdict, now: Instant) -> Result<Vec<String>, Failure> {
        let index = self
            .approvals
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| {
                fail(
                    ControlErrorCode::Invalid,
                    "that request is no longer waiting for approval",
                )
            })?;
        let pending = self.approvals.remove(index);
        let mut warnings = Vec::new();
        let vault = self
            .vault
            .as_mut()
            .expect("deciding needs the vault unlocked");
        match verdict {
            Verdict::AllowOnce | Verdict::Deny => {}
            Verdict::AllowSession => {
                let session = pending.session.as_ref().filter(|_| pending.grantable);
                if let (Some(session), Some(scope)) = (session, &pending.scope) {
                    self.grants.retain(|g| g.until > now);
                    for handle in &pending.ask {
                        let ttl = vault
                            .get(handle)
                            .map_or(Duration::ZERO, |s| s.policy.grant_ttl);
                        self.grants.push(Grant {
                            session: session.clone(),
                            handle: handle.clone(),
                            scope: scope.clone(),
                            until: now + ttl,
                        });
                    }
                }
            }
            Verdict::DenyAlways => {
                let patch = PolicyPatch {
                    mode: Some(Mode::Deny),
                    ..PolicyPatch::default()
                };
                for handle in &pending.ask {
                    if vault.get(handle).is_some() {
                        warnings.extend(set_policy(vault, handle, &patch)?);
                    }
                }
            }
        }
        if matches!(verdict, Verdict::Deny | Verdict::DenyAlways) {
            self.record_unanswered(&pending, "denied", "approval_denied", now);
        } else if let Some(sent) = pending.sent.clone() {
            // The share has left by then, so a failed save is a warning.
            if let Err(e) = record_sent(vault, sent) {
                warnings.push(format!(
                    "the share went out, but kv could not record it: {e}"
                ));
            }
            self.audit.record_use(&Use {
                action: pending.tool,
                handle: &pending.handles,
                decision: "approved",
                summary: &pending.summary,
                outcome: "sealed",
                duration: now.saturating_duration_since(pending.queued),
            });
        }
        // The request may have given up already; then nothing is waiting.
        let _ = pending.reply.send(verdict);
        // The handles' policy changed, so what else waits on them may not
        // be approved under the old one.
        if verdict == Verdict::DenyAlways {
            for handle in &pending.ask {
                self.handle_changed(handle, now);
            }
        }
        Ok(warnings)
    }

    /// Audits a waiting request that ends without running.
    fn record_unanswered(&self, pending: &Pending, decision: &str, outcome: &str, now: Instant) {
        self.audit.record_use(&Use {
            action: pending.tool,
            handle: &pending.handles,
            decision,
            summary: &pending.summary,
            outcome,
            duration: now.saturating_duration_since(pending.queued),
        });
    }

    /// Records a request that never reached the broker and returns its reply.
    fn refuse(
        &self,
        action: &str,
        handle: &str,
        summary: &str,
        decision: &str,
        response: AgentResponse,
    ) -> Prepared {
        let outcome = match &response {
            AgentResponse::Error { code, .. } => code.as_str(),
            _ => "error",
        };
        self.audit.record_use(&Use {
            action,
            handle,
            decision,
            summary,
            outcome,
            duration: Duration::ZERO,
        });
        Prepared::Reply(response)
    }

    /// The scrubber for what goes into the audit log: `None` while locked,
    /// when there are no values to scrub.
    fn log_scrubber(&mut self) -> Option<Arc<Scrubber>> {
        self.vault.is_some().then(|| self.scrubber())
    }

    /// The scrubber for every unlocked secret. Only call while unlocked.
    fn scrubber(&mut self) -> Arc<Scrubber> {
        if let Some(scrubber) = &self.scrubber {
            return scrubber.clone();
        }
        let values: Vec<(String, Zeroizing<String>)> = self
            .vault
            .iter()
            .flat_map(|vault| vault.secrets())
            .flat_map(|secret| {
                secret
                    .sensitive_values()
                    .into_iter()
                    .map(|value| (secret.name.clone(), value))
            })
            .collect();
        let scrubber = Arc::new(Scrubber::new(
            values
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        ));
        self.scrubber = Some(scrubber.clone());
        scrubber
    }

    pub fn handle_control(
        &mut self,
        request: ControlRequest,
        now: Instant,
    ) -> (ControlResponse, After) {
        // Asked for every second by kv tray, also while locked: not a
        // request that keeps a locked daemon running, and not audited.
        if let ControlCommand::NotifyingStatus = request.command {
            return (
                ControlResponse::Notices {
                    status: self.status(now),
                    notices: self.notices.take_outbox(now),
                },
                After::Continue,
            );
        }
        let was_locked = self.vault.is_none();
        let handled = self.handle_control_command(request, now);
        if was_locked && self.vault.is_some() {
            self.notices.unlocked();
        }
        handled
    }

    fn handle_control_command(
        &mut self,
        request: ControlRequest,
        now: Instant,
    ) -> (ControlResponse, After) {
        self.last_request = now;
        let ControlRequest {
            passphrase,
            device,
            token,
            command,
        } = request;
        let device = device.as_ref();
        // Polled by `kv tui` several times a second: not use of the vault,
        // not audited, and it leaves the cached scrubber alone.
        if let ControlCommand::Overview = command {
            return (self.overview(token.as_ref(), now), After::Continue);
        }
        if let ControlCommand::NotifyingOverview = command {
            let response = self.overview(token.as_ref(), now);
            if matches!(response, ControlResponse::Overview { .. }) {
                self.notifier_seen = Some(now);
            }
            return (response, After::Continue);
        }
        self.scrubber = None;
        let (action, mut handle) = describe(&command);
        let mut after = After::Continue;
        let done = |warnings| ControlResponse::Done { warnings };
        let result = match command {
            ControlCommand::Lock => {
                self.lock_vault();
                Ok(done(Vec::new()))
            }
            ControlCommand::Stop => {
                self.lock_vault();
                after = After::Stop;
                Ok(done(Vec::new()))
            }
            ControlCommand::Init { insecure_fast_kdf } => self
                .init(passphrase.as_ref(), insecure_fast_kdf, now)
                .map(done),
            ControlCommand::OpenSession => self
                .authenticate(passphrase.as_ref(), device, None, now)
                .map(drop)
                .map(|()| self.open_session()),
            ControlCommand::Decide { id, verdict } => self
                .authenticate(passphrase.as_ref(), device, token.as_ref(), now)
                .map(drop)
                .and_then(|()| self.decide(id, verdict, now))
                .map(done),
            // Neither a session token nor a device is enough to change the
            // passphrase or set up a device, and a new passphrase ends every
            // session and drops every device.
            command @ ControlCommand::ChangePassphrase { .. } => self
                .authenticate(passphrase.as_ref(), None, None, now)
                .and_then(|vault| {
                    let devices = vault.devices();
                    run_authenticated(vault, command)?;
                    Ok(devices
                        .iter()
                        .map(|slot| {
                            format!(
                                "{} unlock is off: a new passphrase drops it. Run `kv biometric \
                                 enable` to turn it on again",
                                slot.kind.label()
                            )
                        })
                        .collect())
                })
                .map(|warnings| {
                    self.sessions.clear();
                    done(warnings)
                }),
            command @ ControlCommand::EnrollDevice { .. } => self
                .authenticate(passphrase.as_ref(), None, None, now)
                .and_then(|vault| run_authenticated(vault, command))
                .map(done),
            ControlCommand::RevealShare { handle: name } => self
                .authenticate(passphrase.as_ref(), device, token.as_ref(), now)
                .and_then(|vault| reveal_share(vault, &name))
                .map(|fields| ControlResponse::Revealed {
                    handle: name.clone(),
                    fields,
                }),
            ControlCommand::RevealHandle { handle: name } => self
                .confirm(passphrase.as_ref(), device, token.as_ref(), now)
                .and_then(|vault| reveal_handle(vault, &name))
                .map(|fields| ControlResponse::Revealed {
                    handle: name.clone(),
                    fields,
                }),
            ControlCommand::ExportFile { handle: name } => self
                .authenticate(passphrase.as_ref(), device, token.as_ref(), now)
                .and_then(|vault| export_file(vault, &name)),
            ControlCommand::ForgetShare { id } => self
                .authenticate(passphrase.as_ref(), device, token.as_ref(), now)
                .and_then(|vault| forget_share(vault, &id))
                .map(done),
            ControlCommand::RequestShare(call) => self
                .authenticate(passphrase.as_ref(), device, token.as_ref(), now)
                .map(drop)
                .and_then(|()| match self.request_share(call, now) {
                    AgentResponse::ShareRequested {
                        code,
                        safety_code,
                        expires_in_secs,
                    } => Ok(ControlResponse::ShareRequested {
                        code,
                        safety_code,
                        expires_in_secs,
                    }),
                    other => Err(control_failure(other)),
                }),
            ControlCommand::SendShare(call) => self
                .authenticate(passphrase.as_ref(), device, token.as_ref(), now)
                .map(drop)
                .and_then(|()| self.send_share_by_hand(&call)),
            ControlCommand::ReceiveShare(call) => self
                .authenticate(passphrase.as_ref(), device, token.as_ref(), now)
                .map(drop)
                .and_then(|()| match self.receive_share(call, now) {
                    AgentResponse::ShareReceived {
                        handle: saved,
                        from,
                        note,
                        safety_code,
                    } => {
                        handle = Some(saved.name.clone());
                        Ok(ControlResponse::ShareReceived {
                            handle: saved,
                            from,
                            note,
                            safety_code,
                        })
                    }
                    other => Err(control_failure(other)),
                }),
            ControlCommand::DismissRequest { id } => self
                .authenticate(passphrase.as_ref(), device, token.as_ref(), now)
                .map(drop)
                .and_then(|()| self.dismiss_request(id))
                .map(|name| {
                    handle = Some(name);
                    done(Vec::new())
                }),
            command => {
                // Adding a handle someone asked for answers the request.
                let added = match &command {
                    ControlCommand::Add { secret, .. } => Some(secret.name.clone()),
                    _ => None,
                };
                self.authenticate(passphrase.as_ref(), device, token.as_ref(), now)
                    .and_then(|vault| run_authenticated(vault, command))
                    .map(|warnings| {
                        if let Some(name) = added {
                            self.handle_requests.retain(|r| r.request.name != name);
                        }
                        if let Some(name) = &handle {
                            self.handle_changed(name, now);
                        }
                        // Open leases and runs scrub with the secrets as they are now.
                        if self.leases.count() > 0 || self.runs.count() > 0 {
                            let scrubber = self.scrubber();
                            self.leases.set_scrubber(scrubber.clone());
                            self.runs.set_scrubber(scrubber);
                        }
                        done(warnings)
                    })
            }
        };
        let response = result.unwrap_or_else(|failure| ControlResponse::Error {
            code: failure.code,
            message: failure.message,
        });
        let outcome = match &response {
            ControlResponse::Error { .. } => "error",
            _ => "done",
        };
        self.audit
            .record("control", action, handle.as_deref(), outcome);
        (response, after)
    }

    /// Runs the idle lock and decides whether the daemon should exit. `wall`
    /// is the current wall-clock time, so time spent asleep counts as idle.
    pub fn tick(&mut self, now: Instant, wall: SystemTime) -> After {
        if self.vault.is_some() && self.idle_for(now, wall) >= self.settings.idle_lock {
            self.lock_vault();
            self.audit.record("daemon", "idle_lock", None, "locked");
        }
        if self.vault.is_none()
            && now.duration_since(self.last_request) >= self.settings.locked_exit
        {
            return After::Stop;
        }
        After::Continue
    }

    /// Forgets the vault key, the scrubber, every session and every grant,
    /// ends every lease, and answers every waiting request with
    /// `vault_locked`.
    fn lock_vault(&mut self) {
        self.vault = None;
        self.scrubber = None;
        self.sessions.clear();
        self.notifier_seen = None;
        self.grants.clear();
        self.role_checks.clear();
        self.leases.end_all();
        self.runs.end_all();
        let now = Instant::now();
        for pending in std::mem::take(&mut self.approvals) {
            self.record_unanswered(&pending, "locked", "vault_locked", now);
        }
    }

    fn open_session(&mut self) -> ControlResponse {
        let mut bytes = Zeroizing::new([0u8; 32]);
        fill_random(bytes.as_mut());
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let token = SecretText::new(hex);
        if self.sessions.len() == MAX_SESSIONS {
            self.sessions.remove(0);
        }
        self.sessions.push(token.clone());
        ControlResponse::Session { token }
    }

    fn session_is_open(&self, token: &SecretText) -> bool {
        self.vault.is_some()
            && self
                .sessions
                .iter()
                .any(|open| constant_time_eq(open.expose(), token.expose()))
    }

    fn overview(&self, token: Option<&SecretText>, now: Instant) -> ControlResponse {
        let Some(vault) = self
            .vault
            .as_ref()
            .filter(|_| token.is_some_and(|t| self.session_is_open(t)))
        else {
            return session_ended();
        };
        let approvals = self
            .approvals
            .iter()
            .map(|p| Approval {
                id: p.id,
                client: p.client.clone(),
                tool: p.tool.into(),
                handles: p.ask.clone(),
                detail: p.detail.clone(),
                cwd: p.cwd.clone(),
                env_vars: p.env_vars.clone(),
                headers: p.headers.clone(),
                body: p.body.clone(),
                can_grant: p.session.is_some() && p.grantable,
                session_scope: p
                    .scope
                    .as_ref()
                    .filter(|_| p.session.is_some() && p.grantable)
                    .map(|scope| printable(&scope.describe(), SHOWN_DETAIL)),
                expires_in_secs: p.expires.saturating_duration_since(now).as_secs(),
            })
            .collect();
        ControlResponse::Overview {
            overview: Overview {
                status: self.status(now),
                handles: vault.secrets().iter().map(Secret::info).collect(),
                approvals,
                handle_requests: self.handle_requests.clone(),
                role_warnings: self.role_checks.warnings(),
                shares: vault.shares().view(unix_now(), |name| {
                    vault.get(name).map(|s| share::value_digest(&s.value))
                }),
            },
        }
    }

    fn touch(&mut self, now: Instant) {
        self.last_used = now;
        self.last_used_wall = SystemTime::now();
    }

    /// The longer of the awake time and the wall-clock time since last use.
    /// A wall clock set backwards counts as zero, leaving the awake time.
    fn idle_for(&self, now: Instant, wall: SystemTime) -> Duration {
        let awake = now.duration_since(self.last_used);
        let elapsed = wall.duration_since(self.last_used_wall).unwrap_or_default();
        awake.max(elapsed)
    }

    fn status(&self, now: Instant) -> Status {
        Status {
            vault_exists: self.vault.is_some() || self.vault_path.exists(),
            locked: self.vault.is_none(),
            handle_count: self.vault.as_ref().map(|v| v.secrets().len()),
            locks_in_secs: self.vault.as_ref().map(|_| {
                self.settings
                    .idle_lock
                    .saturating_sub(self.idle_for(now, SystemTime::now()))
                    .as_secs()
            }),
            pending_approvals: self.approvals.len(),
            devices: match &self.vault {
                Some(vault) => vault.devices(),
                None => device_slots(&self.vault_path).unwrap_or_default(),
            }
            .into_iter()
            .map(|slot| slot.kind)
            .collect(),
        }
    }

    fn locked_error(&self) -> AgentResponse {
        if self.vault_path.exists() {
            AgentResponse::Error {
                code: AgentErrorCode::VaultLocked,
                message: "the vault is locked; ask the user to run `kv unlock`".into(),
            }
        } else {
            AgentResponse::Error {
                code: AgentErrorCode::NoVault,
                message: "there is no vault yet; ask the user to run `kv init`".into(),
            }
        }
    }

    fn init(
        &mut self,
        passphrase: Option<&SecretText>,
        insecure_fast_kdf: bool,
        now: Instant,
    ) -> Result<Vec<String>, Failure> {
        let passphrase = passphrase.ok_or_else(|| {
            fail(
                ControlErrorCode::PassphraseRequired,
                "init needs the new passphrase",
            )
        })?;
        let kdf = if insecure_fast_kdf {
            TEST_KDF
        } else {
            KdfParams::RECOMMENDED
        };
        match Vault::create(&self.vault_path, passphrase.expose(), kdf) {
            Ok(vault) => {
                self.vault = Some(vault);
                self.touch(now);
                Ok(Vec::new())
            }
            Err(VaultError::AlreadyExists(_)) => Err(fail(
                ControlErrorCode::VaultExists,
                "a vault already exists",
            )),
            Err(VaultError::WeakPassphrase) => Err(fail(
                ControlErrorCode::Invalid,
                "the passphrase must be at least 8 characters",
            )),
            Err(e) => Err(internal(e)),
        }
    }

    /// Checks the passphrase or a device key, unlocking the vault if it is
    /// locked, or else a session token, and returns the unlocked vault.
    /// Wrong passphrases and device keys count toward the backoff; a token is
    /// too long to guess.
    fn authenticate(
        &mut self,
        passphrase: Option<&SecretText>,
        device: Option<&DeviceCredential>,
        token: Option<&SecretText>,
        now: Instant,
    ) -> Result<&mut Vault, Failure> {
        if let (None, Some(token)) = (passphrase, token) {
            if !self.session_is_open(token) {
                return Err(fail(ControlErrorCode::SessionEnded, SESSION_ENDED));
            }
            self.touch(now);
            return Ok(self
                .vault
                .as_mut()
                .expect("a session needs the vault unlocked"));
        }
        if passphrase.is_none() && device.is_none() {
            return Err(fail(
                ControlErrorCode::PassphraseRequired,
                "this command needs the vault passphrase",
            ));
        }
        if let Err(wait) = self.throttle.check(now) {
            return Err(fail(
                ControlErrorCode::TooManyAttempts,
                format!(
                    "too many wrong passphrases; try again in {}s",
                    wait.as_secs().max(1)
                ),
            ));
        }
        let result = match (passphrase, device) {
            (Some(passphrase), _) => match &self.vault {
                Some(vault) => vault.verify_passphrase(passphrase.expose()),
                None => Vault::unlock(&self.vault_path, passphrase.expose())
                    .map(|vault| self.vault = Some(vault)),
            },
            (None, Some(device)) => match device_key(&device.key) {
                None => Err(VaultError::DeviceKeyRejected),
                Some(key) => match &self.vault {
                    Some(vault) => vault.verify_device(&device.id, &key),
                    None => Vault::unlock_with_device(&self.vault_path, &device.id, &key)
                        .map(|vault| self.vault = Some(vault)),
                },
            },
            (None, None) => unreachable!("checked above"),
        };
        match result {
            Ok(()) => {
                self.throttle.record_success();
                self.touch(now);
                Ok(self
                    .vault
                    .as_mut()
                    .expect("authenticated vault is unlocked"))
            }
            Err(VaultError::WrongPassphrase) => {
                self.throttle.record_failure(now);
                Err(fail(ControlErrorCode::WrongPassphrase, "wrong passphrase"))
            }
            Err(VaultError::DeviceKeyRejected) => {
                self.throttle.record_failure(now);
                Err(fail(
                    ControlErrorCode::WrongDeviceKey,
                    VaultError::DeviceKeyRejected.to_string(),
                ))
            }
            Err(VaultError::NotFound(_)) => Err(fail(
                ControlErrorCode::NoVault,
                "there is no vault yet; run `kv init`",
            )),
            Err(e) => Err(internal(e)),
        }
    }

    /// Checks that the user is here now: an open session, and with it the
    /// passphrase or a device key, whatever the session already allows.
    /// Wrong ones count toward the backoff, as for unlocking.
    fn confirm(
        &mut self,
        passphrase: Option<&SecretText>,
        device: Option<&DeviceCredential>,
        token: Option<&SecretText>,
        now: Instant,
    ) -> Result<&mut Vault, Failure> {
        if !token.is_some_and(|token| self.session_is_open(token)) {
            return Err(fail(ControlErrorCode::SessionEnded, SESSION_ENDED));
        }
        if passphrase.is_none() && device.is_none() {
            return Err(fail(
                ControlErrorCode::PassphraseRequired,
                "showing a value needs the passphrase, or Touch ID or Windows Hello, each time",
            ));
        }
        // The session is open, so the vault is unlocked: this only checks.
        self.authenticate(passphrase, device, None, now)
    }
}

fn run_authenticated(vault: &mut Vault, command: ControlCommand) -> Result<Vec<String>, Failure> {
    match command {
        ControlCommand::Add { secret, replace } => add(vault, secret, replace),
        ControlCommand::Remove { name } => remove(vault, &name),
        ControlCommand::SetPolicy { name, patch } => set_policy(vault, &name, &patch),
        ControlCommand::Update {
            name,
            description,
            value,
        } => update(vault, &name, description, value),
        ControlCommand::EditVars {
            name,
            description,
            set,
            remove,
        } => edit_vars(vault, &name, description, set, &remove),
        ControlCommand::ChangePassphrase { new_passphrase } => {
            match vault.change_passphrase(new_passphrase.expose(), KdfParams::RECOMMENDED) {
                Ok(()) => Ok(Vec::new()),
                Err(VaultError::WeakPassphrase) => Err(fail(
                    ControlErrorCode::Invalid,
                    "the passphrase must be at least 8 characters",
                )),
                Err(e) => Err(internal(e)),
            }
        }
        ControlCommand::EnrollDevice {
            kind,
            id,
            data,
            key,
        } => enroll_device(vault, kind, id, &data, &key),
        ControlCommand::RemoveDevice { kind } => match vault.remove_device(kind) {
            Ok(Some(_)) => Ok(Vec::new()),
            Ok(None) => Err(fail(
                ControlErrorCode::Invalid,
                format!("{} is not set up for this vault", kind.label()),
            )),
            Err(e) => Err(internal(e)),
        },
        ControlCommand::Unlock
        | ControlCommand::Init { .. }
        | ControlCommand::Lock
        | ControlCommand::Stop
        | ControlCommand::OpenSession
        | ControlCommand::Overview
        | ControlCommand::NotifyingOverview
        | ControlCommand::NotifyingStatus
        | ControlCommand::Decide { .. }
        | ControlCommand::DismissRequest { .. }
        | ControlCommand::RevealShare { .. }
        | ControlCommand::RevealHandle { .. }
        | ControlCommand::ExportFile { .. }
        | ControlCommand::ForgetShare { .. }
        | ControlCommand::RequestShare(_)
        | ControlCommand::SendShare(_)
        | ControlCommand::ReceiveShare(_) => Ok(Vec::new()),
    }
}

fn add(vault: &mut Vault, mut secret: Secret, replace: bool) -> Result<Vec<String>, Failure> {
    // The user typed or pasted it, even over a handle a share delivered.
    secret.from_share = Some(false);
    check_scrub_budget(vault, &secret)?;
    validate_value(&secret.value)?;
    validate_secret(&secret)?;
    let previous = vault.get(&secret.name).cloned();
    if previous.is_some() && !replace {
        return Err(fail(
            ControlErrorCode::HandleExists,
            format!(
                "{} already exists; use --replace to overwrite it",
                secret.name
            ),
        ));
    }
    let warnings = warnings_for(&secret);
    let name = secret.name.clone();
    vault
        .upsert(secret)
        .map_err(|e| fail(ControlErrorCode::Invalid, e.to_string()))?;
    save_or_restore(vault, &name, previous)?;
    Ok(warnings)
}

fn remove(vault: &mut Vault, name: &str) -> Result<Vec<String>, Failure> {
    let previous = vault.get(name).cloned().ok_or_else(|| unknown(name))?;
    vault.remove(name);
    save_or_restore(vault, name, Some(previous))?;
    Ok(Vec::new())
}

fn set_policy(vault: &mut Vault, name: &str, patch: &PolicyPatch) -> Result<Vec<String>, Failure> {
    let previous = vault.get(name).cloned().ok_or_else(|| unknown(name))?;
    let mut updated = previous.clone();
    patch.apply(&mut updated.policy);
    validate_secret(&updated)?;
    let warnings = warnings_for(&updated);
    vault
        .upsert(updated)
        .map_err(|e| fail(ControlErrorCode::Invalid, e.to_string()))?;
    save_or_restore(vault, name, Some(previous))?;
    Ok(warnings)
}

fn update(
    vault: &mut Vault,
    name: &str,
    description: Option<String>,
    value: Option<SecretValue>,
) -> Result<Vec<String>, Failure> {
    let previous = vault.get(name).cloned().ok_or_else(|| unknown(name))?;
    let mut updated = previous.clone();
    if let Some(description) = description {
        updated.description = description;
    }
    if let Some(mut value) = value {
        let kind = previous.value.kind();
        if value.kind() != kind {
            return Err(fail(
                ControlErrorCode::Invalid,
                format!(
                    "{name} holds a value of kind {}; remove it and add it again to change its kind",
                    kind_name(kind)
                ),
            ));
        }
        if let (
            SecretValue::Http { base_url, .. },
            SecretValue::Http {
                base_url: Some(old),
                ..
            },
        ) = (&mut value, &previous.value)
            && base_url.is_none()
        {
            *base_url = Some(old.clone());
        }
        // A login's edit may change one half: a blank one keeps its value.
        if let (
            SecretValue::Login { username, password },
            SecretValue::Login {
                username: old_username,
                password: old_password,
            },
        ) = (&mut value, &previous.value)
        {
            if username.expose().is_empty() {
                *username = old_username.clone();
            }
            if password.expose().is_empty() {
                *password = old_password.clone();
            }
        }
        validate_value(&value)?;
        updated.value = value;
    }
    validate_secret(&updated)?;
    check_scrub_budget(vault, &updated)?;
    let warnings = warnings_for(&updated);
    vault
        .upsert(updated)
        .map_err(|e| fail(ControlErrorCode::Invalid, e.to_string()))?;
    save_or_restore(vault, name, Some(previous))?;
    Ok(warnings)
}

/// Sets and takes out some of an `env` handle's variables and keeps the
/// rest, so a handle can be repaired without typing every value again,
/// even one whose values kv will not show.
fn edit_vars(
    vault: &mut Vault,
    name: &str,
    description: Option<String>,
    set: BTreeMap<String, SecretText>,
    remove: &[String],
) -> Result<Vec<String>, Failure> {
    let invalid = |message: String| Err(fail(ControlErrorCode::Invalid, message));
    let previous = vault.get(name).cloned().ok_or_else(|| unknown(name))?;
    let SecretValue::Env { vars } = &previous.value else {
        return invalid(format!(
            "{name} is not an env handle, so it has no variables"
        ));
    };
    if set.is_empty() && remove.is_empty() && description.is_none() {
        return invalid("nothing changed".into());
    }
    let mut vars = vars.clone();
    for var in remove {
        if vars.remove(var).is_none() {
            return invalid(format!("{name} has no variable {}", envvars::shown(var)));
        }
    }
    vars.extend(set);
    if vars.is_empty() {
        return invalid(format!(
            "{name} would have no variables left; remove the handle instead"
        ));
    }
    let mut updated = previous.clone();
    if let Some(description) = description {
        updated.description = description;
    }
    updated.value = SecretValue::Env { vars };
    validate_value(&updated.value)?;
    validate_secret(&updated)?;
    check_scrub_budget(vault, &updated)?;
    let warnings = warnings_for(&updated);
    vault
        .upsert(updated)
        .map_err(|e| fail(ControlErrorCode::Invalid, e.to_string()))?;
    save_or_restore(vault, name, Some(previous))?;
    Ok(warnings)
}

fn kind_name(kind: SecretKind) -> &'static str {
    match kind {
        SecretKind::Http => "http",
        SecretKind::Postgres => "postgres",
        SecretKind::Redis => "redis",
        SecretKind::Env => "env",
        SecretKind::File => "file",
        SecretKind::Login => "login",
    }
}

/// Saves, or puts `name` back the way it was if the save fails, so memory
/// never holds changes that are not on disk.
fn save_or_restore(vault: &mut Vault, name: &str, previous: Option<Secret>) -> Result<(), Failure> {
    let Err(error) = vault.save() else {
        return Ok(());
    };
    match previous {
        Some(secret) => {
            let _ = vault.upsert(secret);
        }
        None => {
            vault.remove(name);
        }
    }
    Err(internal(format!("could not save the vault: {error}")))
}

fn unknown(name: &str) -> Failure {
    fail(
        ControlErrorCode::UnknownHandle,
        format!("there is no handle named {name}"),
    )
}

/// Why a program may not start with `secret`, if it may not: kv saved it
/// from a share, and it sets variables kv refuses in a share now. Covers
/// handles received before kv refused them. Only taking the variables out
/// lifts it; forgetting the share's record does not, nor does an edit that
/// keeps them. A handle the user adds themselves is only warned about.
fn received_risky(vault: &Vault, secret: &Secret) -> Option<String> {
    let risky = risky_vars(&secret.value);
    let from_share = secret
        .from_share
        .unwrap_or_else(|| vault.shares().names_received(&secret.name));
    if risky.is_empty() || !from_share {
        return None;
    }
    Some(format!(
        "{} came from a share and sets {}, which change how a program runs or where it \
         connects, so kv does not start programs with it; ask the user to remove those \
         variables from it in kv's window, or to add the handle again as their own",
        secret.name,
        envvars::list(&risky)
    ))
}

/// What `secret`'s values cost the output scrubber.
fn scrub_cost(secret: &Secret) -> usize {
    secret
        .sensitive_values()
        .iter()
        .map(|value| scrub::cost(value))
        .sum()
}

/// Refuses `secret` if saving it would take the vault's values past what
/// the output scrubber takes. A change that lowers the total always goes
/// through, so a vault already over it can still be brought under.
fn check_scrub_budget(vault: &Vault, secret: &Secret) -> Result<(), Failure> {
    let others: usize = vault
        .secrets()
        .iter()
        .filter(|s| s.name != secret.name)
        .map(scrub_cost)
        .sum();
    let before = others + vault.get(&secret.name).map_or(0, scrub_cost);
    let after = others + scrub_cost(secret);
    if after > MAX_TOTAL_COST && after > before {
        return Err(fail(
            ControlErrorCode::Invalid,
            "the vault's secret values would add up to more than kv's output scrubber takes \
             (about 256 KiB of ordinary tokens, less of ones full of punctuation); remove \
             handles you no longer need",
        ));
    }
    Ok(())
}

/// Why a value is refused for its length. kv's output scrubber keeps every
/// prefix of every value, so a long one costs memory with the square of its
/// length.
const TOO_LONG: &str = "a value is longer than 4096 bytes, which kv does not take";

/// The variables of an `env` value that change how a program runs or where
/// it connects; none for other kinds.
fn risky_vars(value: &SecretValue) -> Vec<&str> {
    match value {
        SecretValue::Env { vars } => envvars::risky(vars.keys()),
        _ => Vec::new(),
    }
}

fn validate_value(value: &SecretValue) -> Result<(), Failure> {
    let invalid = |message: &str| Err(fail(ControlErrorCode::Invalid, message));
    match value {
        SecretValue::Http {
            token,
            placement,
            base_url,
        } => {
            if token.expose().is_empty() {
                return invalid("the token is empty");
            }
            if token.expose().len() > MAX_VALUE_LEN {
                return invalid(TOO_LONG);
            }
            if base_url
                .as_ref()
                .is_some_and(|base| base.len() > MAX_VALUE_LEN)
            {
                return invalid("the base URL is longer than 4096 bytes");
            }
            if let Some(base) = base_url {
                let Ok(parsed) = url::Url::parse(base) else {
                    return invalid("the base URL is not a valid URL");
                };
                if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                    return invalid("the base URL must start with https:// or http://");
                }
                if !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                {
                    return invalid(
                        "the base URL cannot contain credentials, a query or a fragment",
                    );
                }
            }
            match placement {
                AuthPlacement::Header { name, template } => {
                    if name.is_empty() {
                        return invalid("the header name is empty");
                    }
                    if !template.contains("{}") {
                        return invalid("the header template must contain {} where the token goes");
                    }
                }
                AuthPlacement::Query { param } => {
                    if param.is_empty() {
                        return invalid("the query parameter name is empty");
                    }
                }
            }
        }
        SecretValue::Postgres { url } | SecretValue::Redis { url }
            if url.expose().len() > MAX_VALUE_LEN =>
        {
            return invalid(TOO_LONG);
        }
        SecretValue::Postgres { url } => {
            let scheme = url::Url::parse(url.expose()).map(|u| u.scheme().to_owned());
            if !matches!(scheme.as_deref(), Ok("postgres" | "postgresql")) {
                return invalid("a postgres handle needs a postgres:// or postgresql:// URL");
            }
        }
        SecretValue::Redis { url } => {
            let scheme = url::Url::parse(url.expose()).map(|u| u.scheme().to_owned());
            if !matches!(scheme.as_deref(), Ok("redis" | "rediss")) {
                return invalid("a redis handle needs a redis:// or rediss:// URL");
            }
        }
        SecretValue::File { .. } => {
            if let Err(why) = value.verify_file() {
                return invalid(&why.to_string());
            }
        }
        SecretValue::Login { username, password } => {
            let (username, password) = (username.expose(), password.expose());
            if username.is_empty() {
                return invalid("the username is empty");
            }
            if password.is_empty() {
                return invalid("the password is empty");
            }
            if username.len() > MAX_VALUE_LEN || password.len() > MAX_VALUE_LEN {
                return invalid(TOO_LONG);
            }
            // HTTP Basic auth ends the username at its first colon.
            if username.contains(':') {
                return invalid("a username cannot contain a colon");
            }
            if username
                .chars()
                .chain(password.chars())
                .any(char::is_control)
            {
                return invalid("a username or password cannot contain line breaks or tabs");
            }
        }
        SecretValue::Env { vars } => {
            if vars.len() > MAX_ENV_VARS {
                return invalid("an env handle holds at most 256 variables");
            }
            if let Some(problem) = vars.keys().find_map(|k| envvars::name_problem(k)) {
                return invalid(&problem);
            }
            if let Some((name, _)) = vars.iter().find(|(_, v)| v.expose().len() > MAX_VALUE_LEN) {
                return invalid(&format!(
                    "the value of {} is longer than 4096 bytes, which kv does not take",
                    envvars::shown(name)
                ));
            }
            let total: usize = vars.values().map(|v| v.expose().len()).sum();
            if total > MAX_VALUES_LEN {
                return invalid("an env handle holds at most 8 KiB of values");
            }
        }
    }
    Ok(())
}

/// Checks what `validate_value` cannot see alone: a `run` command needs an
/// env handle and a valid argv, and only a handle with one may have no
/// variables.
fn validate_secret(secret: &Secret) -> Result<(), Failure> {
    let invalid = |message: String| Err(fail(ControlErrorCode::Invalid, message));
    if let Some(argv) = &secret.policy.run {
        if secret.kind() != SecretKind::Env {
            return invalid("only env handles can have a run command".into());
        }
        if let Err(why) = validate_run(argv) {
            return invalid(why);
        }
    }
    if let SecretValue::Env { vars } = &secret.value
        && vars.is_empty()
        && secret.policy.run.is_none()
    {
        return invalid("an env handle needs at least one variable, or a run command".into());
    }
    Ok(())
}

fn warnings_for(secret: &Secret) -> Vec<String> {
    let name = &secret.name;
    let mut warnings = Vec::new();
    let short = |value: &SecretText| value.expose().chars().count() < MIN_SECRET_LEN;
    let mut short_values: Vec<String> = Vec::new();
    match &secret.value {
        SecretValue::Http { token, .. } if short(token) => short_values.push(name.clone()),
        SecretValue::Login { password, .. } if short(password) => {
            short_values.push(format!("{name}'s password"))
        }
        SecretValue::Postgres { url } | SecretValue::Redis { url } if short(url) => {
            short_values.push(name.clone())
        }
        SecretValue::Env { vars } => short_values.extend(
            vars.iter()
                .filter(|(_, v)| short(v))
                .map(|(k, _)| k.clone()),
        ),
        _ => {}
    }
    let risky = risky_vars(&secret.value);
    if !risky.is_empty() && secret.from_share == Some(true) {
        warnings.push(format!(
            "{name} came from a share and sets {}, which change how a program runs or where it \
             connects, so kv will not start programs with it until you take them out, or add \
             it again as your own",
            envvars::list(&risky)
        ));
    } else if !risky.is_empty() {
        warnings.push(format!(
            "{name} sets {}, which change how a program runs or where it connects; every program \
             kv starts with {name} gets them, and kv will not send or take them in a share",
            envvars::list(&risky)
        ));
    }
    for value_name in short_values {
        warnings.push(format!(
            "the value of {value_name} is shorter than {MIN_SECRET_LEN} characters, so kv cannot scrub it from output"
        ));
    }
    match &secret.value {
        SecretValue::Http {
            base_url: Some(base),
            ..
        } if base.starts_with("http:") && !secret.policy.allow_plain_http => {
            warnings.push(format!(
                "{name} has a plain http:// base URL, so every request with it is denied until you run `kv policy {name} --allow-plain-http true`"
            ));
        }
        SecretValue::Http { base_url: None, .. } if secret.policy.allowed_hosts.is_empty() => {
            warnings.push(format!(
                "{name} has no allowed hosts, so every request with it is denied; add one with `kv policy {name} --host <host>`"
            ));
        }
        // A server's secrets are meant for its run command alone; suggesting
        // `--cmd` would let `exec` give them to other programs too.
        SecretValue::Login { .. }
            if secret.policy.allowed_hosts.is_empty() && secret.policy.allowed_cmds.is_empty() =>
        {
            warnings.push(format!(
                "{name} has no allowed hosts or commands, so every use of it is denied; add a \
                 host with `kv policy {name} --host <host>` or a program with `kv policy {name} \
                 --cmd <program>`"
            ));
        }
        SecretValue::Env { .. }
            if secret.policy.allowed_cmds.is_empty() && secret.policy.run.is_none() =>
        {
            warnings.push(format!(
                "{name} has no allowed commands, so every exec with it is denied; add one with `kv policy {name} --cmd <program>`"
            ));
        }
        SecretValue::File { .. } => {
            if secret.policy.allowed_cmds.is_empty() {
                warnings.push(format!(
                    "{name} has no allowed commands, so every exec with it is denied; add one with `kv policy {name} --cmd <program>`"
                ));
            }
            if secret.sensitive_values().is_empty() {
                warnings.push(format!(
                    "{name} is not a text file with lines of {MIN_SECRET_LEN} characters or more, \
                     so kv cannot scrub its contents from output; a program that prints the file \
                     would show it"
                ));
            }
        }
        _ => {}
    }
    warnings
}

fn describe(command: &ControlCommand) -> (&'static str, Option<String>) {
    match command {
        ControlCommand::Init { .. } => ("init", None),
        ControlCommand::Unlock => ("unlock", None),
        ControlCommand::Lock => ("lock", None),
        ControlCommand::Stop => ("stop", None),
        ControlCommand::Add { secret, .. } => ("add", Some(secret.name.clone())),
        ControlCommand::Remove { name } => ("remove", Some(name.clone())),
        ControlCommand::SetPolicy { name, .. } => ("set_policy", Some(name.clone())),
        ControlCommand::Update { name, .. } | ControlCommand::EditVars { name, .. } => {
            ("update", Some(name.clone()))
        }
        ControlCommand::ChangePassphrase { .. } => ("change_passphrase", None),
        ControlCommand::OpenSession => ("open_session", None),
        ControlCommand::Overview
        | ControlCommand::NotifyingOverview
        | ControlCommand::NotifyingStatus => ("overview", None),
        ControlCommand::Decide { .. } => ("decide", None),
        ControlCommand::DismissRequest { .. } => ("dismiss_request", None),
        ControlCommand::EnrollDevice { .. } => ("enroll_device", None),
        ControlCommand::RemoveDevice { .. } => ("remove_device", None),
        ControlCommand::RevealShare { handle } => ("reveal_share", Some(handle.clone())),
        ControlCommand::RevealHandle { handle } => ("reveal_handle", Some(handle.clone())),
        ControlCommand::ExportFile { handle } => ("export_file", Some(handle.clone())),
        ControlCommand::ForgetShare { .. } => ("forget_share", None),
        ControlCommand::RequestShare(_) => ("request_share", None),
        ControlCommand::SendShare(call) => ("send_share", Some(call.handle.clone())),
        // The handle is named once the share is open.
        ControlCommand::ReceiveShare(_) => ("receive_share", None),
    }
}

/// The value of a handle that came from a share. Only such handles: kv
/// never shows the values the user typed in.
fn reveal_share(vault: &Vault, name: &str) -> Result<Vec<RevealedField>, Failure> {
    let secret = vault.get(name).ok_or_else(|| unknown(name))?;
    // A value the user typed in since, or a handle added under the same
    // name, is not one kv received.
    if !vault
        .shares()
        .holds_received(name, &share::value_digest(&secret.value))
    {
        return Err(fail(
            ControlErrorCode::Invalid,
            format!(
                "{name} does not hold a value kv received through a share; kv shows only those"
            ),
        ));
    }
    // The bytes of a received file are not shown: the window offers to save
    // it as it arrived, which is `export_file`.
    Ok(fields_of(&secret.value, false))
}

/// The longest file whose text `reveal_handle` shows, in bytes.
const MAX_SHOWN_FILE: usize = 64 * 1024;

/// Any handle's value, for the user to read. `confirm` has checked that
/// they are here now.
fn reveal_handle(vault: &Vault, name: &str) -> Result<Vec<RevealedField>, Failure> {
    let secret = vault.get(name).ok_or_else(|| unknown(name))?;
    Ok(fields_of(&secret.value, true))
}

/// `value` as labelled fields to show. A file shows what it is, and with
/// `file_text` also what it holds, when that is text short enough to read.
fn fields_of(value: &SecretValue, file_text: bool) -> Vec<RevealedField> {
    let field = |label: &str, value: &SecretText| RevealedField {
        label: label.to_owned(),
        value: value.clone(),
    };
    match value {
        SecretValue::Http {
            token, base_url, ..
        } => {
            let mut fields = vec![field("Token", token)];
            if let Some(base) = base_url {
                fields.push(field("Base URL", &SecretText::new(base.clone())));
            }
            fields
        }
        SecretValue::Postgres { url } | SecretValue::Redis { url } => vec![field("URL", url)],
        SecretValue::Login { username, password } => {
            vec![field("Username", username), field("Password", password)]
        }
        SecretValue::Env { vars } => vars
            .iter()
            .map(|(name, value)| field(name, value))
            .collect(),
        value @ SecretValue::File { file_name, .. } => {
            let mut fields = vec![field("File", &SecretText::new(file_name.clone()))];
            if let Some(len) = value.file_len() {
                fields.push(field("Size", &SecretText::new(format!("{len} bytes"))));
            }
            if let Some(fingerprint) = value.file_fingerprint() {
                fields.push(field("Fingerprint", &SecretText::new(fingerprint)));
            }
            if file_text
                && let Some((_, bytes)) = value.file_parts()
                && bytes.len() <= MAX_SHOWN_FILE
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                fields.push(field("Contents", &SecretText::new(text)));
            }
            fields
        }
    }
}

/// A file handle's bytes, for the user to save. Only a file kv received:
/// the user already has the ones they added.
fn export_file(vault: &Vault, name: &str) -> Result<ControlResponse, Failure> {
    let secret = vault.get(name).ok_or_else(|| unknown(name))?;
    let SecretValue::File {
        file_name,
        data,
        sha256,
    } = &secret.value
    else {
        return Err(fail(
            ControlErrorCode::Invalid,
            format!("{name} is not a file handle"),
        ));
    };
    if !vault
        .shares()
        .holds_received(name, &share::value_digest(&secret.value))
    {
        return Err(fail(
            ControlErrorCode::Invalid,
            format!(
                "{name} does not hold a file kv received through a share; kv gives back only \
                 those"
            ),
        ));
    }
    secret
        .value
        .verify_file()
        .map_err(|e| internal(format!("{name} does not check out: {e}")))?;
    Ok(ControlResponse::File {
        handle: name.to_owned(),
        file_name: file_name.clone(),
        sha256: sha256.clone(),
        data: data.clone(),
    })
}

fn forget_share(vault: &mut Vault, id: &str) -> Result<Vec<String>, Failure> {
    let mut shares = vault.shares().clone();
    if !shares.forget(id) {
        return Err(fail(
            ControlErrorCode::Invalid,
            "that share is gone already",
        ));
    }
    vault
        .replace_shares(shares)
        .map_err(|e| internal(format!("could not save the vault: {e}")))?;
    Ok(Vec::new())
}

/// Records a share the user let go out.
fn record_sent(vault: &mut Vault, mut sent: Sent) -> Result<(), VaultError> {
    sent.sent_at = unix_now();
    let mut shares = vault.shares().clone();
    shares.sent.push(sent);
    keep_newest(&mut shares.sent);
    vault.replace_shares(shares)
}

/// An agent's error as kv's window hears it, for the steps the two share.
fn control_failure(response: AgentResponse) -> Failure {
    match response {
        AgentResponse::Error { code, message } => fail(
            match code {
                AgentErrorCode::UnknownHandle => ControlErrorCode::UnknownHandle,
                AgentErrorCode::UpstreamError => ControlErrorCode::Internal,
                _ => ControlErrorCode::Invalid,
            },
            message,
        ),
        other => internal(format!("unexpected reply: {other:?}")),
    }
}

fn keep_newest<T>(records: &mut Vec<T>) {
    let extra = records.len().saturating_sub(MAX_SHARE_RECORDS);
    records.drain(..extra);
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A device key as sent: 32 bytes in hex.
fn device_key(hex_key: &SecretText) -> Option<SymmetricKey> {
    let bytes = Zeroizing::new(hex::decode(hex_key.expose()).ok()?);
    SymmetricKey::from_slice(&bytes).ok()
}

fn enroll_device(
    vault: &mut Vault,
    kind: DeviceKind,
    id: String,
    data: &str,
    key: &SecretText,
) -> Result<Vec<String>, Failure> {
    let invalid = |message: &str| fail(ControlErrorCode::Invalid, message);
    let id_ok = !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !id_ok {
        return Err(invalid("a device id is 1-128 letters, digits, '-' or '_'"));
    }
    let data = hex::decode(data).map_err(|_| invalid("device data must be hex"))?;
    if data.len() > 4096 {
        return Err(invalid("device data is larger than kv keeps"));
    }
    let key = device_key(key).ok_or_else(|| invalid("a device key is 32 bytes as hex"))?;
    vault
        .enroll_device(DeviceSlot { kind, id, data }, &key)
        .map(|()| Vec::new())
        .map_err(internal)
}

const SESSION_ENDED: &str = "the kv tui session has ended because the vault locked; unlock again";

fn session_ended() -> ControlResponse {
    ControlResponse::Error {
        code: ControlErrorCode::SessionEnded,
        message: SESSION_ENDED.into(),
    }
}

/// Compares without stopping at the first difference, so timing reveals
/// nothing about a token.
fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}

fn agent_error(code: AgentErrorCode, message: impl ToString) -> AgentResponse {
    AgentResponse::Error {
        code,
        message: message.to_string(),
    }
}

fn unknown_handle(vault: &Vault, name: &str) -> AgentResponse {
    let names: Vec<&str> = vault.secrets().iter().map(|s| s.name.as_str()).collect();
    let available = if names.is_empty() {
        "there are none yet".to_owned()
    } else {
        format!("available: {}", names.join(", "))
    };
    agent_error(
        AgentErrorCode::UnknownHandle,
        format!("there is no handle named {name}; {available}"),
    )
}

fn too_many_waiting() -> AgentResponse {
    agent_error(
        AgentErrorCode::ApprovalTimeout,
        "too many requests are already waiting for approval; try again shortly",
    )
}

/// Agent-supplied text for the terminal: control characters, which could
/// drive the user's terminal, become U+FFFD, and long text is cut.
/// Makes agent-supplied text safe to show the user: control characters
/// become U+FFFD, invisible format characters (bidi overrides, zero-width
/// spaces) are dropped and runs of whitespace become one space, so the text
/// can neither drive the terminal nor pose as extra lines in the TUI.
/// `text` made safe to show on one line: whitespace runs become one space,
/// control characters become U+FFFD, format characters (bidi overrides,
/// zero-width) go, and it is cut to `max_chars`.
/// The tool an agent request uses, for one whose refusal while the vault
/// is locked means the agent waits on the user: not a status read, which
/// kv tray makes every second, nor the list of handles, which agents read
/// on their own to see what there is.
pub fn locked_tool(request: &AgentRequest) -> Option<&'static str> {
    match request {
        AgentRequest::HttpRequest(_) => Some("http_request"),
        AgentRequest::Exec(_) => Some("exec"),
        AgentRequest::DbQuery(_) => Some("db_query"),
        AgentRequest::DbConnect(_) => Some("db_connect"),
        AgentRequest::Run(_) => Some("run"),
        AgentRequest::RequestShare(_) => Some("request_share"),
        AgentRequest::SendShare(_) => Some("send_share"),
        AgentRequest::ReceiveShare(_) => Some("receive_share"),
        AgentRequest::Hello(_)
        | AgentRequest::Status
        | AgentRequest::ListHandles
        | AgentRequest::RequestHandle(_) => None,
    }
}

pub(crate) fn printable(text: &str, max_chars: usize) -> String {
    let mut clean = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_whitespace() {
            if !clean.ends_with(' ') {
                clean.push(' ');
            }
        } else if c.is_control() {
            clean.push('\u{FFFD}');
        } else if !is_format(c) {
            clean.push(c);
        }
    }
    let mut out: String = clean.chars().take(max_chars).collect();
    if clean.chars().count() > max_chars {
        out.pop();
        out.push('…');
    }
    out
}

/// `printable`, and whether the text had to be cut to fit.
fn printable_cut(text: &str, max_chars: usize) -> (String, bool) {
    let cut = printable(text, usize::MAX).chars().count() > max_chars;
    (printable(text, max_chars), cut)
}

/// A request body as the user sees it: its size in bytes, then how it
/// starts, made printable.
fn body_preview(body: &str) -> String {
    if body.is_empty() {
        return "0 bytes".to_owned();
    }
    format!("{} bytes: {}", body.len(), printable(body, SHOWN_BODY))
}

/// Unicode format characters that change how text is laid out without
/// being visible.
fn is_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
}

fn overrides_method(headers: &BTreeMap<String, String>) -> bool {
    headers.keys().any(|name| {
        METHOD_OVERRIDES
            .iter()
            .any(|o| name.eq_ignore_ascii_case(o))
    })
}

fn check_method(method: &str) -> Result<(), String> {
    if !method.is_empty() && method.len() <= 16 && method.bytes().all(|b| b.is_ascii_alphabetic()) {
        Ok(())
    } else {
        Err("method must be a word such as GET or POST".into())
    }
}

fn check_headers(secret: &Secret, headers: &BTreeMap<String, String>) -> Result<(), String> {
    let auth_header = match secret.value.http_auth() {
        Some((_, AuthPlacement::Header { name, .. })) => Some(name),
        _ => None,
    };
    for (name, value) in headers {
        let token_char = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if name.is_empty() || !name.bytes().all(token_char) {
            return Err(format!("{name:?} is not a valid header name"));
        }
        let lower = name.to_ascii_lowercase();
        if RESERVED_HEADERS.contains(&lower.as_str()) {
            return Err(format!("the {name} header is set by kv"));
        }
        if auth_header
            .as_ref()
            .is_some_and(|auth| auth.eq_ignore_ascii_case(name))
        {
            return Err(format!(
                "the {name} header carries this handle's credential and is set by kv"
            ));
        }
        if !secret.policy.allowed_methods.is_empty() && METHOD_OVERRIDES.contains(&lower.as_str()) {
            return Err(format!(
                "the {name} header can change the method, which this handle's policy restricts"
            ));
        }
        if value.contains(['\r', '\n', '\0']) {
            return Err(format!("the value of {name} contains a line break or NUL"));
        }
    }
    Ok(())
}

fn agent_outcome(response: &AgentResponse) -> &'static str {
    match response {
        AgentResponse::Error { .. } => "error",
        _ => "done",
    }
}
