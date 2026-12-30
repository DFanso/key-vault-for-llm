//! What kv's window shows, as plain data: what kv 1.9's page kept in its
//! `page` object. The worker's messages (`ToPage`) change it through
//! `apply`; what the user does changes it through the other methods, which
//! queue the `FromPage` messages to send in `outbox`. The views draw from it
//! and hold nothing of their own beyond what is being typed.
//!
//! A secret is held only while a dialog shows it: the value the user asked
//! to see. It goes when the window hides or loses the focus, when kv locks,
//! and a minute after it showed.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use kv_core::proto::{Overview, RevealedField, Verdict};
use kv_core::secret::{SecretKind, SecretText};

use crate::audit::Entry;
use crate::forms::FormView;
use crate::tray::window::{FormRequest, FromPage, ImportVar, Tab, Theme, ToPage, UpdateKind};
use crate::tui::app::ShareDone;

/// How long a value the user asked to see stays on show.
pub const REVEAL_FOR: Duration = Duration::from_secs(60);
/// How long a message shows at the foot of the window.
pub const TOAST_FOR: Duration = Duration::from_secs(8);
/// How long the padlock takes to open or close over the window.
pub const PADLOCK_FOR: Duration = Duration::from_millis(1150 + 220);
/// A sealed share longer than this does not fit in one chat message.
pub const CHAT_MESSAGE_CHARS: usize = 4000;

/// The screen on show: one of the tray's tabs, or Settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Tab(Tab),
    Settings,
}

/// Which of the window's three faces shows (the flyout draws its own).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Face {
    Unlock,
    App,
}

/// The padlock opening (unlock) or closing (lock) over the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Padlock {
    pub locking: bool,
    pub since: Instant,
}

/// The confirmation the user is asked for, and what its button sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirm {
    pub title: String,
    pub text: String,
    pub label: String,
    pub sends: FromPage,
}

/// The dialog that shows a handle's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reveal {
    /// Asking the user to confirm it is them: with the device (`waiting`),
    /// or with the passphrase. `message` says why the last try failed.
    Asking {
        handle: String,
        waiting: bool,
        message: Option<String>,
        /// A passphrase was sent and the tray has not answered yet.
        sent: bool,
    },
    /// The value, each field with its own Copy.
    Shown {
        handle: String,
        fields: Vec<RevealedField>,
        /// A received file handle, which can be saved as a file.
        saves_file: bool,
        /// Where it was saved, once it was.
        saved_to: Option<String>,
        since: Instant,
    },
}

/// Which step of sharing the share dialog is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareStep {
    Request,
    Send,
    Receive,
}

/// What a finished share step shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareResult {
    pub about: String,
    /// The code or share to send on, or where it was saved.
    pub output: String,
    pub safety_code: String,
    /// What goes beside the safety code: who might have posted what, and
    /// what to check.
    pub safety: (String, String),
    /// The output is a file's path: offer to show it.
    pub saved_file: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareDialog {
    pub step: ShareStep,
    /// Sent, and the tray has not answered yet.
    pub busy: bool,
    pub error: Option<String>,
    pub result: Option<ShareResult>,
}

/// A file being imported: its variables' names, never their values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportDialog {
    pub file_name: String,
    pub format: String,
    pub name: String,
    pub vars: Vec<ImportVar>,
    pub notes: Vec<String>,
    pub error: Option<String>,
    pub saving: bool,
}

/// A file being kept as a handle: what it is, never its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDialog {
    pub file_name: String,
    pub name: String,
    pub size: usize,
    pub fingerprint: String,
    pub scrubbed: bool,
    pub notes: Vec<String>,
    pub error: Option<String>,
    pub saving: bool,
}

/// The confirmation for an update on offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateDialog {
    pub version: String,
    pub notes_url: String,
    pub error: Option<String>,
}

/// What the last check for updates from Settings found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub update: Option<String>,
    pub ok: bool,
    pub message: String,
}

/// The form open in the window: what `forms::describe` drew, with no
/// secret in it, and why the last save failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormDialog {
    pub view: FormView,
    pub error: Option<String>,
}

/// How long a Copy button says how the copy went (1.9's two seconds).
pub const COPY_SAID_FOR: Duration = Duration::from_secs(2);

/// A Copy button that was pressed: it waits for the tray's `Copied`, then
/// says how it went for a moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyLabel {
    /// Which button, by the name its view gives it.
    pub button: String,
    /// The tray's answer, once it has come.
    pub done: Option<bool>,
    pub since: Instant,
}

/// How soon after a press outside a row's menu closed it a click on that
/// row's ⋯ is the same press, not a new one.
const ROW_MENU_RECLICK: Duration = Duration::from_millis(500);

/// Everything the window shows.
#[derive(Debug)]
pub struct WindowState {
    /// Whether a state has come yet: the first one is not a lock or an
    /// unlock.
    seen_state: bool,
    pub locked: bool,
    pub device: Option<String>,
    pub waiting_for_device: bool,
    pub overview: Option<Overview>,
    pub login: bool,
    pub theme: Theme,
    pub version: String,
    /// The newer version on offer.
    pub update: Option<String>,
    pub screen: Screen,
    pub padlock: Option<Padlock>,
    /// The newest audit entries, for Home and the Audit screen.
    pub audit: Vec<Entry>,
    /// The longest wait each request has shown, to draw how much is left.
    lifetimes: BTreeMap<u64, u64>,
    /// Requests answered from their card, whose buttons wait for the
    /// answer's message.
    pub answering: BTreeSet<u64>,
    /// The last message for each request's card.
    pub card_messages: BTreeMap<u64, String>,
    /// The message at the foot of the window, and when it showed.
    pub toast: Option<(String, Instant)>,
    /// The message on the unlock screen.
    pub unlock_message: Option<String>,
    /// The handle whose ⋯ menu is open.
    pub row_menu: Option<String>,
    /// The row whose menu a press elsewhere just closed, and when: that
    /// press may be on the row's own ⋯, whose click then must not open the
    /// menu again (1.9 left the button out of "elsewhere").
    row_menu_pressed_out: Option<(String, Instant)>,
    /// The Copy button last pressed, and how its copy went.
    pub copy_label: Option<CopyLabel>,
    pub form: Option<FormDialog>,
    pub confirm: Option<Confirm>,
    pub reveal: Option<Reveal>,
    pub share: Option<ShareDialog>,
    pub import: Option<ImportDialog>,
    pub file: Option<FileDialog>,
    pub update_dialog: Option<UpdateDialog>,
    /// An update is being downloaded and put in place.
    pub updating: bool,
    /// Settings asked for a check, which has not answered yet.
    pub checking: bool,
    pub checked: Option<Checked>,
    /// The system's file panel is open, over the window: it keeps the
    /// window up while it has the focus.
    pub picking: bool,
    /// What to send to the tray, in order.
    outbox: Vec<FromPage>,
}

impl Default for WindowState {
    fn default() -> Self {
        Self {
            seen_state: false,
            locked: true,
            device: None,
            waiting_for_device: false,
            overview: None,
            login: false,
            theme: Theme::System,
            version: String::new(),
            update: None,
            screen: Screen::Tab(Tab::Home),
            padlock: None,
            audit: Vec::new(),
            lifetimes: BTreeMap::new(),
            answering: BTreeSet::new(),
            card_messages: BTreeMap::new(),
            toast: None,
            unlock_message: None,
            row_menu: None,
            row_menu_pressed_out: None,
            copy_label: None,
            form: None,
            confirm: None,
            reveal: None,
            share: None,
            import: None,
            file: None,
            update_dialog: None,
            updating: false,
            checking: false,
            checked: None,
            picking: false,
            outbox: Vec::new(),
        }
    }
}

impl WindowState {
    /// The messages for the tray, taken.
    pub fn take_outbox(&mut self) -> Vec<FromPage> {
        std::mem::take(&mut self.outbox)
    }

    fn send(&mut self, message: FromPage) {
        self.outbox.push(message);
    }

    pub fn face(&self) -> Face {
        if self.locked { Face::Unlock } else { Face::App }
    }

    /// Whether a dialog that keeps the window up is open: any but the one
    /// showing a value, which goes when the user leaves.
    pub fn busy(&self) -> bool {
        self.form.is_some()
            || self.confirm.is_some()
            || self.share.is_some()
            || self.import.is_some()
            || self.file.is_some()
            || self.update_dialog.is_some()
    }

    /// The longest a request has had to wait, for its countdown.
    pub fn lifetime(&self, id: u64) -> Option<u64> {
        self.lifetimes.get(&id).copied()
    }

    /// A message from the tray, at `now`.
    pub fn apply(&mut self, message: ToPage, now: Instant) {
        match message {
            ToPage::State {
                locked,
                device,
                waiting_for_device,
                overview,
                login,
                theme,
                version,
                update,
            } => {
                if self.seen_state && self.locked != locked {
                    self.padlock = Some(Padlock {
                        locking: locked,
                        since: now,
                    });
                }
                self.seen_state = true;
                self.locked = locked;
                self.device = device;
                self.waiting_for_device = waiting_for_device;
                self.login = login;
                self.theme = theme;
                self.version = version;
                self.update = update;
                self.track_requests(overview.as_ref());
                self.overview = overview;
                if locked {
                    self.close_all(false);
                    // Whatever it said belonged to the session that ended.
                    self.toast = None;
                    self.audit.clear();
                } else {
                    self.unlock_message = None;
                }
            }
            ToPage::Show { tab } => self.screen = Screen::Tab(tab),
            // The window went out of sight: a value on show goes first.
            ToPage::Hidden => self.close_reveal(),
            // It stays up, but the user has left it: so does a value.
            ToPage::Blurred => {
                if !matches!(self.reveal, Some(Reveal::Asking { .. })) {
                    self.close_reveal();
                }
                self.row_menu = None;
            }
            // Each window draws its own face; nothing to keep.
            ToPage::Menu { .. } => {}
            ToPage::Form { view } => {
                self.form = Some(FormDialog { view, error: None });
            }
            ToPage::FormError { message } => {
                if let Some(form) = &mut self.form {
                    form.error = Some(message);
                }
            }
            ToPage::FormDone => self.form = None,
            ToPage::Audit { entries } => self.audit = entries,
            ToPage::Revealed { handle, fields } => self.show_value(handle, fields, true, now),
            // Only the value still asked for: one the user cancelled stays
            // put away.
            ToPage::HandleRevealed { handle, fields } => {
                if self.asking_for(&handle) {
                    self.show_value(handle, fields, false, now);
                }
            }
            ToPage::Copied { done } => {
                if let Some(label) = &mut self.copy_label
                    && label.done.is_none()
                {
                    label.done = Some(done);
                    label.since = now;
                }
            }
            ToPage::RevealAsk { handle, message } => {
                if self.asking_for(&handle) {
                    self.reveal = Some(Reveal::Asking {
                        handle,
                        waiting: false,
                        message,
                        sent: false,
                    });
                }
            }
            ToPage::Shared { result } => self.share_done(result),
            ToPage::ShareError { message } => {
                if let Some(share) = &mut self.share {
                    share.busy = false;
                    share.error = Some(message);
                }
            }
            ToPage::ShareSaved {
                path,
                safety_code,
                to,
                asked_for,
            } => {
                if let Some(share) = &mut self.share {
                    share.busy = false;
                    let mut about = format!(
                        "Too long for a chat message, so saved as a file. Send that file to {} as an \
                         attachment, not as text. Only the vault that made the request can open it.",
                        or_them(&to)
                    );
                    if !asked_for.is_empty() {
                        about.push_str(&format!(" They asked for: {asked_for}"));
                    }
                    share.result = Some(ShareResult {
                        about,
                        output: path,
                        safety_code,
                        safety: sealed_safety(),
                        saved_file: true,
                    });
                }
            }
            ToPage::FileSaved { handle, path } => match &mut self.reveal {
                Some(Reveal::Shown { saved_to, .. }) => *saved_to = Some(path),
                _ => self.say(format!("Saved {handle} to {path}."), None, now),
            },
            ToPage::ImportPreview {
                file_name,
                name,
                format,
                vars,
                notes,
            } => {
                self.import = Some(ImportDialog {
                    file_name,
                    format,
                    name,
                    vars,
                    notes,
                    error: None,
                    saving: false,
                });
            }
            ToPage::Imported { name, warnings } => {
                self.import = None;
                self.say(saved_text(&name, &warnings), None, now);
            }
            ToPage::ImportError { message } => match &mut self.import {
                Some(import) => {
                    import.saving = false;
                    import.error = Some(message);
                }
                None => self.say(message, None, now),
            },
            ToPage::FilePreview {
                file_name,
                name,
                size,
                fingerprint,
                scrubbed,
                notes,
            } => {
                self.file = Some(FileDialog {
                    file_name,
                    name,
                    size,
                    fingerprint,
                    scrubbed,
                    notes,
                    error: None,
                    saving: false,
                });
            }
            ToPage::FileAdded { name, warnings } => {
                self.file = None;
                self.say(saved_text(&name, &warnings), None, now);
            }
            ToPage::FileError { message } => match &mut self.file {
                Some(file) => {
                    file.saving = false;
                    file.error = Some(message);
                }
                None => self.say(message, None, now),
            },
            ToPage::Message { text, request } => self.say(text, request, now),
            ToPage::UpdateAsk { version, notes_url } => {
                self.update_dialog = Some(UpdateDialog {
                    version,
                    notes_url,
                    error: None,
                });
            }
            ToPage::UpdateResult { kind, ok, message } => match kind {
                UpdateKind::Install => {
                    self.updating = false;
                    match &mut self.update_dialog {
                        Some(dialog) => dialog.error = Some(message),
                        None => self.say(message, None, now),
                    }
                }
                UpdateKind::Check => {
                    self.checking = false;
                    self.checked = Some(Checked {
                        update: self.update.clone(),
                        ok,
                        message: message.clone(),
                    });
                    if !ok && self.screen != Screen::Settings {
                        self.say(message, None, now);
                    }
                }
            },
        }
    }

    /// Time passing: the padlock finishes, a message and a value on show
    /// go. Whether anything changed.
    pub fn tick(&mut self, now: Instant) -> bool {
        let before = (
            self.padlock.is_some(),
            self.toast.is_some(),
            self.reveal.is_some(),
            self.copy_label.is_some(),
        );
        if self.copy_label.as_ref().is_some_and(|label| {
            label.done.is_some() && now.saturating_duration_since(label.since) >= COPY_SAID_FOR
        }) {
            self.copy_label = None;
        }
        if self
            .padlock
            .is_some_and(|p| now.saturating_duration_since(p.since) >= PADLOCK_FOR)
        {
            self.padlock = None;
        }
        if self
            .toast
            .as_ref()
            .is_some_and(|(_, since)| now.saturating_duration_since(*since) >= TOAST_FOR)
        {
            self.toast = None;
        }
        if let Some(Reveal::Shown { since, .. }) = &self.reveal
            && now.saturating_duration_since(*since) >= REVEAL_FOR
        {
            self.close_reveal();
        }
        before
            != (
                self.padlock.is_some(),
                self.toast.is_some(),
                self.reveal.is_some(),
                self.copy_label.is_some(),
            )
    }

    /// Keeps each request's longest wait, and forgets what belonged to
    /// requests that are gone.
    fn track_requests(&mut self, overview: Option<&Overview>) {
        let approvals = overview.map(|o| o.approvals.as_slice()).unwrap_or(&[]);
        for approval in approvals {
            let seen = self.lifetimes.entry(approval.id).or_insert(0);
            *seen = (*seen).max(approval.expires_in_secs);
        }
        let live: BTreeSet<u64> = approvals.iter().map(|a| a.id).collect();
        self.lifetimes.retain(|id, _| live.contains(id));
        self.answering.retain(|id| live.contains(id));
        self.card_messages.retain(|id, _| live.contains(id));
    }

    /// A message: on its request's card if that card shows, else on the
    /// unlock screen while locked, else at the foot of the window.
    fn say(&mut self, text: String, request: Option<u64>, now: Instant) {
        if let Some(id) = request
            && self.lifetimes.contains_key(&id)
        {
            self.answering.remove(&id);
            self.card_messages.insert(id, text);
            return;
        }
        if self.locked {
            self.unlock_message = Some(text);
        } else {
            self.toast = Some((text, now));
        }
    }

    fn asking_for(&self, handle: &str) -> bool {
        matches!(&self.reveal, Some(Reveal::Asking { handle: asked, .. }) if asked == handle)
    }

    fn show_value(
        &mut self,
        handle: String,
        fields: Vec<RevealedField>,
        received: bool,
        now: Instant,
    ) {
        let is_file = self
            .overview
            .as_ref()
            .and_then(|o| o.handles.iter().find(|h| h.name == handle))
            .is_some_and(|h| h.kind == SecretKind::File);
        self.reveal = Some(Reveal::Shown {
            handle,
            fields,
            saves_file: received && is_file,
            saved_to: None,
            since: now,
        });
    }

    fn share_done(&mut self, result: ShareDone) {
        let Some(share) = &mut self.share else {
            return;
        };
        share.busy = false;
        share.result = Some(match result {
            ShareDone::Requested { code, safety_code } => ShareResult {
                about:
                    "Send this code to whoever has the secret. Your request waits under Waiting \
                        for a share until their share comes back."
                        .into(),
                output: code,
                safety_code,
                safety: (
                    "They see it when they send.".into(),
                    " For anything sensitive, confirm it matches over a call.".into(),
                ),
                saved_file: false,
            },
            ShareDone::Sealed {
                share: sealed,
                safety_code,
                to,
                asked_for,
            } => {
                let mut about = format!(
                    "Send this back to {}. Only the vault that made the request can open it. kv \
                     does not keep this text, so copy it before you close.",
                    or_them(&to)
                );
                if !asked_for.is_empty() {
                    about.push_str(&format!(" They asked for: {asked_for}"));
                }
                if sealed.chars().count() > CHAT_MESSAGE_CHARS {
                    about.push_str(" Too long for one Telegram message: send it as a text file.");
                }
                ShareResult {
                    about,
                    output: sealed,
                    safety_code,
                    safety: sealed_safety(),
                    saved_file: false,
                }
            }
            ShareDone::Received {
                handle,
                kind,
                from,
                safety_code,
            } => {
                let from = if from.is_empty() {
                    "It gives no sender. ".to_owned()
                } else {
                    format!("It says it is from {from}; nothing checks that. ")
                };
                // As the page named kinds: their serde names.
                let kind = format!("{kind:?}").to_lowercase();
                ShareResult {
                    about: format!(
                        "Saved as {handle} ({kind}), in ask mode. {from}Add what it needs under \
                         Policy on Handles."
                    ),
                    output: String::new(),
                    safety_code,
                    safety: (
                        String::new(),
                        "For anything sensitive, confirm over a call that the sender saw this code."
                            .into(),
                    ),
                    saved_file: false,
                }
            }
        });
    }

    /// The window was closed for good (not hidden): the tray has dropped
    /// its form, import and file, so their dialogs, and the rest, go
    /// without a word to it.
    pub fn window_closed(&mut self) {
        self.close_all(false);
    }

    /// Puts away every dialog. `tell` says whether the tray hears that the
    /// user cancelled them (a form, an import, a file); a lock does not.
    fn close_all(&mut self, tell: bool) {
        self.row_menu = None;
        self.close_form(tell);
        self.confirm = None;
        self.close_reveal();
        self.share = None;
        self.close_import(tell);
        self.close_file(tell);
        if !self.updating {
            self.update_dialog = None;
        }
    }

    // What the user does.

    /// Moves to `screen`; a tab is the tray's to know about.
    pub fn go(&mut self, screen: Screen) {
        self.screen = screen;
        self.toast = None;
        if let Screen::Tab(tab) = screen {
            self.send(FromPage::Tab { tab });
        }
    }

    pub fn unlock(&mut self, passphrase: SecretText) {
        if passphrase.expose().is_empty() {
            return;
        }
        self.unlock_message = None;
        self.send(FromPage::Unlock { passphrase });
    }

    pub fn device_unlock(&mut self) {
        self.unlock_message = None;
        self.send(FromPage::DeviceUnlock);
    }

    pub fn lock(&mut self) {
        self.send(FromPage::Lock);
    }

    /// Answers request `id` from its card.
    pub fn decide(&mut self, id: u64, verdict: Verdict) {
        if self.answering.insert(id) {
            self.card_messages.remove(&id);
            self.send(FromPage::Decide { id, verdict });
        }
    }

    pub fn dismiss(&mut self, id: u64) {
        self.send(FromPage::Dismiss { id });
    }

    pub fn open_form(&mut self, form: FormRequest) {
        self.row_menu = None;
        self.send(FromPage::OpenForm { form });
    }

    pub fn submit_form(&mut self, values: BTreeMap<String, SecretText>) {
        if let Some(form) = &mut self.form {
            form.error = None;
            self.send(FromPage::SubmitForm { values });
        }
    }

    /// Cancel, or Esc, on the form.
    pub fn close_form(&mut self, tell: bool) {
        if self.form.take().is_some() && tell {
            self.send(FromPage::CloseForm);
        }
    }

    /// A message from the window itself, such as a file panel that could
    /// not open: where the tray's messages go.
    pub fn tell(&mut self, text: String) {
        self.say(text, None, Instant::now());
    }

    pub fn toggle_row_menu(&mut self, handle: &str) {
        self.toggle_row_menu_at(handle, Instant::now());
    }

    pub fn toggle_row_menu_at(&mut self, handle: &str, now: Instant) {
        let just_closed = self.row_menu_pressed_out.take().is_some_and(|(row, at)| {
            row == handle && now.saturating_duration_since(at) < ROW_MENU_RECLICK
        });
        self.row_menu = match &self.row_menu {
            Some(open) if open == handle => None,
            _ if just_closed => None,
            _ => Some(handle.to_owned()),
        };
    }

    /// A press outside the open menu closes it.
    pub fn row_menu_pressed_out(&mut self, now: Instant) {
        if let Some(row) = self.row_menu.take() {
            self.row_menu_pressed_out = Some((row, now));
        }
    }

    pub fn close_row_menu(&mut self) {
        self.row_menu = None;
    }

    /// Asks before removing a handle.
    pub fn confirm_remove(&mut self, name: &str) {
        self.row_menu = None;
        self.confirm = Some(Confirm {
            title: format!("Remove {name}?"),
            text: format!("Remove {name}? Agents lose it at once, and its secret is gone."),
            label: "Remove".into(),
            sends: FromPage::Remove {
                name: name.to_owned(),
            },
        });
    }

    /// The confirmation's button.
    pub fn confirmed(&mut self) {
        if let Some(confirm) = self.confirm.take() {
            self.send(confirm.sends);
        }
    }

    pub fn cancel_confirm(&mut self) {
        self.confirm = None;
    }

    /// Show value on a handle: kv asks the device at once if there is one,
    /// else the passphrase.
    pub fn ask_reveal(&mut self, handle: &str) {
        self.row_menu = None;
        let waiting = self.device.is_some();
        self.reveal = Some(Reveal::Asking {
            handle: handle.to_owned(),
            waiting,
            message: None,
            sent: false,
        });
        if waiting {
            self.send(FromPage::RevealHandle {
                handle: handle.to_owned(),
                passphrase: None,
            });
        }
    }

    /// "Use Touch ID" (or Hello) again, from the passphrase step.
    pub fn reveal_with_device(&mut self) {
        if let Some(Reveal::Asking {
            handle,
            waiting,
            message,
            sent,
        }) = &mut self.reveal
            && self.device.is_some()
        {
            *waiting = true;
            *message = None;
            *sent = false;
            let handle = handle.clone();
            self.send(FromPage::RevealHandle {
                handle,
                passphrase: None,
            });
        }
    }

    pub fn reveal_with_passphrase(&mut self, passphrase: SecretText) {
        if passphrase.expose().is_empty() {
            return;
        }
        if let Some(Reveal::Asking {
            handle,
            message,
            sent,
            ..
        }) = &mut self.reveal
        {
            *message = None;
            *sent = true;
            let handle = handle.clone();
            self.send(FromPage::RevealHandle {
                handle,
                passphrase: Some(passphrase),
            });
        }
    }

    /// Show value on a handle that came from a share: no question asked.
    pub fn reveal_received(&mut self, handle: &str) {
        self.row_menu = None;
        self.send(FromPage::Reveal {
            handle: handle.to_owned(),
        });
    }

    /// Copy on the value at `index` of the dialog on show: the tray puts
    /// it on the clipboard and takes it off again after a while.
    pub fn copy_revealed(&mut self, index: usize) {
        if let Some(Reveal::Shown { fields, .. }) = &self.reveal
            && let Some(field) = fields.get(index)
        {
            let text = SecretText::new(field.value.expose());
            self.pressed_copy(&format!("reveal-{index}"));
            self.send(FromPage::Copy { text });
        }
    }

    fn pressed_copy(&mut self, button: &str) {
        self.copy_label = Some(CopyLabel {
            button: button.to_owned(),
            done: None,
            since: Instant::now(),
        });
    }

    /// What Copy button `button` says at `now`: `normal` (Copy, Copy
    /// code), or for a moment after the tray answers, Copied or Not
    /// copied, as 1.9's did.
    pub fn copy_says(&self, button: &str, normal: &'static str, now: Instant) -> &'static str {
        match &self.copy_label {
            Some(CopyLabel {
                button: pressed,
                done: Some(done),
                since,
            }) if pressed == button && now.saturating_duration_since(*since) < COPY_SAID_FOR => {
                if *done {
                    "Copied"
                } else {
                    "Not copied"
                }
            }
            _ => normal,
        }
    }

    /// Closes the dialog that shows a value, and lets the value go.
    pub fn close_reveal(&mut self) {
        self.reveal = None;
    }

    /// Save on a received file's value.
    pub fn save_revealed_file(&mut self) {
        if let Some(Reveal::Shown {
            handle,
            saves_file: true,
            ..
        }) = &self.reveal
        {
            let handle = handle.clone();
            self.send(FromPage::SaveFile { handle });
        }
    }

    pub fn show_saved(&mut self) {
        self.send(FromPage::ShowSaved);
    }

    pub fn open_share(&mut self, step: ShareStep) {
        self.share = Some(ShareDialog {
            step,
            busy: false,
            error: None,
            result: None,
        });
    }

    /// Submits the share dialog's step with what the user typed.
    pub fn submit_share(&mut self, message: FromPage) {
        let Some(share) = &mut self.share else {
            return;
        };
        if share.busy || share.result.is_some() {
            return;
        }
        let fits = matches!(
            (share.step, &message),
            (ShareStep::Request, FromPage::RequestShare { .. })
                | (ShareStep::Send, FromPage::SendShare { .. })
                | (ShareStep::Receive, FromPage::ReceiveShare { .. })
        );
        if !fits {
            return;
        }
        if let FromPage::SendShare { handle, .. } = &message
            && handle.is_empty()
        {
            share.error =
                Some("Pick a handle to send; add one on the Handles screen first.".into());
            return;
        }
        share.error = None;
        share.busy = true;
        self.send(message);
    }

    pub fn close_share(&mut self) {
        self.share = None;
    }

    /// Asks first, then forgets record `id` (or cancels a request).
    pub fn confirm_forget(&mut self, id: &str, title: String, text: String, label: &str) {
        self.confirm = Some(Confirm {
            title,
            text,
            label: label.to_owned(),
            sends: FromPage::Forget { id: id.to_owned() },
        });
    }

    /// Copy on text the window shows that is not a handle's value: a
    /// request code or a sealed share. It goes through the tray as a
    /// value's Copy does.
    pub fn copy_text(&mut self, button: &str, text: &str) {
        if !text.is_empty() {
            self.pressed_copy(button);
            self.send(FromPage::Copy {
                text: SecretText::new(text),
            });
        }
    }

    pub fn forget(&mut self, id: &str) {
        self.send(FromPage::Forget { id: id.to_owned() });
    }

    /// A file the user picked to import.
    pub fn import_file(&mut self, file_name: String, text: SecretText) {
        self.send(FromPage::ImportFile { file_name, text });
    }

    pub fn save_import(&mut self, name: &str, keep: Vec<String>) {
        if let Some(import) = &mut self.import {
            import.error = None;
            import.saving = true;
            self.send(FromPage::ImportSave {
                name: name.trim().to_owned(),
                keep,
            });
        }
    }

    pub fn close_import(&mut self, tell: bool) {
        if self.import.take().is_some() && tell {
            self.send(FromPage::ImportCancel);
        }
    }

    /// A file the user picked to keep as a handle, as base64.
    pub fn read_file(&mut self, file_name: String, data: SecretText) {
        self.send(FromPage::FileRead { file_name, data });
    }

    pub fn save_file(&mut self, name: &str, cmds: &str) {
        if let Some(file) = &mut self.file {
            file.error = None;
            file.saving = true;
            self.send(FromPage::FileSave {
                name: name.trim().to_owned(),
                cmds: cmds.to_owned(),
            });
        }
    }

    pub fn close_file(&mut self, tell: bool) {
        if self.file.take().is_some() && tell {
            self.send(FromPage::FileCancel);
        }
    }

    pub fn set_theme(&mut self, theme: Theme) {
        self.theme = theme;
        self.send(FromPage::Theme { theme });
    }

    pub fn set_login(&mut self, on: bool) {
        self.login = on;
        self.send(FromPage::Login { on });
    }

    pub fn quit(&mut self) {
        self.send(FromPage::Quit);
    }

    /// Quit on the window (its foot, Settings, the unlock screen) asks
    /// first, as 1.9's did; the menu's Quit does not.
    pub fn ask_quit(&mut self) {
        self.confirm = Some(Confirm {
            title: "Quit kv tray?".into(),
            text: "Quit kv tray? Agents' requests then wait for kv tui or time out. Start it again with kv tray.".into(),
            label: "Quit".into(),
            sends: FromPage::Quit,
        });
    }

    /// The menu's line or Settings' button for the update on offer.
    pub fn offer_update(&mut self) {
        self.send(FromPage::OfferUpdate);
    }

    pub fn check_updates(&mut self) {
        if !self.checking {
            self.checking = true;
            self.send(FromPage::CheckUpdates);
        }
    }

    /// Update in the confirmation: only the version it showed.
    pub fn install_update(&mut self) {
        if self.updating {
            return;
        }
        if let Some(dialog) = &mut self.update_dialog {
            dialog.error = None;
            self.updating = true;
            let version = dialog.version.clone();
            self.send(FromPage::InstallUpdate { version });
        }
    }

    /// Not now, or Close; not while the update runs.
    pub fn close_update(&mut self) {
        if !self.updating {
            self.update_dialog = None;
        }
    }

    pub fn open_notes(&mut self) {
        self.send(FromPage::OpenNotes);
    }
}

fn or_them(who: &str) -> &str {
    if who.is_empty() { "them" } else { who }
}

fn sealed_safety() -> (String, String) {
    (
        "Anyone in the chat could have posted that request.".into(),
        " For anything sensitive, confirm over a call that it shows this code.".into(),
    )
}

fn saved_text(name: &str, warnings: &[String]) -> String {
    std::iter::once(format!("Saved {name}."))
        .chain(warnings.iter().cloned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use kv_core::proto::{Approval, Status};
    use kv_core::secret::{HandleInfo, SecretKind};

    use super::*;
    use crate::forms::{self, Field, FieldKind};

    fn approval(id: u64, expires_in_secs: u64) -> Approval {
        Approval {
            id,
            client: Some("claude-code".into()),
            tool: "http_request".into(),
            handles: vec!["openrouter".into()],
            detail: "GET https://openrouter.ai/api/v1/models".into(),
            cwd: None,
            env_vars: Vec::new(),
            headers: None,
            body: None,
            can_grant: true,
            session_scope: None,
            expires_in_secs,
        }
    }

    fn handle(name: &str, kind: SecretKind) -> HandleInfo {
        HandleInfo {
            name: name.into(),
            kind,
            description: String::new(),
            mode: kv_core::policy::Mode::Ask,
            allowed_hosts: Vec::new(),
            allow_plain_http: false,
            allowed_methods: Vec::new(),
            read_only: false,
            allowed_cmds: Vec::new(),
            grant_ttl: Duration::ZERO,
            env_vars: Vec::new(),
            takes_path: false,
            auth: None,
            runs: None,
        }
    }

    fn overview(approvals: Vec<Approval>) -> Overview {
        Overview {
            status: Status {
                vault_exists: true,
                locked: false,
                handle_count: Some(2),
                locks_in_secs: Some(3600),
                pending_approvals: approvals.len(),
                devices: Vec::new(),
            },
            handles: vec![
                handle("openrouter", SecretKind::Http),
                handle("deploy-key", SecretKind::File),
            ],
            approvals,
            handle_requests: Vec::new(),
            role_warnings: Default::default(),
            shares: Default::default(),
        }
    }

    fn state(locked: bool, approvals: Vec<Approval>) -> ToPage {
        ToPage::State {
            locked,
            device: Some("Touch ID".into()),
            waiting_for_device: false,
            overview: (!locked).then(|| overview(approvals)),
            login: false,
            theme: Theme::System,
            version: "2.0.0".into(),
            update: None,
        }
    }

    fn unlocked(now: Instant) -> WindowState {
        let mut s = WindowState::default();
        s.apply(state(false, vec![approval(7, 60)]), now);
        s
    }

    fn value(text: &str) -> Vec<RevealedField> {
        vec![RevealedField {
            label: "Value".into(),
            value: SecretText::new(text),
        }]
    }

    #[test]
    fn the_unlock_screen_shows_whenever_kv_is_locked() {
        let now = Instant::now();
        let mut s = WindowState::default();
        assert_eq!(s.face(), Face::Unlock, "before any state");
        s.apply(state(false, vec![]), now);
        assert_eq!(s.face(), Face::App);
        assert!(s.padlock.is_none(), "the first state is not an unlock");
        s.apply(state(true, vec![]), now);
        assert_eq!(s.face(), Face::Unlock);
        assert!(s.padlock.is_some_and(|p| p.locking));
        s.tick(now + PADLOCK_FOR);
        assert!(s.padlock.is_none());
    }

    #[test]
    fn a_lock_puts_every_dialog_and_value_away_without_telling_the_tray() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.apply(
            ToPage::Form {
                view: forms::describe(&forms::Form::new(
                    "New handle",
                    vec![Field::text("name", "Name")],
                )),
            },
            now,
        );
        s.apply(
            ToPage::Revealed {
                handle: "openrouter".into(),
                fields: value("sk-1"),
            },
            now,
        );
        s.open_share(ShareStep::Request);
        s.confirm_remove("openrouter");
        s.apply(
            ToPage::Message {
                text: "Saved.".into(),
                request: None,
            },
            now,
        );
        s.take_outbox();
        s.apply(state(true, vec![]), now);
        assert!(s.form.is_none() && s.reveal.is_none() && s.share.is_none());
        assert!(s.confirm.is_none() && s.toast.is_none());
        assert!(s.audit.is_empty());
        assert!(s.take_outbox().is_empty());
    }

    #[test]
    fn tabs_switch_and_the_tray_hears_of_it() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.go(Screen::Tab(Tab::Handles));
        assert_eq!(s.screen, Screen::Tab(Tab::Handles));
        s.go(Screen::Settings);
        assert_eq!(s.screen, Screen::Settings);
        assert_eq!(s.take_outbox(), vec![FromPage::Tab { tab: Tab::Handles }]);
        s.apply(
            ToPage::Show {
                tab: Tab::Approvals,
            },
            now,
        );
        assert_eq!(s.screen, Screen::Tab(Tab::Approvals));
    }

    #[test]
    fn a_form_comes_from_describe_with_no_text_in_its_secret_fields() {
        let now = Instant::now();
        let mut s = unlocked(now);
        let form = forms::Form::new(
            "New handle",
            vec![
                Field::text("name", "Name").with_text("openrouter"),
                Field::hidden("secret", "Secret").with_text("sk-live-123"),
            ],
        );
        s.apply(
            ToPage::Form {
                view: forms::describe(&form),
            },
            now,
        );
        let view = &s.form.as_ref().unwrap().view;
        let secret = view.fields.iter().find(|f| f.key == "secret").unwrap();
        assert_eq!(secret.kind, FieldKind::Secret);
        assert_eq!(secret.value, "");
        assert!(!format!("{s:?}").contains("sk-live-123"));
        // An error stays on the form; done closes it.
        s.apply(
            ToPage::FormError {
                message: "Name taken".into(),
            },
            now,
        );
        assert_eq!(
            s.form.as_ref().unwrap().error.as_deref(),
            Some("Name taken")
        );
        assert!(s.busy());
        s.apply(ToPage::FormDone, now);
        assert!(s.form.is_none());
        assert!(!s.busy());
    }

    #[test]
    fn cancelling_a_form_tells_the_tray_once() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.apply(
            ToPage::Form {
                view: forms::describe(&forms::Form::new(
                    "Policy",
                    vec![Field::text("hosts", "Hosts")],
                )),
            },
            now,
        );
        s.close_form(true);
        s.close_form(true);
        assert_eq!(s.take_outbox(), vec![FromPage::CloseForm]);
    }

    #[test]
    fn a_message_for_a_request_goes_on_its_card_and_frees_its_buttons() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.decide(7, Verdict::AllowOnce);
        s.decide(7, Verdict::AllowOnce);
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::Decide {
                id: 7,
                verdict: Verdict::AllowOnce
            }],
            "the buttons wait for the answer"
        );
        assert!(s.answering.contains(&7));
        s.apply(
            ToPage::Message {
                text: "Could not reach kv.".into(),
                request: Some(7),
            },
            now,
        );
        assert_eq!(
            s.card_messages.get(&7).map(String::as_str),
            Some("Could not reach kv.")
        );
        assert!(!s.answering.contains(&7));
        assert!(s.toast.is_none(), "not at the foot of the window");
        // For a request that is no longer there: at the foot.
        s.apply(
            ToPage::Message {
                text: "Done.".into(),
                request: Some(99),
            },
            now,
        );
        assert_eq!(s.toast.as_ref().map(|(t, _)| t.as_str()), Some("Done."));
        // The card's message goes with the request.
        s.apply(state(false, vec![]), now);
        assert!(s.card_messages.is_empty());
    }

    #[test]
    fn a_message_while_locked_goes_on_the_unlock_screen() {
        let now = Instant::now();
        let mut s = WindowState::default();
        s.apply(state(true, vec![]), now);
        s.apply(
            ToPage::Message {
                text: "Wrong passphrase.".into(),
                request: None,
            },
            now,
        );
        assert_eq!(s.unlock_message.as_deref(), Some("Wrong passphrase."));
        assert!(s.toast.is_none());
        s.apply(state(false, vec![]), now);
        assert!(s.unlock_message.is_none());
    }

    #[test]
    fn toasts_go_after_a_while() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.apply(
            ToPage::Message {
                text: "Saved.".into(),
                request: None,
            },
            now,
        );
        s.tick(now + TOAST_FOR - Duration::from_millis(1));
        assert!(s.toast.is_some());
        s.tick(now + TOAST_FOR);
        assert!(s.toast.is_none());
    }

    #[test]
    fn each_request_keeps_its_longest_wait() {
        let now = Instant::now();
        let mut s = WindowState::default();
        s.apply(state(false, vec![approval(7, 60)]), now);
        s.apply(state(false, vec![approval(7, 30)]), now);
        assert_eq!(s.lifetime(7), Some(60));
        s.apply(state(false, vec![]), now);
        assert_eq!(s.lifetime(7), None);
    }

    #[test]
    fn a_value_on_show_goes_when_the_window_hides_or_loses_the_focus() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.apply(
            ToPage::Revealed {
                handle: "openrouter".into(),
                fields: value("sk-1"),
            },
            now,
        );
        assert!(matches!(s.reveal, Some(Reveal::Shown { .. })));
        s.apply(ToPage::Hidden, now);
        assert!(s.reveal.is_none());

        s.apply(
            ToPage::Revealed {
                handle: "openrouter".into(),
                fields: value("sk-1"),
            },
            now,
        );
        s.apply(ToPage::Blurred, now);
        assert!(s.reveal.is_none());
    }

    #[test]
    fn a_value_on_show_goes_after_a_minute() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.apply(
            ToPage::Revealed {
                handle: "openrouter".into(),
                fields: value("sk-1"),
            },
            now,
        );
        s.tick(now + REVEAL_FOR - Duration::from_millis(1));
        assert!(s.reveal.is_some());
        s.tick(now + REVEAL_FOR);
        assert!(s.reveal.is_none());
    }

    #[test]
    fn asking_for_a_value_survives_a_blur_since_the_prompt_takes_the_focus() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.ask_reveal("openrouter");
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::RevealHandle {
                handle: "openrouter".into(),
                passphrase: None
            }],
            "the device is asked at once"
        );
        s.apply(ToPage::Blurred, now);
        assert!(matches!(
            s.reveal,
            Some(Reveal::Asking { waiting: true, .. })
        ));
        // The device said no: the passphrase step, with why.
        s.apply(
            ToPage::RevealAsk {
                handle: "openrouter".into(),
                message: Some("Cancelled.".into()),
            },
            now,
        );
        assert!(matches!(
            &s.reveal,
            Some(Reveal::Asking { waiting: false, message: Some(m), .. }) if m == "Cancelled."
        ));
        s.reveal_with_passphrase(SecretText::new("horse battery"));
        match s.take_outbox().as_slice() {
            [
                FromPage::RevealHandle {
                    handle,
                    passphrase: Some(p),
                },
            ] => {
                assert_eq!(handle, "openrouter");
                assert_eq!(p.expose(), "horse battery");
            }
            other => panic!("{other:?}"),
        }
        s.apply(
            ToPage::HandleRevealed {
                handle: "openrouter".into(),
                fields: value("sk-1"),
            },
            now,
        );
        assert!(matches!(
            s.reveal,
            Some(Reveal::Shown {
                saves_file: false,
                ..
            })
        ));
    }

    #[test]
    fn a_value_the_user_stopped_asking_for_is_not_shown() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.ask_reveal("openrouter");
        s.close_reveal();
        s.apply(
            ToPage::HandleRevealed {
                handle: "openrouter".into(),
                fields: value("sk-1"),
            },
            now,
        );
        assert!(s.reveal.is_none());
        s.apply(
            ToPage::RevealAsk {
                handle: "openrouter".into(),
                message: None,
            },
            now,
        );
        assert!(s.reveal.is_none());
    }

    #[test]
    fn an_empty_passphrase_is_not_sent() {
        let now = Instant::now();
        let mut s = WindowState::default();
        s.apply(state(true, vec![]), now);
        s.unlock(SecretText::new(""));
        assert!(s.take_outbox().is_empty());
        s.unlock(SecretText::new("horse"));
        assert!(matches!(
            s.take_outbox().as_slice(),
            [FromPage::Unlock { .. }]
        ));
    }

    #[test]
    fn a_received_file_can_be_saved_and_says_where() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.apply(
            ToPage::Revealed {
                handle: "deploy-key".into(),
                fields: value("…"),
            },
            now,
        );
        assert!(matches!(
            s.reveal,
            Some(Reveal::Shown {
                saves_file: true,
                ..
            })
        ));
        s.save_revealed_file();
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::SaveFile {
                handle: "deploy-key".into()
            }]
        );
        s.apply(
            ToPage::FileSaved {
                handle: "deploy-key".into(),
                path: "/tmp/deploy-key".into(),
            },
            now,
        );
        assert!(
            matches!(&s.reveal, Some(Reveal::Shown { saved_to: Some(p), .. }) if p == "/tmp/deploy-key")
        );
        // With the dialog gone, at the foot of the window.
        s.close_reveal();
        s.apply(
            ToPage::FileSaved {
                handle: "deploy-key".into(),
                path: "/tmp/x".into(),
            },
            now,
        );
        assert_eq!(s.toast.as_ref().unwrap().0, "Saved deploy-key to /tmp/x.");
    }

    #[test]
    fn an_update_asked_before_the_window_showed_waits_in_its_dialog() {
        let now = Instant::now();
        let mut s = WindowState::default();
        s.apply(
            ToPage::UpdateAsk {
                version: "2.0.1".into(),
                notes_url: "https://example.test/notes".into(),
            },
            now,
        );
        s.apply(state(false, vec![]), now);
        assert_eq!(s.update_dialog.as_ref().unwrap().version, "2.0.1");
        assert!(s.busy());
        s.install_update();
        s.install_update();
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::InstallUpdate {
                version: "2.0.1".into()
            }]
        );
        s.close_update();
        assert!(s.update_dialog.is_some(), "not while it runs");
        s.apply(
            ToPage::UpdateResult {
                kind: UpdateKind::Install,
                ok: false,
                message: "No space.".into(),
            },
            now,
        );
        assert_eq!(
            s.update_dialog.as_ref().unwrap().error.as_deref(),
            Some("No space.")
        );
        s.close_update();
        assert!(s.update_dialog.is_none());
    }

    #[test]
    fn a_failed_check_is_said_at_the_foot_unless_settings_shows_it() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.check_updates();
        s.check_updates();
        assert_eq!(s.take_outbox(), vec![FromPage::CheckUpdates]);
        s.apply(
            ToPage::UpdateResult {
                kind: UpdateKind::Check,
                ok: false,
                message: "Offline.".into(),
            },
            now,
        );
        assert!(!s.checking);
        assert_eq!(s.toast.as_ref().unwrap().0, "Offline.");
        s.go(Screen::Settings);
        s.check_updates();
        s.apply(
            ToPage::UpdateResult {
                kind: UpdateKind::Check,
                ok: false,
                message: "Offline.".into(),
            },
            now,
        );
        assert!(s.toast.is_none());
        assert!(s.checked.as_ref().is_some_and(|c| !c.ok));
    }

    #[test]
    fn the_share_dialog_sends_once_and_shows_its_result() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.open_share(ShareStep::Send);
        s.submit_share(FromPage::SendShare {
            request: "kv-request:v1:x".into(),
            handle: String::new(),
            name: String::new(),
            from: String::new(),
            note: String::new(),
        });
        assert!(s.take_outbox().is_empty(), "no handle picked");
        assert!(s.share.as_ref().unwrap().error.is_some());
        let send = FromPage::SendShare {
            request: "kv-request:v1:x".into(),
            handle: "openrouter".into(),
            name: String::new(),
            from: "ana".into(),
            note: String::new(),
        };
        s.submit_share(send.clone());
        s.submit_share(send.clone());
        assert_eq!(s.take_outbox(), vec![send]);
        s.apply(
            ToPage::Shared {
                result: ShareDone::Sealed {
                    share: "kv-share:v1:y".into(),
                    safety_code: "4821".into(),
                    to: "ben".into(),
                    asked_for: "the staging DB".into(),
                },
            },
            now,
        );
        let result = s.share.as_ref().unwrap().result.as_ref().unwrap();
        assert_eq!(result.output, "kv-share:v1:y");
        assert!(result.about.starts_with("Send this back to ben."));
        assert!(result.about.ends_with("They asked for: the staging DB"));
        // A request step's message does not fit the send step.
        s.close_share();
        s.open_share(ShareStep::Receive);
        s.submit_share(FromPage::RequestShare {
            note: String::new(),
            from: String::new(),
        });
        assert!(s.take_outbox().is_empty());
    }

    #[test]
    fn import_and_file_previews_hold_names_never_values() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.apply(
            ToPage::ImportPreview {
                file_name: ".env".into(),
                name: "app".into(),
                format: "dotenv".into(),
                vars: vec![ImportVar {
                    name: "API_KEY".into(),
                    risky: false,
                    keep: true,
                }],
                notes: Vec::new(),
            },
            now,
        );
        s.save_import(" app ", vec!["API_KEY".into()]);
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::ImportSave {
                name: "app".into(),
                keep: vec!["API_KEY".into()]
            }]
        );
        s.apply(
            ToPage::ImportError {
                message: "Name taken.".into(),
            },
            now,
        );
        assert!(
            s.import
                .as_ref()
                .is_some_and(|i| !i.saving && i.error.is_some())
        );
        s.close_import(true);
        assert_eq!(s.take_outbox(), vec![FromPage::ImportCancel]);
        // An error with no import on show is said at the foot.
        s.apply(
            ToPage::ImportError {
                message: "Too big.".into(),
            },
            now,
        );
        assert_eq!(s.toast.as_ref().unwrap().0, "Too big.");

        s.apply(
            ToPage::FilePreview {
                file_name: "id_ed25519".into(),
                name: "deploy-key".into(),
                size: 411,
                fingerprint: "ab12".into(),
                scrubbed: true,
                notes: Vec::new(),
            },
            now,
        );
        s.apply(
            ToPage::FileAdded {
                name: "deploy-key".into(),
                warnings: vec!["Allow a program.".into()],
            },
            now,
        );
        assert!(s.file.is_none());
        assert_eq!(
            s.toast.as_ref().unwrap().0,
            "Saved deploy-key. Allow a program."
        );
    }

    #[test]
    fn remove_asks_first() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.toggle_row_menu("openrouter");
        assert_eq!(s.row_menu.as_deref(), Some("openrouter"));
        s.confirm_remove("openrouter");
        assert!(s.row_menu.is_none());
        assert!(s.take_outbox().is_empty());
        s.confirmed();
        assert_eq!(
            s.take_outbox(),
            vec![FromPage::Remove {
                name: "openrouter".into()
            }]
        );
        assert!(s.confirm.is_none());
    }

    #[test]
    fn quit_on_the_window_asks_first_as_in_1_9() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.ask_quit();
        assert!(s.take_outbox().is_empty(), "nothing until it is confirmed");
        assert_eq!(
            s.confirm.as_ref().map(|c| c.title.as_str()),
            Some("Quit kv tray?")
        );
        s.cancel_confirm();
        assert!(s.take_outbox().is_empty());
        s.ask_quit();
        s.confirmed();
        assert_eq!(s.take_outbox(), vec![FromPage::Quit]);
    }

    #[test]
    fn a_closed_window_drops_its_dialogs_without_telling_the_tray() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.apply(
            ToPage::Form {
                view: forms::describe(&forms::Form::new(
                    "Policy",
                    vec![Field::text("hosts", "Hosts")],
                )),
            },
            now,
        );
        s.ask_quit();
        s.window_closed();
        assert!(s.form.is_none() && s.confirm.is_none());
        // The tray dropped them itself on WindowClosed.
        assert!(s.take_outbox().is_empty());
    }

    #[test]
    fn a_press_outside_closes_the_row_menu_and_its_own_button_does_not_reopen_it() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.toggle_row_menu_at("aws", now);
        // The press on aws's own ⋯: it closes on the press...
        s.row_menu_pressed_out(now);
        assert!(s.row_menu.is_none());
        // ...and the click that follows does not open it again.
        s.toggle_row_menu_at("aws", now + Duration::from_millis(100));
        assert!(s.row_menu.is_none());
        // A later click, or another row's, opens one.
        s.toggle_row_menu_at("aws", now + Duration::from_secs(2));
        assert_eq!(s.row_menu.as_deref(), Some("aws"));
        s.row_menu_pressed_out(now);
        s.toggle_row_menu_at("pg", now + Duration::from_millis(100));
        assert_eq!(s.row_menu.as_deref(), Some("pg"));
    }

    #[test]
    fn a_copy_button_says_how_the_copy_went_for_a_moment() {
        let now = Instant::now();
        let mut s = unlocked(now);
        s.copy_text("share-output", "kv-share:v1:abc");
        assert_eq!(
            s.copy_says("share-output", "Copy", now),
            "Copy",
            "no answer yet"
        );
        s.apply(ToPage::Copied { done: true }, now);
        assert_eq!(s.copy_says("share-output", "Copy", now), "Copied");
        assert_eq!(s.copy_says("share-code-0", "Copy code", now), "Copy code");
        s.tick(now + COPY_SAID_FOR);
        assert_eq!(
            s.copy_says("share-output", "Copy", now + COPY_SAID_FOR),
            "Copy"
        );
        s.copy_text("share-output", "kv-share:v1:abc");
        s.apply(ToPage::Copied { done: false }, now);
        assert_eq!(s.copy_says("share-output", "Copy", now), "Not copied");
    }
}
