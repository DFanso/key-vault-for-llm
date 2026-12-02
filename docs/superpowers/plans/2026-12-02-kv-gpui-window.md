# kv 2.0 GPUI window: implementation plan

**Goal:** kv tray's window is drawn by kv in GPUI with gpui-kit instead of a
wry web page, on macOS, Windows and now Linux. It looks and behaves like
1.9.6, and kv has no HTML, JS or CSS left.

**Spec:** `docs/superpowers/specs/2026-12-02-kv-gpui-window-design.md`
(approved by Leo; the spike results are in §9.1).

**Branch and PR:** `feat/gpui-window` off main, with one PR to main. That
PR holds the screenshots of every screen next to the 1.9.x ones. Commits
are authored by DFanso, with no AI attribution. Nothing merges without
Leo's go.

**Architecture:**

- `tray::worker`, `tray::model`, `tray::notices`, `kv::forms`, `client`,
  `device` and `update` stay as they are.
- `tray::ui` becomes a GPUI application. It owns the tray icon: on the
  main thread on macOS and Windows, on a GTK thread on Linux. The window's
  views live in a new `tray::gui` module.
- The worker's `ToPage` and `FromPage` values pass as Rust values over
  channels, not JSON.

## Global constraints

- **Pins:** `gpui = { package = "gpui-pre", version = "=0.3.15" }`,
  `gpui_platform = { package = "gpui-pre-platform", version = "=0.3.15",
  default-features = false, features = [...] }`, and
  `gpui-component = { version = "=0.12.0", default-features = false,
  features = ["gpui-pre"] }`.
  - No other gpui-kit feature is enabled.
  - They are bumped only together, by their own PR (design §7).
- **Platform features:** `font-kit` on macOS; `x11` and `wayland` on Linux;
  none on Windows. No `runtime_shaders`: Metal shaders are precompiled.
- **MSRV:** `rust-version` becomes what gpui-pre 0.3.15 needs, 1.100. CI's
  `msrv` job uses that toolchain.
- **GUI dependencies** are target-specific to macOS, Windows and Linux.
  The `kv` crate has no other targets, so they are effectively always on.
  That is Leo's decision: one binary.
- **No network or keyring use from the UI.** No `cx.http_client()` and no
  `ImageSource::Uri`; a test greps `src/tray` for both.
- **Agent text is shown as given** (already `printable`), with the page's
  cut lengths. No markup parsing of any agent string (no markdown,
  no links).
- **The worker's tests (`tray_worker.rs`, 54 tests) must keep passing
  unchanged.** If one needs a change, stop and ask.
- **Every task ends with:** `cargo fmt --all --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings`, and
  `cargo test --workspace --locked` green on the VM (Linux), then pushed so
  CI covers macOS and Windows.

## Task 1: toolchain, dependencies, CI and supply-chain checks

Files: `Cargo.toml`, `crates/kv/Cargo.toml`, `Cargo.lock`, `deny.toml`
(new), `script/check-gpui-snapshot.sh` (new), `.github/workflows/ci.yml`,
`dist-workspace.toml`.

- [ ] Raise `rust-version` to 1.100. Point the `msrv` job at `"1.100"`.
- [ ] Add the pinned GPUI and gpui-kit dependencies, plus `gtk = "0.18"` on
  Linux. Move `tray-icon` to every desktop target (it is macOS/Windows
  today).
- [ ] CI: an apt step on the ubuntu jobs (`libgtk-3-dev
  libayatana-appindicator3-dev libxkbcommon-dev libxkbcommon-x11-dev
  libwayland-dev libfontconfig-dev libxdo-dev`, and `xvfb
  mesa-vulkan-drivers` for the smoke test). The same packages go in the
  `databases` and `msrv` jobs, since they build kv.
- [ ] `dist-workspace.toml`: `[dist.dependencies.apt]` with the same `-dev`
  packages. `dist plan` must still list the same five targets and runners.
- [ ] `deny.toml`: crates.io only; licenses as today plus what GPUI
  brings, each one listed; advisories deny, with the glib 0.18 advisory
  ignored and the reason written down. A `cargo deny check` job in CI.
- [ ] `script/check-gpui-snapshot.sh`: for each `gpui-pre-*` crate in
  Cargo.lock, download the crate, read the Zed commit from its
  description, fetch that commit's matching crate directory from
  github.com/zed-industries/zed, and diff, allowing only the package
  renames. A CI job runs it when Cargo.lock changes.
  - Test: the script passes at 0.3.15.
  - Test: it fails on a crate with one added line (a local fixture).
- [ ] Linux CI: a test that `ldd target/debug/kv` lists libgtk-3 and libxcb.
  It documents the one-binary decision, so a change to it is deliberate.

## Task 2: the app shell: GPUI loop, tray icon, channels

Files: `crates/kv/src/tray/ui.rs` (rewritten), `crates/kv/src/tray/gui/mod.rs`
(new), `crates/kv/src/tray/gui/flyout.rs` (new), `crates/kv/src/tray.rs`.

- [ ] Replace the tao `EventLoop` with `gpui_platform::application()`:
  - `QuitMode::Explicit`;
  - `ActivationPolicy::Accessory` on macOS;
  - a panic hook that reports and exits non-zero.
- [ ] Tray icon:
  - macOS and Windows: built inside `run`, kept in the app state for its
    whole life, with `with_menu_on_left_click(false)`;
  - Linux: a GTK thread runs `gtk::init`, builds the icon and runs
    `gtk::main`; model updates for the icon and menu reach that thread
    through a glib channel.
- [ ] `UiEvent` replaces tao's `Message`: model, page, show, hide, expand,
  quit and the rest. The `System` desktop sends into an async channel,
  and a GPUI foreground task drains it.
- [ ] Tray clicks and menu events go into the worker's action channel, as
  today.
- [ ] `FlyoutState` (pure): open, closed, recently hidden at an instant.
  `click(now)` decides between open and hide, keeping kv 1.9's "a click
  this soon after a hide is the same click" guard; `blur(now, stays)`
  hides unless `Stays` holds.
  - Unit tests: a click while open hides; a click right after a blur-hide
    stays hidden; a click later opens; `Stays` blocks a blur-hide.
- [ ] Placement:
  - macOS: kv 1.9's `place_on_mac` moved over (pointer, `visibleFrame`,
    top-left conversion), returning GPUI's logical `Point`;
  - Windows: kv 1.9's `place` moved over, in logical pixels.
  - Unit tests for both maths, as pure functions of the screen and the
    anchor.
- [ ] Windows: kind `PopUp` for the flyout and `Normal` for the full
  window, with `app_id = "kv"`. Raising activates the app first. A closed
  window is reopened from a fresh handle.
- [ ] Linux:
  - `kv tray` is enabled in `tray.rs` (no more "macOS and Windows only");
  - with neither `DISPLAY` nor `WAYLAND_DISPLAY`, it says "kv tray needs a
    desktop session" and exits 1;
  - no flyout: the icon's menu carries the model's items plus Open kv….
- [ ] At the end of this task the window is an empty `KvWindow` that says
  only "kv" (screens come next). The tray menu and every action from it
  work as in 1.9.

## Task 3: the theme and the icons

Files: `crates/kv/src/tray/gui/theme.rs`, `crates/kv/src/tray/gui/icons.rs`,
`crates/kv/assets/icons/*.svg` (new).

- [ ] `KvTheme { light, dark }`: one field per `app.css` token (66),
  holding the same hex values, plus the radii, spacing and font sizes the
  CSS uses.
  - Test, while `app.css` still exists: every `--token` in `app.css`'s
    light and dark blocks has a field with the same value. The test goes
    with `app.css` in Task 13; the values stay.
- [ ] Map `KvTheme` onto gpui-component's `Theme` (background, foreground,
  border, primary, muted, danger…). Follow the system appearance unless
  `Theme::Light` or `Theme::Dark` is set.
- [ ] Lucide SVGs: taken from `app.css`'s data URIs into `assets/icons/`,
  with the ISC notice kept. An embedded `AssetSource`; `Icon::Name` per
  glyph, drawn in the text colour.

## Task 4: the window's view state

Files: `crates/kv/src/tray/gui/state.rs`.

- [ ] `WindowState`: what `app.js` keeps in `page`.
  - `apply(&mut self, ToPage)` for every `ToPage` variant.
  - Each user action builds the `FromPage` to send.
  - Holds no `SecretText` beyond what a dialog is showing (a revealed
    value or a share); `Hidden` and `Blurred` clear it.
- [ ] Unit tests:
  - the unlock screen whenever `State.locked`;
  - tab switching;
  - forms from `describe`, with no text in secret fields;
  - messages on the right card (`request: Some(id)`);
  - revealed values cleared on hide;
  - an update ask that arrives before the page is shown.

## Task 5: unlock, and Secure Event Input

Files: `crates/kv/src/tray/gui/unlock.rs`, `crates/kv/src/tray/secure_input.rs`
(macOS).

- [ ] The unlock screen as in `tray-unlock.png`:
  - a masked `Input` with no show toggle;
  - Enter or Unlock sends `FromPage::Unlock { passphrase }`, and the field
    clears;
  - the device button (Touch ID / Windows Hello) when a device is set up;
  - the error line under the field.
- [ ] macOS `secure_input`: `EnableSecureEventInput` while the passphrase
  field has focus; `Disable…` on blur, hide and quit, with a count so
  nested enables balance.
- [ ] GPUI tests (`#[gpui::test]`):
  - typing then Enter sends `Unlock` with that text, and the field is
    empty after;
  - copy and cut on the field put nothing on the clipboard;
  - the device button sends `DeviceUnlock`.

## Task 6: the flyout menu and Home

Files: `crates/kv/src/tray/gui/menu.rs`, `crates/kv/src/tray/gui/home.rs`.

- [ ] The small menu (`tray-menu.png`): what is waiting, Open kv, Lock or
  Unlock, Start at login, Quit, and the update line. Esc and a second
  click hide it.
- [ ] Home (`tray-home.png`): the waiting summary, handle and share
  numbers, quick actions, latest activity (audit), and the lock countdown
  in the brand text, as in 1.9.3+.
- [ ] GPUI tests: each menu item sends its `FromPage`, and Open kv sends
  `Expand`.

## Task 7: Approvals

Files: `crates/kv/src/tray/gui/approvals.rs`.

- [ ] Cards as in `tray-approvals.png`: agent, tool, handles, detail, cwd,
  env vars, header names, body preview, and time left. The buttons are
  Allow once, Allow for this session (only when `can_grant`), Deny, and
  Deny and block.
- [ ] Cut lengths: 300 for detail, cwd and headers; 200 for a body. Long
  unbroken strings wrap.
- [ ] GPUI tests:
  - each button sends the right `Decide`;
  - no session button without `can_grant`;
  - agent text with RLO, LRI and ZWJ characters and a 10 kB string
    renders without a panic, and is cut to the lengths above.

## Task 8: Handles, forms and handle requests

Files: `crates/kv/src/tray/gui/handles.rs`, `crates/kv/src/tray/gui/form.rs`,
`crates/kv/src/tray/gui/dialogs.rs`.

- [ ] The handles list (`tray-handles.png`) with its ⋯ menu: Show, Edit,
  Policy, Remove (with a confirm dialog). Agents' handle requests sit at
  the top, with Fill in and Dismiss.
- [ ] The new-handle kind picker (`tray-new-handle.png`) and the form
  (`tray-new-handle-form.png`), drawn from `forms::describe`. Each field
  kind maps to an input, a masked input, a select or a toggle. Conditions
  and hints work as in the page. Values go back through `SubmitForm`;
  secret fields become `SecretText` at once and are cleared after a
  submit.
- [ ] Reveal dialog: `RevealAsk` (passphrase or device), then
  `HandleRevealed`. Copy goes through `FromPage::Copy`, so the clipboard
  clearing in `tray::clipboard` still applies. On Linux, copy uses GPUI's
  clipboard, through a new `Desktop::copy` implementation, with the same
  clearing.
- [ ] GPUI tests:
  - a form from `describe` and submitted gives the same `Effect` as the
    TUI (reusing the forms tests' expectations);
  - a validation `FormError` shows beside the form;
  - Remove asks first.

## Task 9: import and file handles

Files: `crates/kv/src/tray/gui/import.rs`, `crates/kv/src/tray/gui/file.rs`.

- [ ] Import: GPUI's `prompt_for_paths` (the system panel; the desktop
  portal on Linux). Then `ImportFile` with the text, the preview with
  ticks (`ImportPreview`), Save and Cancel. `Picking` is sent while the
  panel is open, so the flyout stays.
- [ ] File handle: the same for `FileRead`, `FileSave`, `FileCancel`. Save
  a received file: `prompt_for_new_path`, then `SaveFile`, then
  `ShowSaved`.
- [ ] Linux without a portal: the window says the file panel could not
  open.
- [ ] Tests: the state flows (preview, then save, then imported; then
  cancel), with fake paths.

## Task 10: Shares

Files: `crates/kv/src/tray/gui/shares.rs`.

- [ ] Shares tab (`tray-shares.png`): open requests, received and sent
  records. The share dialog covers request, send (paste a code) and
  receive (paste a share), with each one's result (code and safety code,
  sealed share, saved handle).
- [ ] Received file shares can be saved, and records can be forgotten.
- [ ] Tests: each action sends the right `FromPage`, and `ShareError`
  shows in the dialog.

## Task 11: Audit and Settings

Files: `crates/kv/src/tray/gui/audit.rs`, `crates/kv/src/tray/gui/settings.rs`,
`crates/kv/src/tray/login.rs`.

- [ ] Audit tab (`tray-audit.png`): the entries as in 1.9.
- [ ] Settings (`tray-settings.png`): theme (System, Light, Dark), Start at
  login, update checks, and the update dialog (`UpdateAsk`,
  `InstallUpdate`, `UpdateResult`, OpenNotes).
- [ ] `login.rs` on Linux: an XDG autostart file
  (`~/.config/autostart/kv-tray.desktop`, `Exec=<kv path> tray`).
  - Tests: on, then off, then is_on, under a temp HOME.

## Task 12: Linux finish

Files: `crates/kv/src/tray/ui.rs`, `crates/kv/tests/tray_linux_smoke.rs` (new),
`.github/workflows/ci.yml`.

- [ ] `can_notify()` is false on Linux: the daemon keeps posting through
  D-Bus.
- [ ] Plain GNOME with no StatusNotifierWatcher on the session bus: `kv
  tray` opens the window at start. The check is one D-Bus `NameHasOwner`
  call for `org.kde.StatusNotifierWatcher`, through zbus, already in the
  tree.
- [ ] Smoke test, Linux CI only, `#[ignore]` unless `KV_GUI_SMOKE=1`:
  - start a test daemon and `kv tray` under Xvfb with lavapipe;
  - drive "Open kv" through the menu action;
  - take a screenshot and check the window area is not blank;
  - quit.

## Task 13: remove the web page

Files: `crates/kv/src/tray/page/` (deleted), `crates/kv/src/tray/ui/webview.rs`
(deleted), `crates/kv/src/tray/window.rs`, `crates/kv/src/tray/ui/notices.rs`,
`crates/kv/Cargo.toml`, the tests for the page.

- [ ] Delete `page/` and `webview.rs`, and drop `wry` and `tao`.
- [ ] `window.rs` keeps `Tab`, `Theme` (with serde, for the theme file),
  `FormRequest`, `Stays`, `FromPage` and `ToPage`. It drops the asset
  server, CSP, `is_page_url`, `script()` and the JSON tags.
- [ ] Delete the page tests (innerHTML/eval/CSP) and the JSON round-trip
  tests; add the grep test for `http_client` / `ImageSource::Uri`.
- [ ] kv.app's helper (`ui/notices.rs`): its tao loop becomes an
  `NSApplication` run through objc2 (accessory policy, quits when stdin
  closes).
  - Test: the existing helper message tests still pass.
  - By hand: the notification buttons still answer.
- [ ] `cargo tree -i glib`: only through `tray-icon` and `gtk`, as the
  design says.

## Task 14: docs, screenshots, PR

- [ ] README:
  - Install: Rust 1.100 for `cargo install`; Windows no longer needs
    WebView2.
  - New "Linux prerequisites": the apt and dnf lines, and that every
    command needs them.
  - Linux tray: GNOME's AppIndicator extension, the Hyprland and sway
    float rules, the X11 keyboard caveat, the libayatana warning.
- [ ] `install-success-msg`: as Leo chooses (design §4.6).
- [ ] Screenshots of every screen in light and dark, on macOS (Leo's Mac
  or the CI runner) and on Linux X11 (Xvfb), each next to the 1.9.x
  image in the PR body.
- [ ] Open the PR with the release notes draft from design §11, CI green on
  all jobs. Send the coordinator the head and the run.

## Hand checks before the release (Leo and the coordinator)

- **macOS:**
  - every screen in light and dark against `docs/images/tray-*.png`;
  - Touch ID and passphrase unlock;
  - the flyout under the icon, toggling on a second click;
  - a right click for the menu;
  - Open kv raises the window and reopens it after a close;
  - Secure Event Input on in the passphrase field
    (`ioreg -l -w 0 | grep kCGSSessionSecureInputPID`);
  - the notification buttons (kv.app);
  - an update offer;
  - VoiceOver labels.
- **Windows:** the same with Hello, on a real desktop (not yet seen by
  hand).
- **Linux (Hyprland, and an X11 desktop):**
  - the tray menu and every action;
  - typing into the passphrase field;
  - the forms, import through the portal, and shares;
  - the float rule;
  - Start at login.
- **Each form**, including Fill in from a real `request_handle`, answering
  from a card, and lock from the window and from elsewhere.
