# kv 2.0: kv tray's window in GPUI with gpui-kit (design)

Status: approach approved by Leo on 2026-12-02 (answers in §0), including
one `kv` binary on Linux. Spike (step 0) done on 2026-12-02; its results
are in §9.1. Next is the
spike (§9, step 0); no port work before its results are reported.
Base: main at 66a6284 (1.9.5). Ships as 2.0.0, after 1.9.6.

## 0. Leo's answers, and what is still open

1. **MSRV goes to the newest stable Rust (1.100 today) and keeps tracking
   it. Approved.** gpui-pre 0.3.15 uses `trim_prefix_suffix` and fails to
   build on every Rust from 1.90 to 1.99; I checked each toolchain. The
   workspace `rust-version` becomes whatever the pinned snapshot needs, and
   the CI `msrv` job tests that floor. The README's "Rust 1.90 or later"
   changes with it.
2. **gpui-kit's supply chain: accepted, with the mitigations in §7.** §7
   also says plainly what the pins do and do not protect against.
3. **A bigger download: agreed.** A probe with only a window, a masked
   password field and a button is 29 MB stripped (thin LTO, Linux x86_64)
   and 7.2 MB as .xz. With the tray icon and GTK it is 44 MB stripped.
   kv 1.9.5's whole release archive is 4.7 to 5.3 MB (macOS, Linux) and
   7.4 MB (Windows). Expect roughly 10 to 14 MB per archive; the spike
   measures it per target.
4. **Linux is supported: X11 and Wayland, x86_64 and arm64, as one `kv`
   binary.** The probe results are in §4.5, and the packaging in §4.6.
   Leo decided against a separate `kv-tray` binary. Linux ships one `kv`,
   as macOS and Windows do, and lists the GUI libraries as prerequisites
   the user installs.

   **The consequence, stated plainly:** on Linux every kv command needs
   those libraries present, headless servers and containers included. That
   covers `kv daemon`, `kv mcp`, `kv --version` and every other CLI command,
   not only `kv tray`.
   - The binary links GTK 3 and its stack (glib, gdk, cairo, pango, atk),
     `libxcb`, `libxkbcommon`, `libxkbcommon-x11` and `libwayland-client`.
   - If any of them is missing, kv does not start, and the error comes from
     the dynamic loader, not from kv. The spike shows it in a bare
     `debian:12-slim` container:

     ```text
     /kv: error while loading shared libraries: libxcb.so.1: cannot open shared object file: No such file or directory
     ```

     That is exit code 127, before any of kv's code runs.

No decision needed, but Leo should know:

- **The glib alert (GHSA-wrw7-89jp-8q8g, glib 0.18) does not go away, and
  on Linux glib is now really built.** It comes from `tray-icon` through
  `libappindicator` and `muda`, and from `tao`. GPUI and gpui-kit have no
  tray icon, so `tray-icon` stays. With Linux supported, kv links glib
  0.18 on Linux. kv still never calls the affected `VariantStrIter`, so the
  alert stays not-affected, but it is no longer "not even compiled".
- **Windows no longer needs WebView2.** GPUI on Windows draws with
  Direct3D 11 (feature level 10.1 or higher), with no software fallback.
  Without such a GPU there is no window, a notification says why, and the
  menu keeps working: the same handling as a missing WebView2 today.

## 1. Intent

Leo wants kv's tray window rewritten in Rust with GPUI, Zed's UI framework,
using longbridge's gpui-kit (`gpui-component`) for its widgets. After the
rewrite, kv has no HTML, JS or CSS. The window must look and behave as it
does in 1.9.6: same screens, same layout, same colours in light and dark
mode. kv tray and its window also come to Linux.

## 2. Goals and non-goals

Goals:

- Every feature of the 1.9.6 window works in the GPUI window, on macOS,
  Windows and Linux: unlock (Touch ID, Windows Hello or the passphrase;
  passphrase only on Linux); the flyout menu (macOS and Windows; §4.5 for
  Linux); Home; Approvals; Handles (add, edit, policy, remove, show value,
  fill in or dismiss a handle request, import a .env/JSON file, add a file
  handle); Shares (request, send, receive, save a received file); Audit;
  Settings (theme, start at login, updates); notices; and the update
  confirmation.
- Screens match docs/images/tray-*.png in light and dark mode.
- The worker, the daemon and kv's protocols do not change. Only the page
  side of the window protocol is replaced (§5).
- Every security property in §6 is kept, or its Linux limit is stated.
- CI is green on Linux, macOS and Windows, plus MSRV and databases.

Non-goals:

- New window features, or a redesign. Visual changes go in later PRs.
- Notification buttons on Linux. The daemon keeps posting plain
  notifications there through D-Bus, as today.
- Touch ID-like device unlock on Linux.
- Replacing `tray-icon`, or the kv.app notification helper's job (§4.4).
- `kv tui`, which stays as it is.

## 3. Approaches

| | A. gpui-kit on gpui-pre (pick) | B. Plain GPUI, our own widgets | C. Keep wry |
|---|---|---|---|
| Source of GPUI | gpui-pre =0.3.15 (one publisher, weekly Zed snapshots) | the same, or Zed through a git pin | none |
| Text input, IME, selection | gpui-component Input: masked mode, IME through GPUI's input handler, keeps a masked value off the clipboard | write our own (a lot of code to get right) | WebKit / WebView2 / WebKitGTK |
| Widgets the design needs | all present | all ours | HTML |
| Work | medium | large | none |
| Meets "no HTML/JS/CSS" | yes | yes | no |

A is picked and approved. Zed's own `gpui` on crates.io (0.2.2, October
2025) no longer builds: its `xattr 0.2.3` fails against today's `libc`.
gpui-component can't use a git pin of Zed either, because types from two
`gpui` crates don't mix.

## 4. Architecture

### 4.1 What stays

- `tray::worker` and everything under it, and the `Desktop` trait, apart
  from the page messages becoming plain Rust values (§5).
- `tray::model`, `tray::notices` and their tests.
- `kv::forms`, shared with `kv tui`. The views draw what `describe` returns
  and send values back for `fill` and `submit`.
- The control-socket client and its peer check, device unlock, update and
  login code.
- `tray-icon` for the icon and its menu.

### 4.2 The event loop

GPUI owns the main thread's loop: `gpui_platform::application().run(..)`
runs `NSApplication` on macOS, a Win32 message loop on Windows, and a
calloop loop over X11 or Wayland on Linux.

- **macOS and Windows:** `tray-icon` needs only a native loop on the thread
  that created it (an `NSStatusItem`, or a hidden message window).
  - The `TrayIcon` is created inside `run`, on the main thread.
  - Its event handlers push into a channel, which a GPUI foreground task
    drains into `Action`s.
  - macOS uses `ActivationPolicy::Accessory` (no Dock icon), and a quit
    mode that keeps running with no window open.
- **Linux:** `tray-icon` needs GTK's own main loop on the thread that
  created it, and that thread need not be the main one. So `kv tray` on
  Linux starts a thread that calls `gtk::init()`, builds the icon and runs
  `gtk::main()`. Menu events cross to GPUI through the same kind of
  channel. Shown working in the probe (§4.5).
- **The worker** keeps its own tokio runtime and thread. Its `Desktop`
  sends models and `ToPage` values to the UI through a channel that a
  foreground task drains.
- `tao` and `wry` are removed.

Running GPUI and `tray-icon` in one loop on macOS and Windows is the main
risk, and the first thing the spike checks (§9, step 0).

### 4.3 The window

- **The flyout (macOS and Windows):** a small window beside the icon
  (`WindowKind::PopUp`), placed from the icon rectangle `tray-icon`
  reports, as `webview::Anchor` does now. It hides when it loses focus
  unless one of `window::Stays` holds: a device prompt, a file panel, or a
  form. "Open kv" grows it into the full window.
- **The full window:** a normal window with kv's title area, at today's
  size limits.
  - **Changed after the Mac hand check (2026-12-03, Leo):** on macOS and
    Windows it is 1.9.6's popup again: no frame, 800x600, placed under the
    icon as the flyout is, hidden on a click elsewhere unless `Stays`
    holds (a dialog, the file panel, a device prompt, or the user moved
    it by its top bar), and hidden by a click on the icon or Esc. Hiding
    does not tell the worker the window closed, as in 1.9. Linux keeps an
    ordinary titled window, which the compositor places.
- **Root view:** `KvWindow` holds what `app.js` keeps in `page`:
  - screen, tab, menu mode, theme;
  - the overview, audit entries, the open form, dialogs, messages, update
    state.

  It renders through gpui-component's `Root`, which dialogs and popovers
  need.
- **Theme:** the 66 colour tokens in `app.css`, each with a light and a
  dark value, become a `KvTheme`. It is applied to gpui-component's theme
  and used by our own elements. It follows the system unless Settings
  picks Light or Dark.
- **Icons and fonts:** the page's Lucide icons, inline SVG masks in
  `app.css` today, become the same SVGs embedded in the binary and drawn
  in the text colour. Text uses the system UI font.
- **Screens:** the unlock form, Home, Approvals, Handles (with each
  handle's ⋯ menu: show, edit, policy, remove; handle requests; import; a
  file handle), Shares, Audit and Settings. Then the page's dialogs: form
  (the new-handle kind picker and form, from `kv::forms`), share, import,
  file, confirm, update and reveal. Each becomes a view with the same
  layout and the same text.

### 4.4 kv.app's notification helper (macOS)

`kv tray-notices` runs a small `tao` loop of its own inside kv.app. It moves
to a plain `NSApplication` loop through `objc2`, which kv already depends
on. Its behaviour and messages don't change.

### 4.5 Linux

What the probes on this VM (Ubuntu 26.04, x86_64) showed, with gpui-pre
0.3.15, gpui-component 0.12.0 and tray-icon 0.26:

- **X11 works:**
  - Under Xvfb with software Vulkan (Mesa lavapipe), the GPUI window
    rendered, and the masked field showed seven dots after
    `xdotool type hunter2`.
  - The tray icon came up on its GTK thread, through
    libayatana-appindicator, in the same process.
  - GPUI's Linux renderer is wgpu, trying Vulkan and then OpenGL, so
    machines without a Vulkan driver still draw.
- **Wayland:**
  - GPUI has a native Wayland backend, picked when `WAYLAND_DISPLAY` is
    set.
  - Under a headless Weston, which has no input seat, it panicked
    ("Wayland compositor does not provide wl_seat") rather than returning
    an error. A real desktop session always has a seat.
  - kv must not let GPUI panic. `kv tray` checks for a display and
    reports one it can't use as an error, before starting GPUI.
  - Wayland is checked on a real desktop in the spike.
  - The tray icon on Wayland is the same StatusNotifierItem, over D-Bus.
- **No display:** GTK fails cleanly, but GPUI quietly falls back to a
  headless platform and opens nothing. `kv tray` with no display says
  "kv tray needs a desktop session" and exits non-zero.
- **The tray icon** is a StatusNotifierItem through libayatana-appindicator
  (GTK 3).
  - It shows on KDE, Xfce, Cinnamon, MATE and Ubuntu's GNOME, which ships
    the AppIndicator extension.
  - Plain GNOME (Fedora's, for one) shows no tray icons without that
    extension. There, `kv tray` opens kv's window at start, so the window
    is still reachable, and the README names the extension.
- **No flyout on Linux.** An AppIndicator icon has no click events and no
  position: a click always opens its menu. On Linux the menu is the
  icon's GTK menu:
  - Open kv…;
  - Unlock… or Lock kv;
  - the waiting requests with their answers, as the macOS and Windows
    menu has them;
  - Start at login;
  - Quit kv tray.

  "Open kv…" opens the full window. Wayland gives no global window
  position anyway.
- **Unlock is passphrase only.** There is no Touch ID or Hello equivalent
  on Linux.
- **Start at login** writes `~/.config/autostart/kv-tray.desktop` (XDG
  autostart). This is new code in `tray::login`.
- **File dialogs** (import, file handle, save) go through GPUI's prompts,
  which use the XDG desktop portal (`ashpd`). Without a portal, the window
  says it can't open a file panel. The spike checks how GPUI behaves on a
  bare X11 session.
- **Notifications:** as today. The daemon posts through D-Bus (notify-rust),
  and the tray takes no outbox on Linux, since it has no buttons.
- **Libraries kv needs at run time on Linux** (Debian/Ubuntu names; every
  kv command needs them, see §0 and §4.6):
  - `libgtk-3-0`;
  - `libayatana-appindicator3-1`, or `libappindicator3-1`;
  - `libxkbcommon0`, `libxkbcommon-x11-0`, `libxcb1`;
  - `libwayland-client0`;
  - `libvulkan1` and a Vulkan driver (`mesa-vulkan-drivers`), or OpenGL
    through Mesa;
  - fontconfig and fonts.

  The README lists them (§4.6).
- **Build:** the Linux runners install the matching `-dev` packages (§4.6).
  cargo-dist 0.33 builds the Linux releases natively, on ubuntu-22.04 and
  ubuntu-22.04-arm (from the spike's `dist plan`), so no cross-compiling is
  needed. Both images have the GTK 3, appindicator, xkbcommon and Wayland
  dev packages. The glibc floor stays 22.04's 2.35.

### 4.6 Linux packaging and prerequisites

- **One binary, `kv`,** in each Linux archive, as today.
- **Build:** `dist-workspace.toml` gets the build packages, which cargo-dist
  installs on its Linux runners before building:

  ```toml
  [dist.dependencies.apt]
  libgtk-3-dev = "*"
  libayatana-appindicator3-dev = "*"
  libxkbcommon-dev = "*"
  libxkbcommon-x11-dev = "*"
  libwayland-dev = "*"
  libfontconfig-dev = "*"
  libxdo-dev = "*"
  ```

  CI's ubuntu jobs install the same packages.
- **Run-time prerequisites, the README.** A "Linux prerequisites" section,
  linked from Install, with one line for each family:

  ```sh
  # Debian, Ubuntu
  sudo apt install libgtk-3-0 libayatana-appindicator3-1 libxkbcommon0 libxkbcommon-x11-0 libxcb1 libwayland-client0 libvulkan1 mesa-vulkan-drivers fontconfig
  # Fedora
  sudo dnf install gtk3 libayatana-appindicator-gtk3 libxkbcommon libxkbcommon-x11 libxcb libwayland-client vulkan-loader mesa-vulkan-drivers fontconfig
  ```

  Checked on 2026-12-02: the apt line resolves on Ubuntu 22.04, Ubuntu
  24.04 (where `libgtk-3-0` maps to `libgtk-3-0t64`) and Debian 12, and
  every dnf name exists on Fedora 45. Most desktop installs have all of
  these already; servers and containers don't.
- **Run-time prerequisites, the installer.** cargo-dist can't list them
  itself. Its `stage = "run"` on a dependency only reaches the Homebrew
  installer, which kv doesn't ship. Its shell installer has one fixed
  `install-success-msg`, shown on macOS and Linux alike. So:
  - the message becomes one line that applies on both: "kv is installed.
    On Linux, kv needs the desktop libraries listed at <README link>."
  - Leo picks between that and leaving the installer as it is.
- **What a missing library looks like:** the dynamic loader's message and
  exit code 127, for every command (§0). kv can't print anything, because
  none of its code runs.
- **Options for a clearer failure, noted, not designed in (Leo asked not
  to redesign without asking):**
  - **The installer checks.** Out of reach with cargo-dist's generated
    installer, beyond the message above.
  - **Load the GUI libraries lazily.** GPUI's own Linux libraries could be
    loaded at run time: `xkbcommon`, `x11rb` and `wayland-client` each have
    a dlopen mode. GTK through `tray-icon` can't: gtk-rs links GTK
    directly. Without replacing `tray-icon` on Linux, the binary keeps
    hard links to GTK, so this alone doesn't fix the failure.
  - **Re-exec a GUI part on demand.** That is the second binary Leo
    declined.

  None of these is cheap.

## 5. The window protocol

`tray::window` keeps `Tab`, `Theme`, `FormRequest`, `Stays`, `FromPage` and
`ToPage` with the same variants. What changes:

- They stop crossing a JSON IPC boundary. The views send `FromPage` values
  straight to the worker's action channel, and `ToPage` values go straight
  to the view state.
- Serde stays only where something is stored (the theme file).
- Removed: the `kv://app/` asset server, the CSP, `is_page_url`, the
  embedded `page/` files, the URL check on IPC, and the `kv.receive(json)`
  bridge. With no web page, there is nothing for them to guard.
- Passphrases and secret values become `SecretText` as soon as a view takes
  them from its input. The passphrase fields (unlock, Show value) are
  then cleared.
  - **Changed after the Mac hand check (2026-12-03, Leo):** a handle
    form's secret fields are *not* cleared on Save. They keep what was
    typed until the form closes (Save accepted, Cancel, Esc, a lock), as
    1.9.6's form did, so an error from the tray means fixing one field
    rather than retyping every secret. The typed text stays in the
    input's rope for that time, the same known limit as in §6.

`tray_worker.rs`, the worker's 54 tests against a live daemon and a
recording `Desktop`, keep running unchanged. That is the main guarantee that
behaviour has not moved.

## 6. Security properties

| Property | Today | GPUI window |
|---|---|---|
| Control-socket peer check (GHSA-xcr2-9r88-r8f2), device-key peer check | in `client` and the worker | unchanged: the window never talks to the daemon. On Linux, `kv tray` is the same `kv` binary as the daemon, so the peer check works as for every other client. |
| Agent text shown only as text | `textContent` only; a test bans `innerHTML`, `eval`, inline scripts | GPUI draws strings as text, so there is no markup to inject into. The daemon's `printable` (control, bidi and zero-width characters removed, length cut) still applies. Views cut and wrap long strings at the page's limits (300 for detail, 200 for a body), and a long unbroken string wraps rather than widening the layout. Test: a view-model test with RLO/LRI/ZWJ and 10 kB strings. |
| Passphrase never echoed | `<input type=password>` | gpui-component `Input`, masked: shows dots (seen on X11 in the probe) and refuses copy and cut while masked. The passphrase field has no "show" toggle. |
| Passphrase zeroized | `SecretText` after JSON; the webview's process may keep a copy | `SecretText` at once, and the input is cleared. The input keeps its text in a rope and hands out a `SharedString`, neither zeroized: the same exposure as WebKit's copy today, but in the tray process instead of WebKit's content process. The tray process already holds the session token. Noted as a known limit. |
| Secure keyboard input | macOS: WebKit turns on Secure Event Input for a focused password field | macOS: kv calls `EnableSecureEventInput` and `DisableSecureEventInput` itself as the passphrase field gains and loses focus, or the window hides. Test: `ioreg -l -w 0 \| grep kCGSSessionSecureInputPID` shows kv's pid. Windows: unchanged (there is no system equivalent). Linux on X11: any X client can read keystrokes; that is X11's design, and true of a terminal running `kv tui` too. Wayland isolates clients. The README says so. |
| No remote content, no devtools | CSP `default-src 'none'`, no `devtools` feature | nothing is fetched: icons and images are embedded. gpui-kit's `webview` crate is not used. GPUI's HTTP client is compiled in but never called, and neither is its keyring client (`oo7` on Linux). Test: `ImageSource::Uri` and `cx.http_client()` don't appear in kv's UI code. |
| Touch ID / Hello flows, approval semantics | in the worker | unchanged |
| The window opens only when the user asks | menu, notification click | unchanged, except plain GNOME on Linux, where `kv tray` opens it at start because there is no icon (§4.5) |
| Hardened runtime and ad hoc signing (macOS, 1.9.2) | `--options runtime` | Metal shaders are precompiled into a metallib at build time (no `runtime_shaders`), so no entitlements are needed. Checked in the spike with the release signing script and `codesign --verify --strict`. |

## 7. Supply chain: what the pins do and don't protect against

The UI code comes from gpui-kit (`gpui-component`, `gpui-base`,
`gpui-kit-assets`, `gpui-component-macros`) and from the `gpui-pre-*`
snapshots of Zed it builds on. All of them are published by one person,
huacnlee. Zed's `gpui` itself is not on crates.io in a usable form.

What kv does:

- Every gpui-kit and `gpui-pre-*` crate is pinned with `=`, to the set
  gpui-kit pins itself (0.12.0 and 0.3.15 today). Cargo.lock records each
  crate's checksum.
- No optional gpui-kit feature is enabled (`speech`, `webview`,
  `tree-sitter`, `syntect`, `gpui-fast`, `inspector`).
- `script/check-gpui-snapshot.sh` downloads each `gpui-pre-*` crate at the
  pinned version and diffs it against the Zed commit it names (0.3.15 is
  zed@a36d485). Any difference beyond the package renaming fails CI. It
  runs whenever Cargo.lock changes.
- `cargo deny` checks licenses, advisories and sources (crates.io only)
  on every CI run.
- A bump is its own PR. It moves every pinned crate together and is
  reviewed as described below.

What that protects against:

- **Nothing new arrives without a reviewed bump.** With `=` pins and the
  lockfile's checksums, a build fetches exactly the bytes that were
  reviewed. A new release by the publisher, even a malicious one, has no
  effect until a kv PR changes the pins. crates.io doesn't let a published
  version change, so the same version can't later mean other code; a
  yanked version keeps building from the lockfile.
- **A snapshot that isn't really Zed's code.** The diff script catches a
  `gpui-pre` crate that adds or changes anything relative to the Zed
  commit it claims. Trust in that part then rests on Zed's own repository
  and review.

What it doesn't protect against:

- **Build-time code.** `build.rs` scripts and proc-macros, in gpui-kit, in
  gpui-pre and in all their dependencies, run with full rights on whatever
  machine builds kv: CI runners, release runners and developers' machines.
  Those machines don't hold Leo's vault, but the release runners make the
  binaries everyone installs. A build script could change what gets built.
  Only review of the pinned code covers this.
- **Run-time code.** The code that runs lives in the tray process, next to
  the session token, the device keys and the vault's decisions. Malicious
  code there could read the token or send approvals. The daemon's
  peer check does not help, because it is the real kv binary running the
  bad code. Again only review covers this; the pins only make sure that
  what runs is what was reviewed.
- **gpui-kit's own code** (`gpui-component`, `gpui-base`) has no upstream to
  diff against. It is reviewed directly.
- **The wider dependency tree** (about 860 crates in the probe; wgpu,
  font, image and windowing crates) is covered by the lockfile and
  `cargo deny`'s advisory check, not by line-by-line review. That is the
  same as for kv's dependencies today, only more of them.

What the review of each bump checks:

1. The diff script passes, so the `gpui-pre-*` code is Zed's at the named
   commit.
2. The source diff of `gpui-component`, `gpui-base`, `gpui-kit-assets` and
   `gpui-component-macros` between the old and new versions is read in
   full. Anything touching processes, the network, files, environment
   variables, the clipboard, IPC or unsafe code gets a closer look.
3. Every `build.rs` and proc-macro in those crates, and any that are new or
   changed in the dependency tree, is read in full.
4. The Cargo.lock diff: every newly added crate, and every crate whose
   source changes, is named in the PR with a line on why it came in.
5. `cargo deny` passes, and `cargo tree` shows no new network, keyring or
   process crate reachable from kv's UI code.

So the honest answer to "we don't get any harmful stuff from them, right?":
nothing reaches kv without a bump we review, and the snapshot of Zed is
checked mechanically. Within what we pin, we rely on that review and on
Zed's, as we already rely on review for tokio, rustls and the rest.

## 8. Platform risks

| Risk | Where | Handling |
|---|---|---|
| GPUI's loop and `tray-icon` together | macOS, Windows | spike first (§9, step 0) |
| GPUI and the GTK tray thread together | Linux | shown working on X11 in the probe; the spike repeats it on ubuntu-24.04 CI and on a real desktop |
| GPUI panics where it should return an error (a Wayland compositor without a seat; maybe others) | Linux | check the display before starting GPUI; run GPUI with a panic hook that reports and exits, instead of a silent abort; a spike item |
| GUI libraries make kv unstartable without them (every command, servers and containers included) | Linux | Leo's decision: one binary, the libraries as prerequisites (§0, §4.6); README and installer message; options for a clearer failure noted in §4.6 |
| No tray icon on plain GNOME | Linux | open the window at start; the README names the AppIndicator extension |
| MSRV tracks the latest stable | all | approved; the `msrv` job tests the pinned floor |
| macOS build needs Xcode's `metal` tool | macOS runners | the cargo-dist macOS runners have Xcode; checked in the spike |
| Windows without a D3D 10.1 GPU | Windows | no window, a notification, a working menu |
| GPUI's Windows manifest clashing with kv's | Windows | turn off `windows-manifest` if it does; checked in the spike |
| Headless CI | all | view tests use GPUI's test platform (`test-support`), with no display or GPU; Linux also gets an Xvfb + lavapipe smoke run that renders a real window (shown working on this VM) |
| arm64 Linux release build | Linux | `dist plan` and an arm64 build in the spike |
| Snapshot API churn | all | pinned and bumped on purpose (§7) |
| Accessibility | all | AccessKit on all three (`accesskit_unix` on Linux); labels on icon-only buttons; checked with VoiceOver, Narrator and Orca by hand |

## 9. Plan of work

0. **Spike: a draft PR marked "do not merge", on its own branch, with a
   workflow of its own.** On macos-15, windows-2025 and ubuntu-24.04 CI:
   - build a probe with the tray icon, its menu, a GPUI window and a
     masked input;
   - run it for a few seconds and screenshot it (Xvfb on Linux);
   - report binary and archive sizes.

   Per platform:
   - macOS: ad hoc signing with the hardened runtime, then
     `codesign --verify --strict` and a launch.
   - Windows: the manifest.
   - Linux: `ldd` of the binaries, `dist plan` for arm64, and an arm64
     build.

   By hand:
   - on Leo's Mac: the icon, flyout, menu, masked input and Secure Event
     Input;
   - on a real Linux desktop (X11 and Wayland, if one is at hand):
     the icon, menu, window and file portal.

   Results are reported before step 1, and anything that fails stops the
   work.
1. The theme tokens, icons, root view, windows and tray wiring. On Linux,
   the tray's GTK thread and the display check.
2. Unlock, Home and Approvals.
3. Handles and the forms through `kv::forms`, import, file handles and
   show value.
4. Shares, Audit, Settings (with XDG autostart on Linux) and the update
   confirmation.
5. Remove wry, tao and the page files; the kv.app helper moves to an
   `objc2` loop.
6. Screenshots of every screen in light and dark mode next to the 1.9.x
   ones, for macOS and Linux X11 at least, in the PR. README: MSRV, no
   WebView2, Linux tray and its libraries, X11's keyboard caveat.

### 9.1 Spike results (step 0, done 2026-12-02)

What ran:
- draft PR #99, closed unmerged;
- `spike/gpui-window` plus its own workflow;
- gpui-pre =0.3.15, gpui-component =0.12.0 and tray-icon 0.26, built with
  Rust 1.100;
- on CI: macos-15, windows-2025, ubuntu-24.04 and ubuntu-24.04-arm;
- by hand: Leo's MacBook Air M2 (macOS 26, scale 2), and his Arch
  laptop with Hyprland (Wayland and Xwayland, Waybar's SNI tray).

| Check | Result |
|---|---|
| Tray icon and GPUI in one loop, macOS | works: the icon is built on GPUI's main thread, in Accessory mode. The `TrayIcon` must be kept for the life of the app; dropping it removes the status item (the spike's first Mac run dropped it). |
| The same, Windows | works |
| The same, Linux | works: the icon on its own GTK thread, events to GPUI through a channel; X11 (Xvfb + lavapipe on CI, Xwayland by hand) and Wayland (Hyprland by hand) |
| Masked passphrase field | dots on every platform |
| macOS hardened runtime, ad hoc | `flags=0x10002(adhoc,runtime)`; `codesign --verify --strict` passes; no entitlements |
| Secure Event Input from kv's own code | turns on and off on macOS |
| macOS flyout placement | from the pointer at a left click (kv 1.9's `place_on_mac`). tray-icon's rect is wrong before layout and in the menu-bar overflow (negative y on a Retina Mac), so it is not used, as in kv 1.9. Lands centred under the icon. |
| Windows flyout placement | from the icon's rect, in logical pixels, with no title bar: lands above the taskbar icon |
| Menu and clicks, macOS | `with_menu_on_left_click(false)`, as kv 1.9: a left click (on the button's Up) opens the flyout, a right click the menu. With the menu on the left button too, its tracking loop swallows the Up. |
| Raise and reopen | "Open kv…" activates the app (`cx.activate(true)`; an accessory app's windows otherwise open behind) and the window; a closed window is opened again, since its handle ends with it |
| Linux with no GUI libraries | `--version`, `daemon` and `mcp` stand-ins fail with the loader's `libxcb.so.1` error, exit 127, in bare ubuntu:24.04 and debian:12-slim, on x64 and arm64; they run with the libraries |
| Release runners | cargo-dist 0.33 builds Linux natively on ubuntu-22.04 and ubuntu-22.04-arm |
| Sizes (spike alone, stripped) | macOS 17.4 MB / 4.8 MB .xz; Windows 23.2 MB / 8.1 MB zip; Linux x64 37.7 MB / 10.0 MB .xz; arm64 33.6 MB / 8.9 MB .xz |

Carried into the port as known items, each with a test:

1. **The flyout toggles.** A left click while the flyout is open hides it.
   Clicking the icon blurs the flyout first, so the click after a
   blur-hide has to be recognised: kv 1.9's "recently hidden" timestamp
   guard (`ui.rs`, how soon after a hide a click counts as the same
   click) moves over as it is. Test: a pure state test of the toggle and
   the guard.
2. **Tiling Wayland compositors** (Hyprland, sway) tile kv's small windows.
   GPUI's Wayland backend sets only a minimum size, never a maximum.
   Every kv window sets `app_id = "kv"`, and the README gives the float
   rules (Hyprland `windowrulev2 = float, class:^(kv)$`; sway
   `for_window [app_id="kv"] floating enable`). An upstream patch for
   non-resizable windows may follow; it does not block.
3. **GPUI panics where it should return an error** (a Wayland compositor
   without a seat, seen on headless Weston). `kv tray` checks the display
   first and reports a failure to start the UI as an error.
4. **libayatana-appindicator prints a deprecation warning** on every start
   on Linux. It is harmless, and it is noted in the README.
5. **Windows foreground rules:** a window opened from the background can
   stay behind. "Open kv" activates before showing, as on macOS.

Not yet checked by hand, so they are pre-release checks:
- typing and the tray menu on Linux;
- Windows on a real desktop;
- the flyout toggle on macOS after the port.

## 10. Testing

- **Unchanged:** `tray_worker.rs` (54 tests), the notice, forms and other
  suites.
- **New view-model tests** (pure Rust, every platform): the window state
  built from `ToPage` values:
  - which tab shows, and the unlock screen whenever `State.locked`;
  - forms from `describe`, with no secret text in any field;
  - messages placed on the right card;
  - dialogs, and the `Stays` flags.
- **New GPUI view tests** (`#[gpui::test]` on the headless test platform,
  on all three CI OSes):
  - Enter in the passphrase field sends `FromPage::Unlock` and clears the
    field;
  - the masked field refuses copy;
  - card buttons send `Decide`;
  - bidi and 10 kB strings render without panics and are cut;
  - the theme switch sends `Theme`.
- **New Linux smoke test in CI:** `kv tray` started under Xvfb with
  lavapipe against a test daemon. It checks that the window maps and
  renders (a screenshot that is not blank), and that the tray thread
  starts.
- **Removed:** the page, CSP and `is_page_url` tests.
- **By hand** on macOS (Leo), Windows and a Linux desktop: every screen in
  light and dark against the screenshots; Touch ID, Hello and passphrase
  unlock; each form, including Fill in from a real `request_handle`;
  answering from a card; lock from the window and from elsewhere; import;
  a file handle; shares with a second vault; an update offer; screen
  readers; Secure Event Input on macOS.

## 11. Release

2.0.0, by the usual flow:

1. A release commit bumps kv, kv-core, Cargo.lock and the spec's
   Distribution tag example.
2. A PR, merged with a merge commit.
3. An annotated tag on the merge.
4. release.yml (cargo-dist 0.33) runs. The targets are unchanged
   (aarch64/x86_64 apple-darwin, aarch64/x86_64 linux-gnu, x86_64
   windows-msvc), and each Linux archive still carries one `kv`. The
   Linux runners install the GTK, xkbcommon and Wayland dev packages
   through `[dist.dependencies.apt]`.
5. The prose notes are prepended to the release body.

The notes must say:

- kv's window is drawn by kv itself (no WebView2 on Windows);
- kv tray now runs on Linux, and **every kv command on Linux needs the
  desktop libraries** (the apt and dnf lines), servers and containers
  included;
- building from source needs the newest stable Rust;
- the downloads are larger.
