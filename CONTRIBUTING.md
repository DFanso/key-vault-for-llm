# Contributing to kv

Thanks for wanting to help. Bug reports, fixes, docs and new ideas are all
welcome. This page covers how to build and test kv, how the code is laid
out, and what a pull request needs.

Security problems are the exception: please report them privately, as
[SECURITY.md](SECURITY.md) explains, not in an issue or a pull request.

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Where to start

- Issues labelled
  [good first issue](https://github.com/DFanso/key-vault-for-llm/labels/good%20first%20issue)
  are small and self-contained.
  [help wanted](https://github.com/DFanso/key-vault-for-llm/labels/help%20wanted)
  ones are bigger, or need a platform or expertise the maintainer lacks.
- Questions, ideas and "would you take a PR for this?" go in
  [Discussions](https://github.com/DFanso/key-vault-for-llm/discussions).
  For anything larger than a fix, ask there or on the issue first, so you
  don't spend time on a change that can't be merged.
- Found a bug? Open an issue with the bug report form. It asks for what
  helps most: your OS, `kv --version`, the MCP client, steps and logs.

## Setting up

You need Rust 1.100 or later, the newest stable. kv tracks the Rust that
its pinned GUI libraries (gpui-pre) need, so `rustup update stable` first.

```sh
git clone https://github.com/DFanso/key-vault-for-llm
cd key-vault-for-llm
cargo build
```

The binary is `target/debug/kv`. To try it without touching your own vault,
point `KV_HOME` at a scratch folder; it then keeps its vault, audit log and
sockets there:

```sh
export KV_HOME="$(mktemp -d)"
target/debug/kv init
```

### Platform notes

- **macOS:** install Xcode (not only the Command Line Tools). The window's
  Metal shaders are compiled at build time with Xcode's `metal` tool. Release
  builds are signed with the hardened runtime by
  `.github/macos-link-and-sign.sh`; you don't need that for local work.
- **Windows:** the MSVC toolchain (Visual Studio Build Tools with the C++
  workload). kv's window needs Direct3D 11 (feature level 10.1 or higher).
- **Linux:** kv links GTK (the tray icon) and GPUI's X11 and Wayland
  backends, so it needs their development packages to build:

  ```sh
  # Debian, Ubuntu
  sudo apt install libgtk-3-dev libayatana-appindicator3-dev libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libfontconfig-dev libxdo-dev
  ```

  Other distributions have the same libraries under their own names. The
  run-time libraries are in the README's
  [Linux prerequisites](README.md#linux-prerequisites).

## Checks

CI runs these on macOS, Windows and Linux. Run them before you push:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Run the tests as a normal user, not root: a few check that kv copes with a
folder it can't write to, which root always can.

Some tests need more and are skipped without it:

- **Postgres and Redis** (`db_live`, `lease_live`): set
  `KV_TEST_POSTGRES_URL` and `KV_TEST_REDIS_URL` to throwaway servers, for
  example from Docker.
- **kv tray's window on Linux** (`tray_linux_smoke`): needs Xvfb,
  mesa-vulkan-drivers and ImageMagick, then
  `KV_GUI_SMOKE=1 cargo test -p kv --test tray_linux_smoke -- --ignored`.

## How the code is laid out

The workspace has two crates:

- **`crates/kv-core`**: the library with no I/O beyond files. The encrypted
  vault (`vault.rs`, `crypto.rs`), secret types that keep values out of
  debug output (`secret.rs`), handle policy (`policy.rs`), scrubbing of
  secrets from output (`scrub.rs`), the checks that keep a read-only
  database handle read-only (`db.rs`), sharing (`share.rs`), `.env`
  import, and the protocol between kv's processes (`proto.rs`).
- **`crates/kv`**: the `kv` binary.
  - `daemon/`: the process that holds the unlocked vault and answers
    everything else over a local socket (named pipe on Windows).
  - `ipc/` and `client.rs`: that socket, and the checks a client makes that
    it is talking to the real kv daemon before it sends anything secret.
  - `mcp.rs` and `mcp/`: the MCP server agents talk to (`kv mcp`), and the
    MCP servers kv starts with a secret of their own (`mcp/servers.rs`).
  - `broker/`: what the daemon does with a handle: HTTP requests
    (`http.rs`), programs (`exec.rs`, and `run.rs` for `kv run`), and
    Postgres and Redis (`db.rs`, with `lease/` for `db_connect`).
  - `tui/`: `kv tui`, the terminal UI.
  - `tray/`: `kv tray`, the menu bar icon and kv's window (GPUI, in
    `tray/gui/`).
  - `cli.rs`: every other command; `forms/`, the handle forms the TUI and
    the window share; `update/`, `kv update`.

`docs/superpowers/specs/` holds the design documents behind the larger
pieces; they explain why things are the way they are.

## Pull requests

- Keep a pull request to one change. Small ones are reviewed sooner.
- Add or update tests for what you change. A bug fix should come with a test
  that fails without it.
- Changes to kv tray's window or `kv tui` need screenshots (before and
  after), and a note of the platforms you tried them on.
- Update the docs (`README.md`, `docs/`) when behaviour changes.
- Dependency changes: new crates are reviewed for what they pull in, so say
  why one is needed. The GUI crates (`gpui-pre-*`, `gpui-component`) are
  pinned and only move together, in a pull request of their own.

### Commit messages

Write the subject as "Area: what changes", in the present tense, such as
`kv tray: show a focused field's whole ring in the forms` or
`Release: bring each build runner's Rust up to the newest stable`. Keep it
under about 72 characters. In the body, say why, and anything a reviewer
should know.

### CI on pull requests from forks

GitHub doesn't run workflows on a first-time contributor's pull request
until a maintainer approves them, so CI may sit waiting at first. That is
expected; it starts once the run is approved.

## License

kv is licensed under either the [Apache License, Version 2.0](LICENSE-APACHE)
or the [MIT license](LICENSE-MIT), at your option. Unless you explicitly
state otherwise, any contribution you intentionally submit for inclusion in
kv, as defined in the Apache-2.0 license, is dual licensed as above, without
any additional terms or conditions.
