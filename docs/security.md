# Security model

kv keeps secrets out of the model's context and transcripts, and limits what
an agent can do with a handle through per-handle policy and approvals. It
assumes the agent runs as you, on your machine, and can run commands. It is
not a sandbox.

What kv does:

- No tool returns a secret or takes one. Values appear in results only as
  `[kv:<handle>]`, and every command that changes the vault asks for the
  passphrase (or Touch ID or Windows Hello), or runs inside an unlocked
  `kv tui`.
- Secrets are replaced in everything the agent gets back: responses,
  program output, database results. So are their base64, hex, URL-encoded
  and JSON-escaped forms, in either letter case, and what is left of a
  secret, or of one of those forms, that is cut short.
  - A secret is caught once its first quarter, and at least 12 bytes of
    it, is shown. That start is replaced together with the text after it,
    up to the first stop byte. Stop bytes come in four groups:
    - `"`;
    - CR and LF;
    - `&`, `;` and `,`;
    - everything else: a space, `'`, a backtick, `<`, `>`, any other
      control character, and any character beyond ASCII.

    A secret that holds a byte of a group doesn't stop at that group; the
    other groups still end it. A secret without a backslash also stops at
    the start of a run of up to 32 backslashes right before one of its
    stop bytes, if the run starts within the limit below. So JSON written
    inside JSON (`{\"token\":\"T\"}`), nested as deep as six levels
    (31 backslashes before the quote), and a Windows path that ends in a
    backslash stay valid. A longer run is token text. The
    replaced stretch never reaches further than that kind of form could for
    a secret of that length, apart from finishing a character it would
    otherwise end inside.
  - So a password with a space, in JSON, stops at its closing quote; a
    token in a query string or connection string stops at the `&` or `;`
    after it; and each line of line-delimited output stays a line.
  - A whole secret is replaced the same way, text after it included, so a
    whole secret and a start of one with other text after it come back
    the same. A secret of 12 bytes or less is matched whole and replaced
    exactly.
  - An agent can still test guesses at a secret's first quarter (at least
    its first 12 bytes) as a whole, ignoring letter case: a right guess
    comes back as `[kv:<handle>]`. For a random start that's out of reach.
    For a short secret whose start is public or easy to guess, it gives
    the start away. It can't test the rest. Once it knows that start, the
    output can show the following about the secret, and nothing character
    by character:
    - its exact length;
    - whether it holds a `"`;
    - whether it holds a CR or LF;
    - whether it holds any other stop byte or any character beyond ASCII;
    - whether it holds any of `&`, `;` or `,`;
    - whether it holds a backslash.
  - Text that only shares that start with a secret is replaced too. Where
    a secret's first quarter is public, every lookalike gets replaced. For
    example: a `postgresql://` URL of 48 bytes or less has only
    `postgresql:/` as its anchor, so every Postgres URL in output becomes
    its label, and a `redis://` URL of that length has `redis://` and the
    next four characters. The same goes for a JWT, whose standard header
    plus `eyJzdWIiOi` fills the first quarter; an OpenSSH ed25519 key; a
    webhook URL; and a short `https://` URL. Two secrets that start alike
    come back under the first one's handle.
  - For a secret that holds spaces or line breaks, the replaced stretch
    crosses them. So when its start is public, it can swallow the text or
    lines that follow, up to that limit.
  - Not caught:
    - values shorter than 8 characters;
    - a secret cut shorter than its first quarter;
    - the end of a secret, or a piece from its middle, on its own;
    - the backslash of an escape, when a JSON-escaped form is cut right
      after it and one of the secret's stop bytes follows;
    - a value written some other way.
- The vault file is encrypted with XChaCha20-Poly1305 under a key derived
  from your passphrase with Argon2id. While unlocked, the daemon holds the
  key in memory it locks against swapping (best effort) and keeps out of core
  dumps. On Linux it also makes itself non-dumpable, so other processes of
  your user cannot read its memory through `/proc` or attach a debugger to
  it.
- kv's clients (the CLI, `kv tui` and `kv tray`) send the passphrase,
  session tokens, Touch ID or Windows Hello keys and secret values only to the
  kv daemon for your own vault. Before sending, they check that the process
  at the socket runs as you and runs the same `kv` program. On Linux and
  macOS they also check that it runs as the daemon for your runtime
  directory and is the process actually serving the connection. A process
  that takes the daemon's socket first, or puts its own in place of it, gets
  nothing.

What it cannot stop. These all need a process already running as you, and
some need more than that:

- A program you let a handle run receives the secret. That is the point of
  `exec` and `run`, so allow only programs you trust.
- Code running inside a real kv daemon can do what the daemon does. On
  Linux that takes only `LD_PRELOAD`. On macOS, release binaries from 1.9.2
  on are signed (ad hoc) with the hardened runtime, so macOS ignores
  `DYLD_INSERT_LIBRARIES` for them and refuses to let a debugger attach. A kv
  you build yourself is not signed that way unless you do it:
  `codesign --force --options runtime --sign - "$(command -v kv)"`.
- kv's binary sits in a folder you can write to (`~/.cargo/bin` by
  default), so a process running as you could replace it. An ad hoc
  signature names no developer, so nothing checks who built the kv that
  runs.
- On Linux, a process can start a real kv daemon as its own traced child and
  control it, which the default `kernel.yama.ptrace_scope=1` allows. With
  `ptrace_scope` 0, any process of yours can attach to `kv tui` and read the
  passphrase as you type it. Where agents run unattended, set it to 2, which
  leaves debugging other processes to root (so `gdb -p` and `strace -p` then
  need `sudo`):

  ```sh
  echo 'kernel.yama.ptrace_scope = 2' | sudo tee /etc/sysctl.d/60-kv-ptrace.conf
  sudo sysctl --system
  ```

- On Windows, kv checks the program of the process that created the
  daemon's pipe. A determined process of yours could arrange for that
  process id to be reused by a kv process, so the check is weaker there than
  on Linux and macOS.
- An unlocked `kv tui` or `kv tray` answers requests for whoever drives it. A
  program running as you that can control other programs' windows can type
  into the TUI or click Allow in the tray's menu, window or notifications: on
  macOS only programs you have given the Accessibility permission, on Windows
  any program at the same integrity level. Lock the vault, or quit both, when
  agents run unattended.
- While kv's window shows a value, a program you have given the Screen
  Recording or Accessibility permission can read it off the screen, and while
  a copied value is on the clipboard any program can read it.

If kv refuses to talk to the process at its socket and `kv stop` does not
clear it, find out what that process is before you do anything else.

To report a security problem, use GitHub's private reporting (the Security
tab, then Report a vulnerability) rather than a public issue.
