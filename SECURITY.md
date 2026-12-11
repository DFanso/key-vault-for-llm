# Security policy

kv holds API keys, tokens and database passwords for people who run AI
agents. A bug that lets an agent, or another program, get at those secrets
is the kind of report this project most wants to hear about.

## Reporting a vulnerability

Report it privately through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Please don't open a public issue,
pull request or discussion for it.

A useful report says:

- what an attacker can do, and what they need first (for example "a process
  running as the same user", or "an agent with an `ask` handle");
- the kv version (`kv --version`), the operating system, and the MCP client
  if one is involved;
- the steps to reproduce it, or a proof of concept.

Leave real secrets out of the report: use made-up values.

What happens next:

- The maintainer replies once they have read it, usually within a week.
- The report is worked on in the private advisory, where a fix can be
  prepared and tested before anything is public.
- When the fix ships, the advisory is published (with a CVE requested where
  one applies), and you are credited unless you'd rather not be.

[GHSA-xcr2-9r88-r8f2](https://github.com/DFanso/key-vault-for-llm/security/advisories/GHSA-xcr2-9r88-r8f2)
went through this process. kv's clients sent the vault passphrase to
whatever process held the daemon's control socket; 1.9.1 made them check
the process is the kv daemon for your vault first, and the advisory was
published with the fix.

## Supported versions

Fixes go into the latest 2.x release. kv updates itself (`kv update`, or
the tray's menu), so please check that a problem still happens on the
latest release before you report it.

| Version | Supported |
|---|---|
| 2.x (latest) | yes |
| 1.x and older | no |

## Scope

kv's security model, including what it does not try to stop, is in
[docs/security.md](docs/security.md). In short, kv assumes the agent runs as
you on your own machine and is not a sandbox.

In scope, for example:

- **Secret exposure to agents:** any way an MCP tool, a tool result, an
  error message, the audit log or a log line gives an agent a secret value,
  or lets it use a handle beyond its policy (hosts, methods, commands,
  read-only databases) or without the approval its mode asks for.
- **Scrubbing:** a secret, or one of its encodings kv scrubs (base64, hex,
  URL-encoded, JSON-escaped), that reaches the agent unscrubbed in a
  response, program output or database result.
- **Socket and daemon trust:** a client sending the passphrase, a session
  token, a Touch ID or Windows Hello key or a secret value to anything but
  the kv daemon for your vault; or another program taking the daemon's
  place.
- **The vault:** weaknesses in its encryption, in key derivation, or in how
  it is written to disk.
- **Sharing:** a share or request code that someone other than the intended
  vault can open, or that can be tampered with unnoticed.
- **kv tray and `kv tui`:** a way for agent-supplied text to be taken for
  something other than plain text, or to answer a request without the user.
- **Updates:** a way to make `kv update` install anything but a release from
  this repository.

Out of scope:

- What docs/security.md lists as beyond kv's reach, such as a program you
  allowed a handle to run receiving the secret, or code already running
  inside a real kv daemon.
- Attacks that need root, or physical access to an unlocked machine.
- Problems in a dependency that kv does not reach in practice. Those are
  still welcome as a normal issue so the dependency can be updated.
