# Security model

Freehand is a local tool that acts with your permissions by default. It has no approval prompt: you draw the boundary
around Freehand (or opt into the built-in OS sandbox), and inside it every decision is the model's.

- **Commands run as you by default.** Without `--sandbox` (or `"sandbox"` in `~/.freehand/config.json`), every command
  the model runs can read and write any file your account can, use the network, and use your credentials (SSH keys,
  git, cloud CLIs). Nothing asks first, in the terminal, the browser, a headless run or an ACP client. A `pre_bash` hook
  in `~/.freehand/config.json` sees each command first and can refuse it.
- **Built-in OS sandbox (opt-in).** Pass `--sandbox workspace` (or `--sandbox read-only`), or set `"sandbox"` in
  `~/.freehand/config.json`, to isolate `bash` commands at the OS level using **bubblewrap** (with pure-kernel
  **Landlock LSM** fallback) on Linux and **Seatbelt** (`/usr/bin/sandbox-exec`) on macOS:
  - Writes are limited to the working directory (omitted in `read-only`), a private temporary directory, and the active
    session's `transcript.json`. `.git/hooks`, `.git/config`, and other session files stay read-only.
  - `~/.freehand/` (including `auth.json` and `config.json`) and common credential locations (`~/.ssh`, `~/.aws`,
    `~/.gnupg`, `~/.kube`, etc.) are hidden from sandboxed commands, and `*KEY*`/`*SECRET*`/`*TOKEN*` environment
    variables are scrubbed unless `shell_environment_policy` or `sandbox.allow_env_secrets` says otherwise.
  - Outbound network access is blocked by default (`--sandbox-network off`). Setting `allowlist` or `full` routes
    traffic through a host-side HTTP/SOCKS5 proxy that blocks loopback (`127.0.0.1`, `::1`), RFC1918, CGNAT and cloud
    metadata (`169.254.169.254`) addresses. Because the proxy does not terminate TLS, `allowlist` mode checks the
    `CONNECT` destination hostname and resolved IP rather than TLS SNI or inner HTTP headers (domain fronting on shared
    CDNs is not inspected).
  - Configured MCP servers remain reachable through an authenticated host-side Unix socket bridge without exposing
    `~/.freehand/config.json` or host secrets inside the sandbox.
  - `freehand doctor` reports which sandbox backends are available on your machine. If sandboxing is enabled and no
    backend works, Freehand fails closed instead of running unsandboxed.
- **For code you do not trust, use a container or a VM.** An OS sandbox shares the host kernel; for maximum isolation,
  [container.md](container.md) has a Dockerfile and commands to run Freehand inside a container without the rest of
  your home directory.
- **Repository content is untrusted input.** The first time you start Freehand in a folder it asks whether you trust
  it. `AGENTS.md` (or `CLAUDE.md`) and project skills are loaded into the first message of a session **only** in a
  folder you have trusted. The model still reads whatever files and command output it asks for, and a hostile file
  or web page can try to steer it (prompt injection); without a sandbox, a steered model can do anything a command
  can.
- **Opening a folder runs nothing from it.** Freehand reads a folder (git's file list for `@` mentions, the snapshots
  `/undo` uses) without running hooks or commands a repository's own `.git/config` names.
- **Your environment is passed on.** Commands inherit your environment variables, API keys among them, unless
  `shell_environment_policy` in `config.json` leaves them out (`{"ignore_default_excludes": false}` drops every
  `*KEY*`, `*SECRET*` and `*TOKEN*` variable).
- **Undo is a convenience, not a backup.** `/undo` restores files in the working directory from per-turn snapshots.
  Files your `.gitignore` excludes, files over 1 MB, dependency and cache folders (`node_modules`, `.venv`, ...),
  anything outside the working directory and anything sent over the network are not covered.
- **Local files.** Credentials (the sign-in and saved API keys) are stored in `~/.freehand/auth.json` (mode 0600).
  Commands run as you, so they can read it too. Sessions in `~/.freehand/sessions/` are plain text and contain
  everything the model saw, including any secret a command printed.
- **The browser interface is local.** `freehand web` listens on 127.0.0.1 and answers only requests that carry the
  token in the address it prints. Whoever has that address while it runs can run commands as you.
- **MCP servers are yours.** They come from your own `config.json` or, in ACP sessions, from the connected client,
  never automatically from a repository. A call runs with your permissions like any other command. Client-supplied
  MCP connection details remain session-local; tool results can still contain secrets and become part of history.
- **ACP clients are trusted local applications.** `freehand acp` accepts commands and session MCP servers from the
  client that started it. It adds no sandbox and does not use ACP permission prompts or a client's filesystem and
  terminal tools. Client-injected stdio MCP servers execute as you; an editor's approval UI is not a boundary around
  Freehand commands. See [acp.md](acp.md) for the supported capabilities and connection lifetime.
- **No telemetry.** Freehand sends no analytics or usage reports. Beyond the model service you configure and the MCP
  servers you add, the only external requests are:
  - in the web and desktop interfaces, public web links in replies load site favicons from Google's favicon service
    (`https://www.google.com/s2/favicons`, sent with `no-referrer`; private/internal hosts, IP addresses and major code
    hosts are never sent, and model brand icons are bundled locally);
  - `freehand models --sync`, when you run it, reads `model_catalog_url` (default `https://models.dev/api.json`; set it
    to `null` in `config.json` to disable);
  - installed desktop releases check GitHub Releases for updates (disabled in development builds).
- **Safety refusals stop the turn.** When a provider's safety classifier stops a response, nothing from that response
  is kept or run, and the request is not retried on another model.

To report a vulnerability, see [SECURITY.md](../SECURITY.md).
