# teleport-tui

**One keyboard-driven dashboard over all your Teleport resources.** Browse, search and
connect to SSH nodes, Kubernetes clusters, databases and apps - across every cluster 
without leaving the terminal or remembering a single `tsh` flag.

`teleport-tui` is a fast Rust + [ratatui](https://github.com/ratatui/ratatui) front-end
for the Teleport client CLIs (`tsh`, `tctl`). It doesn't reimplement Teleport: it drives
the official binaries, turns their JSON output into live searchable tables, and hands the
terminal straight to `tsh` for the interactive parts (SSH sessions, MFA prompts,
`db connect`). You get the convenience of a UI with the exact behaviour, auth and RBAC of
the real client.

> Runs whatever `tsh`/`tctl` you already have installed and respects your existing login.
> `tctl` is optional - admin features simply appear when it's available.

![teleport-tui Kubernetes tab](assets/screenshot-kubernetes.png)

## Why

Driving Teleport from the shell means long commands, per-cluster `-c` flags, copy-pasted
node names, and re-typing `db connect --db-user=…` every day. `teleport-tui` collapses
that into: open, arrow to the thing, press `Enter`.

## What it does

- **Everything in one place** - SSH nodes, Kubernetes, Databases, Apps, Access requests,
  session Recordings, and admin (Users, Roles, Tokens, Bots, Inventory) as searchable
  tables. Hit `/` to filter; `Enter` on an admin row shows every field in a popup.
- **Connect in one keystroke** - `Enter` opens an SSH session, `kube login`, `db connect`
  or `apps login`. Several logins available? It offers a picker. No flags to memorise.
- **All your clusters at once** - a switcher (`c`) jumps between root/leaf, or pick
  **All clusters** to see any tab aggregated across every online cluster in one view.
- **Several Teleport proxies, no logout** - the same switcher lists your other `tsh`
  profiles (one per proxy you logged in to) with their user and cert validity. A valid
  one switches in the background (`tsh login --proxy=…`, no prompt) and every tab reloads
  for it; an expired one hands you the interactive `tsh login --proxy=…` (password, MFA
  or SSO) first. Proxies and forwards already running keep their own certificates.
- **Port-forwards that don't block you** - the SSH options popup (`o`) builds a `-L`
  tunnel; a `-N` tunnel runs **in the background** and lands in a forwards list you manage
  with `F` (stop any of them anytime). Or fire a one-off command on a node and read its
  output before returning.
- **The rest of the toolbox** - `scp` transfers (`s`), `kube exec` into a pod (`e`), a
  background `proxy db` tunnel for your GUI database client (`P`), certificate login/logout
  (`l`/`u`), replay a session recording (`Enter`), list/join live sessions (`S`), and
  manage MFA devices (`M`).
- **Admin without the man page** - create/reset users, generate/remove join tokens; the
  token and invite URL are shown once and never written to disk or logs.
- **Adapts to you** - probes your `tsh`/`tctl` and hides tabs/actions the binary can't run
  or your role can't access. Mouse-wheel scrolling, a live status bar (user, logins, cert
  expiry), and defaults you can edit and persist (`p`).

## Secure by design

It's a front-end for a security product, so it behaves like one:

- Subprocesses are **argv vectors, never a shell** - no command injection. Every typed
  value (hostnames, logins, forward specs, commands…) is validated before it becomes an
  argument.
- Secrets are never logged: tokens and invite URLs are held zeroized and shown once;
  interactive secrets (passwords, MFA) go straight to `tsh`. Cluster output is stripped of
  control/ANSI sequences before it's displayed or logged.
- `unsafe_code = "forbid"` (workspace-wide `[lints]`), no `unwrap`/`panic` in the
  codebase, subprocess timeouts, and a strict clippy gate enforced in CI on Linux, macOS
  and Windows.
- Background tunnels (`-N` forwards, `proxy db`, app proxies) are stopped when the TUI
  exits, including on a closed terminal or a `kill` (SIGHUP/SIGTERM/SIGINT on Unix), so
  no authenticated tunnel is left running behind it.

## Install & run

**Runs on Linux, macOS and Windows** - config, state and binary paths are resolved
per-OS, and CI builds and tests on all three.

### From a release (prebuilt binary)

Grab the archive for your platform from the
[Releases](https://github.com/MaximeWewer/teleport-tui/releases) page, then drop the
binary somewhere on your `PATH` so you can call `teleport-tui` from any shell.

**Linux** (`…-linux-x86_64.tar.gz`) - statically linked (musl)

```bash
tar xzf teleport-tui-*-linux-x86_64.tar.gz
sudo install -m 755 teleport-tui /usr/local/bin/    # all users; on PATH by default
# …or user-only, no sudo:
#   mkdir -p ~/.local/bin && install -m 755 teleport-tui ~/.local/bin/
#   (make sure ~/.local/bin is on your PATH)
teleport-tui
```

**macOS - Apple Silicon and Intel** (`…-macos-universal.tar.gz`, one universal binary)

```bash
tar xzf teleport-tui-*-macos-universal.tar.gz
xattr -d com.apple.quarantine teleport-tui 2>/dev/null || true   # clear Gatekeeper flag
sudo install -m 755 teleport-tui /usr/local/bin/
teleport-tui
```

The binary is unsigned, so Gatekeeper quarantines it on first download - the `xattr`
above clears it (or allow it once via System Settings → Privacy & Security).

**Windows** (`…-windows-x86_64.zip`)

Unzip to get `teleport-tui.exe`, then put it in a directory on your `PATH`:

```powershell
$dir = "$env:LOCALAPPDATA\Programs\teleport-tui"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Move-Item .\teleport-tui.exe $dir -Force
# add it to the user PATH (once), then restart the shell
[Environment]::SetEnvironmentVariable(
  "Path", "$([Environment]::GetEnvironmentVariable('Path','User'));$dir", "User")
teleport-tui
```

### From source

```bash
cargo run --release
# or build the binary:
cargo build --release && ./target/x86_64-unknown-linux-musl/release/teleport-tui
```

On Linux the build is a fully static musl binary by default (set in `.cargo/config.toml`;
the target is installed automatically through `rust-toolchain.toml`), so it has no glibc
dependency and runs on any distribution. On macOS or Windows, build for the native target
instead, e.g. `CARGO_BUILD_TARGET=aarch64-apple-darwin cargo build --release`.

Needs Rust 1.100+ (pinned via `rust-toolchain.toml`).

In every case, `tsh` must be on your `PATH` (or set `tsh_path` in the config); `tctl` is
optional and enables the admin tabs when present.

## Keybindings

Actions are context-sensitive (tab + selection) and gated by capabilities/rights; press
`?` in-app for the live keymap of what's reachable on your install.

| Key | Action |
|-----|--------|
| `Tab` / `Shift-Tab`, `1`–`0` | switch tab (Recordings via `Tab` cycling) |
| `↑/↓` `j/k`, mouse wheel | move selection |
| `/` | incremental search |
| `Enter` | open (SSH/kube/db/app/request), admin row → detail popup, recording → replay |
| `c` | switch cluster (root/leaf), **All clusters** aggregate, or another Teleport profile (proxy) |
| `r` | refresh current tab |
| `o` | SSH: options - `-L` forward, `-N` background tunnel, or a one-off command |
| `F` | list / stop active background SSH forwards |
| `s` | SSH: scp file/folder transfer |
| `e` | Kube: exec a command in a pod |
| `P` | Db: local proxy tunnel for a GUI client |
| `l` / `u` | Db/Apps: certificate login / logout |
| `S` / `M` | active sessions (list/join) / MFA devices (list/add/remove) |
| `a` / `d` / `D` / `n` | Requests: approve / deny / drop / new |
| `g` / `d` | Tokens: generate / remove join token |
| `n` / `R` | Users: new / reset selected |
| `L` / `O` | login / logout |
| `p` | settings |
| `?` | help |
| `q` / `Esc` | quit (or close the open popup) |

## Configuration

Everything works out of the box. For defaults, drop a `config.toml` in your per-OS config
dir - or just edit and save it from the Settings screen (`p`):

- **Linux** - `$XDG_CONFIG_HOME/teleport-tui/config.toml` (default `~/.config/…`)
- **macOS** - `~/Library/Application Support/teleport-tui/config.toml`
- **Windows** - `%APPDATA%\teleport-tui\config.toml`

An administrator can also deploy a **system-wide** `config.toml`, read first and
overridden key by key by the per-user file (the Settings screen only writes the per-user
one, and never copies system values into it):

- **Linux / macOS** - `/etc/teleport-tui/config.toml`
- **Windows** - `%ProgramData%\teleport-tui\config.toml`

A world-writable system file is ignored (it can name the programs teleport-tui runs).

```toml
# Override binary locations (otherwise resolved from PATH / known install dirs)
tsh_path  = "/usr/local/bin/tsh"
tctl_path = "/usr/local/bin/tctl"

# Auto-refresh the active tab every N seconds (omit or 0 to disable)
refresh_seconds = 30

# Default connection users (blank = let tsh/tctl choose)
default_login = "root"      # SSH login
kube_user     = "dev"       # tsh kube --as
db_user       = "readonly"  # tsh db connect --db-user

# Kubernetes launchers offered when opening a kube cluster (comma-separated).
# "shell" opens your $SHELL with $KUBECONFIG set; any other value runs that tool.
kube_tools = "shell,k9s"

# Login-form defaults
proxy = "root.example.com"
user  = "alice"
auth  = "local"   # "" | local | passwordless | sso | <connector name>
mfa   = "otp"     # "" | otp | cross-platform | platform | sso | browser | auto
```

### Launch environment hook

`launch_env_command` runs a helper right before a Kubernetes launcher starts, and adds
the `KEY=VALUE` lines it prints to **that launcher's environment only**: nothing is
exported to your shell or written to disk, and the values die with the tool. Typical use:
hand `k9s` (and the plugins it runs, such as HolmesGPT) a per-user API key fetched from an
internal service.

```toml
launch_env_command = "/usr/local/bin/fetch-launch-env"  # absolute path, run without a shell
launch_env_tools   = "k9s"   # launchers it applies to (default: every kube_tools entry but "shell")
```

The helper receives the context in `TELEPORT_TUI_KIND` (`kube`), `TELEPORT_TUI_TOOL`,
`TELEPORT_TUI_CLUSTER`, `TELEPORT_TUI_KUBE_CLUSTER`, `TELEPORT_TUI_KUBE_USER` (when set) and
`TELEPORT_TUI_TSH` (the `tsh` in use, e.g. to read the Teleport identity), and must answer
within 10 s:

```sh
#!/bin/sh
# stdout: one KEY=VALUE per line (blank lines and # comments ignored)
echo "ANTHROPIC_API_KEY=$(fetch-key-for "$TELEPORT_TUI_KUBE_CLUSTER")"
```

If it fails, times out or prints an invalid line, the tool still starts, without the
variables, and the reason is shown once it exits and logged as `LAUNCH_ENV_FAILED`. Values
are never displayed or logged, and it cannot override `KUBECONFIG`. Note that anything
handed to a local process stays readable by the same OS user (`/proc/<pid>/environ`): the
hook keeps a key out of sight, not out of reach.

## Logs

Structured errors are appended as JSON Lines to the per-OS state dir, so you can grep a
bad run:

- **Linux** - `$XDG_STATE_HOME/teleport-tui/errors.jsonl` (default `~/.local/state/…`)
- **macOS** - `~/Library/Logs/teleport-tui/errors.jsonl`
- **Windows** - `%LOCALAPPDATA%\teleport-tui\errors.jsonl`

```bash
jq 'select(.code=="CERT_EXPIRED")' ~/.local/state/teleport-tui/errors.jsonl
```

## Under the hood

Rust + ratatui, laid out as a hexagonal/DDD Cargo workspace (`domain` / `application` /
`infrastructure` / `tui`) so the core has zero knowledge of ratatui, `tsh` or JSON - which
keeps it testable and the CLI adapters swappable. Contributions welcome; the CI quality
gate runs on Linux/macOS/Windows:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check        # supply chain: advisories, licenses, sources
cargo machete           # no unused dependencies
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
```
