# Burnbox

**Zero-trust, ephemeral sandboxes for untrusted repos, take-home tests, build scripts, and AI coding agents.**
One command strips your secrets, refuses to mount your `$HOME`, blocks your LAN, proves it with a PASS/WARN/FAIL security receipt, and burns the sandbox on exit.
Pure Rust, zero external crates, never escalates privileges — runs on macOS Apple Silicon and Linux.

### Try it in one command

Install the prebuilt binary — no Rust toolchain, no Docker. Works on macOS
Apple Silicon, Linux x86_64 and Linux arm64:

```sh
curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | sh
```

Or with Homebrew on macOS Apple Silicon:

```sh
brew install rijan-poudel/tap/burnbox
```

Prepare the host for the Tier 2/3 Linux microVM (Tart + Softnet + base image —
the one explicit command that may run Homebrew and `sudo`):

```sh
burnbox setup --yes
```

Then run a real sandbox on the bundled sample app, from inside a checkout of
this repository:

```sh
burnbox run examples/hello-web --open
```

For a project of your own, `cd` into that project first and point Burnbox at
the current directory. `.` is a real path, so these lines work as-is — there is
no path to fill in:

```sh
burnbox run . --open
burnbox run . --profile agent --exec "rm -rf /"
```

Driving Burnbox from a coding agent (Claude Code, Codex, Cursor)? The same
binary is an MCP server:

```sh
burnbox mcp
```

To inspect a repo without booting anything (the PASS/WARN/FAIL security receipt
on the synthetic fixture in this checkout):

```sh
burnbox audit tests/fixtures/dirty-repo
burnbox run tests/fixtures/dirty-repo --dry-run
```

(One command per line, no trailing `#` comments — interactive zsh treats `#` as
an argument unless `setopt interactive_comments` is on, so comments inside a
pasted block become arguments to the command.)

The installer downloads the release archive for your platform, verifies its
SHA-256 against the release's `SHA256SUMS`, and installs to
`~/.local/bin/burnbox` (or `/usr/local/bin` when that is writable). It never
runs `sudo` and never installs packages. `burnbox setup` prints its plan first
and only executes when you pass `--yes`; `burnbox doctor` shows what is still
missing. On Linux, `burnbox setup --yes` never runs Homebrew or `sudo` — Tier
2/3 is macOS-only in Phase 1, so it just checks that Tier 1's `bwrap` is present
and tells you what to install if it is not.

No installer wanted? Build and run from a checkout (Rust 1.88+):

```sh
cargo build --release -p burnbox-cli --bin burnbox && ./target/release/burnbox audit tests/fixtures/dirty-repo
```

Or stay in Docker:

```sh
docker build -t burnbox . && docker run --rm -v "$PWD:/work:ro" burnbox audit /work
```

---

## `burnbox audit tests/fixtures/dirty-repo` — real output

```text
burnbox run — /home/user/Burnbox/tests/fixtures/dirty-repo
  route: tier=linux (Tier 2 Linux microVM (separate kernel)) profile=web net=allowlist target is a directory
  signals: package.json; vite.config.*
  envelope: 4 vCPU / 4G RAM / 20G disk / host bind 127.0.0.1
  backend: backend=tart
  sync: 9 files, 9216 bytes in sanitized tar

Burnbox Pre-flight Audit Receipt
[PASS] $HOME                    NOT MOUNTED (one-way tar sync only)
[PASS] Secret stripping         13 paths stripped, 0 files scrubbed, 9 files synced
[PASS] Env allowlist            1 safe vars, 2 sensitive vars blocked
[PASS] Egress                   READ-ONLY ALLOWLIST (15 domains) + LAN/METADATA BLOCKED (Softnet; gateway host IP reachable for the proxy)
[PASS] Host bind                127.0.0.1 only (no Local Network prompt)
[PASS] Envelope                 4 vCPU / 4G RAM / 20G sparse disk (host-enforced)
[PASS] Auto-burn                ARMED (PID-locked + signal traps + reaper)
[PASS] Clipboard                OFF
[FAIL] Backend                  tart [separate-kernel, gpu, snapshots, nested-virt, gui, auto-localhost, netfilter] — MISSING: tart (macOS Virtualization.framework)
[FAIL] VERDICT                  refusing to boot (fail closed)

Skipped secrets
  13 secret/sensitive paths stripped before sync:
  - .aws                                     host credential directory
  - .env                                     secret file
  - .env.local                               environment secret file
  - .npmrc                                   secret file
  - .ssh                                     host credential directory
  - credentials.json                         secret file
  - escape-link                              dangling or escaping symlink
  - firebase-serviceAccount.json             service account credentials
  - id_ed25519.pub                           SSH private key
  - id_rsa                                   SSH private key
  - local.properties                         secret file
  - server.pem                               private key / certificate
  - tls.key                                  private key / certificate

Backend fix
  fix: Tart requires macOS. On Linux, use --tier lite --net none (bwrap), or install QEMU/libkrun in Phase 2.
```

A fresh clone has no `tests/fixtures/dirty-repo/.git/` (Git refuses to track nested
`.git/` directories), so `.git/hooks` is absent and nothing is scrubbed in place.
`tests/fixtures/make_dirty_repo.sh` materializes the full fixture — including the
malicious `.git/config` and `hooks/pre-commit` — for the test suite and for anyone
who wants to see the `.git` handling live. The env counts depend on what your
shell exports — a macOS laptop with a dev environment will show more blocked
sensitive vars than this bare container sample.

Every isolation invariant passed; the run **refuses to boot** here only because this
machine is Linux without Tart — that is the fail-closed contract, not an error.
On Apple Silicon with Tart (or with the mock backend: `BURNBOX_USE_MOCK=1 burnbox audit tests/fixtures/dirty-repo`)
the Backend line is `[PASS]` too.

---

## Docker

Docker Desktop (or any Docker daemon) must be running. Run these **from inside a checkout** of this repo.

```sh
docker build -t burnbox .
docker run --rm -v "$PWD:/work:ro" burnbox audit /work
docker run --rm -v "$PWD:/work:ro" burnbox run /work --dry-run
docker run --rm burnbox --help
docker compose run --rm burnbox
```

One-liner from a fresh clone: `docker build -t burnbox . && docker run --rm -v "$PWD:/work:ro" burnbox audit /work`.

The `docker-compose.yml` runs the container read-only, drops all capabilities, and
keeps run state in tmpfs. The image never installs anything at runtime and never
runs `sudo`.

## Install

Prebuilt binaries for macOS Apple Silicon (arm64), Linux x86_64 and Linux arm64.
No Rust toolchain is needed; the downloads are verified against the release's
`SHA256SUMS` before anything is installed.

One command — detects the platform, verifies the SHA-256, installs to
`~/.local/bin/burnbox`, and prints a PATH note if that directory is not on your
`PATH` yet:

```sh
curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | sh
```

Same installer with an explicit version pin or a custom prefix:

```sh
curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | BURNBOX_VERSION=0.2.4 sh
curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | BURNBOX_PREFIX="$HOME/bin" sh
```

`install.sh` lives in the repository root *and* is attached to every release, so
the URL above always serves the copy that matches the release it installs.

### Homebrew (macOS Apple Silicon)

```sh
brew install rijan-poudel/tap/burnbox
```

The formula lives in this repo at [packaging/homebrew/burnbox.rb](packaging/homebrew/burnbox.rb)
and is served from a separate tap repository, `rijan-poudel/homebrew-tap`, which
must exist and be **public** for `brew install` to work — so the GitHub repo has
to be public first. The formula's `caveats` point at the same `burnbox setup
--yes` command as below.

To publish or refresh the tap after a release:

```sh
sh scripts/update_formula.sh 0.2.4 --tap
```

That reads the digest for `burnbox-darwin-arm64.tar.gz` from the release's
`SHA256SUMS` (falling back to the asset digest on the GitHub Releases API if the
download is blocked), writes the version and digest into
`packaging/homebrew/burnbox.rb`, and — with `--tap` — commits the result to
`rijan-poudel/homebrew-tap` as `Formula/burnbox.rb`. It needs a `gh` login (or
`GH_TOKEN`) that can write the tap repository.

The release workflow runs the same script after publishing, so `main`'s formula
is re-pinned automatically; the tap push is automated too when the repository
secret `HOMEBREW_TAP_TOKEN` (a token with write access to
`rijan-poudel/homebrew-tap`) is set — otherwise the workflow prints a notice and
you run the `--tap` command above once. Without `--tap`, the script prints the
manual copy/push steps instead.

### Manual download

Every release publishes `burnbox-darwin-arm64.tar.gz`,
`burnbox-linux-x86_64.tar.gz`, `burnbox-linux-arm64.tar.gz` and `SHA256SUMS`.
Each archive has one top-level directory `burnbox-<platform>/` holding the
`burnbox` binary, `LICENSE`, `README.md` and the bundled sample app
`examples/hello-web/index.html`:

```sh
curl -fsSLO https://github.com/rijan-poudel/Burnbox/releases/latest/download/burnbox-linux-x86_64.tar.gz
curl -fsSLO https://github.com/rijan-poudel/Burnbox/releases/latest/download/SHA256SUMS
grep burnbox-linux-x86_64.tar.gz SHA256SUMS | sha256sum -c -
tar -xzf burnbox-linux-x86_64.tar.gz
install -m 755 burnbox-linux-x86_64/burnbox "$HOME/.local/bin/burnbox"
```

`grep <asset> SHA256SUMS | sha256sum -c -` verifies only the file you downloaded
(the whole `SHA256SUMS` also lists the other two platforms, which would just be
reported as missing). On macOS use `shasum -a 256 -c -` in place of `sha256sum
-c -`, and swap `burnbox-linux-x86_64.tar.gz` for `burnbox-darwin-arm64.tar.gz`
or `burnbox-linux-arm64.tar.gz`.

### If `burnbox --version` still shows an older version

The installer writes to `~/.local/bin/burnbox`, but a shell runs whichever
`burnbox` comes **first** on `PATH`. If an older copy sits earlier — typically
`/opt/homebrew/bin/burnbox` from an earlier `brew install` — `burnbox`
keeps running that one. `burnbox doctor` names both the binary answering and
the shadowing one; the fix is one of:

```sh
export PATH="$HOME/.local/bin:$PATH" && hash -r
rm /opt/homebrew/bin/burnbox
```

`hash -r` clears the shell's cached command path (zsh: `rehash`).

### After installing: prepare the host for Tier 2/3

Tier 2/3 boots a real Linux microVM and needs Tart, Softnet (with its SUID bit)
and a ~3 GB base image. One explicit command does all of it:

```sh
burnbox setup --yes
```

It prints the plan first; without `--yes` it changes nothing. Check with
`burnbox doctor` afterwards.

### Build from source (any platform, including Intel Macs)

Requires Rust 1.88+ (`curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`)
and is fully offline — zero external crates.

From inside a checkout of this repository:

```sh
sh install.sh
```

`sh install.sh` tries the prebuilt download first and falls back to
`cargo build --release` when the download is impossible. To force a source
build from the checkout, or to clone and build from anywhere (once the repo is
public), or to pick a different install directory:

```sh
sh install.sh --from-source
curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | sh -s -- --from-source
curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | BURNBOX_PREFIX="$HOME/bin" sh
sh install.sh --setup
```

While the repository is private, `raw.githubusercontent.com` returns 404 (it
does not serve private repos), so the `releases/latest/download/...` URLs above
only work once it is public. Use one of these instead in the meantime:

```sh
gh repo clone rijan-poudel/Burnbox && cd Burnbox && sh install.sh
gh api repos/rijan-poudel/Burnbox/contents/install.sh -H "Accept: application/vnd.github.raw" | sh
```

The installer is honest by design: it **never runs `sudo`** and **never silently
installs packages**. `install.sh --setup` (or `burnbox setup --yes`) is the one
explicit command that may run Homebrew, `sudo` (Softnet's SUID bit) and
`tart clone`.

---

## MCP server (Claude Code, Codex, Cursor)

`burnbox mcp` is a Model Context Protocol server: JSON-RPC 2.0 over stdio,
newline-delimited, zero external crates. It exposes seven tools to an agent:

| Tool | What it does |
| :--- | :--- |
| `audit` | Pre-flight PASS/WARN/FAIL receipt + structured verdict; never boots |
| `run` | Boot a sandbox, sync the sanitized target, run `exec` inside it, return exit code + output |
| `diff` | Unified diff of what changed inside the sandbox |
| `pull` | Copy reviewed changes back — **preview only by default** (`dry_run:false` applies, with a lossless backup) |
| `ports` | Forwarded `http://localhost:…` URLs |
| `ls` | List sandboxes (id, status, tier, pid, liveness, target) |
| `burn` | Stop + delete a sandbox (base images are never touched) |

What is still true in MCP mode:

- **Phase 1 uses `tart exec`, not SSH.** Tier 2/3 talks to the guest through the
  Tart CLI (`tart exec` for commands, `tart run` for the VM); there is no
  sshd and no SSH key in the guest.
- **No host directory is ever mounted.** There is no read-write mount to enable:
  `--danger-mount-rw` is not an option, and MCP mode refuses the JSON argument
  `danger_mount_rw` (and refuses the flag if it appears inside any string).
- **No LAN exposure.** Port proxies bind `127.0.0.1` only; MCP mode never sets
  `--expose-lan` and refuses the JSON argument `expose_lan`.
- **Concurrency cap.** At most `--max-sandboxes` (default **2**) live sandboxes on
  the host (running or kept, whether started by the server or by the CLI). `run`
  is refused before booting when the cap is reached, and the refusal names the
  ids to burn.
- **Exec timeout.** `run` has a default **120 s** wall-clock timeout
  (`--exec-timeout SECS`, ceiling 600 s). On timeout the server sends the child
  `burnbox run` a SIGTERM, letting its own cleanup burn the sandbox; the call
  returns `refused: burnbox run did not complete …` with a timeout error code.
- **Clean burn on exit and on EOF.** Sandboxes the server created are burned when
  the client closes stdin (EOF) and on SIGINT/SIGTERM. A burn that fails (e.g.
  `tart delete` refused) is reported and makes the exit non-zero — the manifest
  is kept so `burnbox gc` retries, and the server never claims "burned on exit"
  for a VM that survived.
- **`pull` never writes by default.** It previews (which files would change);
  only `dry_run:false` applies, with the baseline conflict check + backup, so
  `burnbox undo <run-id>` restores the host.

### Claude Code

Project-scoped `.mcp.json` (this repository ships one — copy it into your own
project, or add the server with the CLI):

```sh
claude mcp add burnbox -- burnbox mcp
```

```json
{
  "mcpServers": {
    "burnbox": {
      "command": "burnbox",
      "args": ["mcp"],
      "env": { "NO_COLOR": "1" }
    }
  }
}
```

### Codex

`~/.codex/config.toml` (or `.codex/config.toml` in a trusted project) — note the
TOML table name is `mcp_servers`, not `mcpServers`:

```sh
codex mcp add burnbox -- burnbox mcp
```

```toml
[mcp_servers.burnbox]
command = "burnbox"
args = ["mcp"]
```

### Cursor

`.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` globally:

```json
{
  "mcpServers": {
    "burnbox": {
      "command": "burnbox",
      "args": ["mcp"],
      "env": { "NO_COLOR": "1" }
    }
  }
}
```

If `burnbox` is not on the agent's `PATH`, use the absolute path from
`command -v burnbox` as `command`. Options (`burnbox mcp --max-sandboxes 2
--exec-timeout 120`) go in `args`.

---

## Why Burnbox

Running `npm install` from a stranger's repo, opening a take-home test, double-clicking a random `.dmg`, or letting an AI agent run autonomous commands are all the same problem: **untrusted code on your machine.**

Burnbox wraps any target in a disposable sandbox, proves it with a security receipt, and burns it on exit:

| Threat | Burnbox's answer |
| :--- | :--- |
| Repo ships `.env`, `id_rsa`, `.aws/credentials`, a `.npmrc` token, a malicious `.git/hooks/pre-commit` | **One-way sanitizer** strips them (and scrubs `.git/config` PATs) before a single byte crosses the boundary |
| Installer / take-home reads `~/.ssh`, `~/.aws`, browser profiles | **Zero host `$HOME` mounts ever**; Tier 1 Seatbelt denies them explicitly; Tier 2/3 get a fresh VM |
| Build script exfiltrates your code to an allowlisted endpoint | **Capability-scoped egress proxy**: read-only domains restrict request methods and uploads need `--allow-upload <domain>`; HTTPS inner-method enforcement is a documented limitation |
| Script scans your LAN, hits `169.254.169.254`, or rebinds DNS to `127.0.0.1` | **Always-blocked CIDRs** (incl. IPv4-mapped `::ffff:` forms) + resolve-once-and-dial-validated-IP DNS-rebinding defense |
| Agent runs `rm -rf /` | It's inside the sandbox; `burnbox diff` shows the damage, `burnbox undo` rolls back |
| Crash / Ctrl-C leaves VM running and RAM held | **PID-locked manifests + signal traps + `burnbox gc` reaper**; non-`--keep` sandboxes always stop and delete |

---

## Commands

```text
burnbox run [target]                    Auto-route tier, audit, boot, auto-localhost, burn on exit
  --tier auto|lite|linux|macos          Override auto-detected tier
  --profile web|api|android|macos|interview|agent
  --net allowlist|nat|none              Default: allowlist (LAN/loopback/metadata always blocked)
  --allow <domain>                      Allow additional read-only (GET/HEAD) domain
                                        (bare host, `*.wildcard`, or a pasted URL)
  --allow-upload <domain>               Allow POST/PUT/PATCH/DELETE to a specific domain
  --gpu                                 Request virtio-gpu/Venus acceleration (Tier 2)
  --clipboard off|on                    Default: off
  -p, --port <port>                     Pre-forward a specific guest port
  --open                                Open host browser once a web port responds
  --max-mem 4G --max-cpus 4 --max-disk 20G
  --keep                                Preserve delta overlay after exit
  --dry-run                             Print receipt, skipped secrets, and execution plan
  --exec "<cmd>"                        Run a command and exit (ideal for CI & agents)
  --cmd "<cmd>"                         Launch a long-running command inside the sandbox
                                        (e.g. --cmd "npm run dev"); stays up until Ctrl-C.
                                        Auto-detected from package.json when omitted.
  --env KEY=VAL                         Pass an explicit safe env var
  --timings                             Print a millisecond breakdown: audit, clone/claim,
                                        boot/ready, sync_in, first_exec, dependency_cache, burn
  --no-warm                             Skip the warm pool and cold-boot even if one is ready
  --no-cache                            Bypass lockfile dependency archive reads and writes

burnbox warm [--count 1] [--stop]       Keep pre-booted, clean, zero-mount Linux clones ready
                                        so `burnbox run` starts in well under a second.
                                        --stop burns the whole pool.
burnbox bench [--tier lite|linux] [--warm]
                                        Measure real cold vs warm latency per phase, plus the
                                        localhost proxy round-trip in ms
burnbox redteam [--tier linux] [--json] Boot a disposable Linux VM and run the 7-check
                                        isolation scorecard; JSON is CI-friendly

burnbox setup [--tier linux|macos|all]  One-time host setup: brew install Tart + Softnet,
                                        set Softnet's SUID bit (sudo), clone the base image.
                                        Prints the plan; --yes executes it.
burnbox init [--tier linux|macos|all]   One-time base image setup with disk-size confirmation
burnbox audit [target]                  Pre-flight PASS/WARN/FAIL security receipt
burnbox doctor                          Check hardware, Apple Silicon gen, backends, disk, perms
burnbox ls [--json]                     List active/kept sandboxes, the warm pool, base images, disk usage
                                        (--json emits one machine-readable object)
burnbox ports [run-id]                  Live forwarded localhost URLs
burnbox diff [run-id]                   Unified diff of changes made inside the sandbox
burnbox pull [run-id] [subpath]         Copy reviewed changes back (with lossless backup)
burnbox undo [run-id]                   Lossless rollback of the last `burnbox pull`
burnbox burn [run-id | --all]           Stop & delete ephemeral clones (protects base images)
burnbox gc [--burn-kept]                Reap crashed sandboxes, dead warm VMs, orphaned claims
                                        (kept sandboxes survive; --burn-kept burns them too)
burnbox mcp [--max-sandboxes N] [--exec-timeout SECS]
                                        MCP server (JSON-RPC 2.0 over stdio) for coding agents:
                                        audit, run, diff, pull, ports, ls, burn
```

---

## Isolation scorecard: `burnbox redteam`

`burnbox redteam` boots a real, disposable Linux VM, runs seven checks inside
that guest, and auto-burns it through the normal run cleanup guard. It prints a
PASS/FAIL table and exits non-zero if any check fails or the burn cannot be
verified. `--json` emits one machine-readable document for CI and bug reports.
The checks cover host `/Users` invisibility, secret environment variables,
metadata and LAN blocking, direct LAN access with proxies disabled, and
read-only versus upload access to the npm registry.

```sh
burnbox redteam
burnbox redteam --tier linux --json
```

The network checks use the same capability proxy as a normal run. A proxy
denial is identified by Burnbox's response body, so an upstream 403 alone does
not count as proof that Burnbox blocked the request. In particular, HTTPS uses
`CONNECT`: the current proxy authorizes the tunnel before the encapsulated
method is visible. Therefore an npm 403 after a successful tunnel (`denied=0`)
makes check 6 FAIL. This is intentional fail-closed behavior and documents the
current HTTPS method-enforcement limitation. Mock mode is explicitly labeled
as simulated and is intended for parser/lifecycle tests, not as a substitute
for a real VM scorecard.

---

## Speed: warm pool, dependency cache, streaming port watch, `--timings` and `bench`

Burnbox is built to feel instant on an Apple Silicon Mac without weakening a
single isolation guarantee — no host `$HOME` mount, no secrets in a pooled
sandbox, and every sandbox still auto-burns on exit.

```sh
burnbox warm
burnbox run . --timings
burnbox bench --tier linux --warm
```

**Lockfile dependency cache.** For targets with `package-lock.json`,
`pnpm-lock.yaml`, `yarn.lock`, or `Cargo.lock`, Burnbox can run the corresponding
install/build inside the sandbox on a cache miss and store a verified archive of
`node_modules` or `target` under `~/.burnbox/cache/<hash>/`. The key includes the
exact lockfile hash, package manager, tier, host platform, and sanitized source archive hash.
Later identical inputs restore the archive instead of repeating the install or
build. Archives are hash- and metadata-verified, normalized to regular files and
directories, and rejected if they contain traversal, absolute paths, symlinks,
or paths outside the dependency root. Cache failures fall back to the normal
run; `--no-cache` disables both cache reads and writes (and therefore the
automatic install/build).

**Warm VM pool (`burnbox warm`).** One clean, offline-capable Linux clone
(`burnbox-warm-<id>`) is kept booted and empty in the background. It has never
seen your project, your `$HOME`, or a secret. `burnbox run` claims it with a
single atomic rename (exactly one run can win), applies the same per-run
sanitized tar stream and egress proxy as a cold boot, prints
`[fast] claimed warm VM <id> in <ms>ms`, and auto-burns it on exit like any
other sandbox. `--no-warm` forces a cold boot; `burnbox warm --stop` empties the
pool; `burnbox ls` shows pool entries and `burnbox gc` reaps dead ones and
orphaned claims.

**Streaming port watch.** Instead of spawning a fresh `tart exec` for every
poll, one persistent `tart exec` streams a `/proc/net/tcp{,6}` snapshot every
250 ms and prints only open/close diffs. If the stream drops, it reconnects; if
it cannot reconnect it falls back to the polling watcher automatically. (Tier 1
reads the shared host `/proc` directly — no child process at all.) The localhost
proxy uses a blocking accept with a self-connect wake, so an idle first request
costs sub-millisecond latency instead of a poll tick.

**`--timings`.** Prints exact milliseconds for `audit`, `clone/claim`,
`boot/ready`, `sync_in`, `first_exec`, `dependency_cache`, `burn`, `total`, and
the path taken (`cold` or `warm <pool-id> (claimed in <ms>ms)`). Interactive
runs measure the guest launch/spawn as `first_exec` too.

**`burnbox bench [--tier lite|linux] [--warm]`** runs the same lifecycle and
reports the measured milliseconds per phase for the cold path (and the warm path
only when a pooled VM is actually claimed — an empty pool is reported as skipped,
never faked), plus the median `localhost` proxy round-trip in ms. Numbers are
whatever your host actually measured — nothing is hard-coded.

**`burn`/`gc` are honest about failure.** If a sandbox VM cannot be deleted (tart
missing, delete refused) the manifest is kept so the next `burnbox burn` /
`burnbox gc` retries, instead of reporting success and leaking the VM.
Deliberately kept sandboxes (`--keep`) survive a plain `burnbox gc`; use
`burnbox burn <id>` or `burnbox gc --burn-kept` to remove them.

---

## Tiers (auto-routed, always overridable)

| Tier | What it is | Isolation | When chosen |
| :--- | :--- | :--- | :--- |
| **1 · `lite`** | macOS `sandbox-exec` deny-first profile, or Linux `bwrap --unshare-net` | Process-level (shares host kernel). Fast lane for a single script with `--net none`. | `--fast`, `--tier lite` |
| **2 · `linux`** | Tart microVM (separate Linux kernel) via `Virtualization.framework` | **Separate kernel.** Default for web/API/Android/agent repos. | `package.json`, `build.gradle`, `pyproject.toml`, `Cargo.toml`, … |
| **3 · `macos`** | Tart macOS desktop VM clone | **Separate kernel + separate OS.** | `.app`, `.dmg`, `.pkg`, `*.xcodeproj` |

`--tier` / `--profile` always override auto-detection. Explicit overrides are recorded in the receipt's `signals:` line so you always see *why* a tier was chosen.

---

## Security model

- **One-way sync only.** Files cross into the sandbox as a scrubbed POSIX tar stream. No host directory is ever mounted. No host `$HOME`.
- **Sanitizer** drops secrets (`.env*` except examples, `*.pem`, `*.key`, `id_rsa*`, `.ssh`, `.aws`, `.gnupg`, `.kube`, `.npmrc`, `.pypirc`, `.netrc`, `credentials.json`, `*serviceAccount*.json`, `local.properties`, `.git/hooks`, …), scrubs credential lines from `.git/config`, drops escaping symlinks, and skips noisy dep dirs by default. Every skipped path is reported.
- **Env allowlist.** Only `TERM`, `LANG`, `TZ`, `NO_COLOR` + explicit `--env KEY=VAL` reach the guest. Anything matching `*TOKEN*`, `*SECRET*`, `*KEY*`, `*PASS*`, `AWS_*`, `DATABASE_URL`, … is refused even if you pass it explicitly.
- **Capability-scoped egress.** HTTP/CONNECT proxy requires a per-run CSPRNG token (32 bytes from `/dev/urandom`, fail-closed — never a weak fallback). Read-only allowlisted domains restrict proxy request methods; mutations need `--allow-upload <domain>`. HTTPS `CONNECT` tunnels currently expose only the destination, not the encapsulated method, so method restrictions inside HTTPS are a known limitation; redteam check 6 fails closed when Burnbox cannot verify the denial. Private/LAN/loopback/metadata/CGNAT CIDRs are always blocked — including IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) which is unwrapped before matching. DNS is resolved once inside the proxy with every returned IP validated before dialing (DNS-rebinding defense). Sandboxed tools find the proxy through injected `HTTP_PROXY`/`HTTPS_PROXY` (`http://<per-run-token>@host:port`, which curl/npm/pip/git turn into `Proxy-Authorization: Basic`).
- **Tier 2/3 egress needs Softnet.** A Tart VM's NIC is filtered by **Softnet** (`tart run --net-softnet`), which drops every non-global IPv4 destination — LAN, link-local/metadata (`169.254.169.254`), CGNAT — and, for `--net none`, blocks `0.0.0.0/0` outright. The capability proxy listens on the VM's gateway IP (the one host address Softnet keeps reachable) with a per-run token. Without Softnet the audit reports `[FAIL] Egress` and refuses to boot — it never claims containment it cannot enforce.

  Softnet needs **root** to create its `vmnet` interface and tune DHCP: its README requires either a **SUID bit on the binary** or **passwordless sudo**. Burnbox checks both up front (in `audit`, `doctor`, and `run`) and fails closed with the exact fix rather than mid-boot. One command does all of it (Tart, Softnet, the SUID bit, the base image):

  ```sh
  burnbox setup --yes
  ```

  Without `--yes` it prints the plan only. `burnbox setup` is the one command that may run Homebrew, `sudo` (for Softnet's SUID bit) and `tart clone`; every other command is read-only and just prints what to run. `burnbox doctor` shows `softnet found (ready)` when the `setuid` bit is set (or `sudo -n true` succeeds), and `softnet found, but cannot get root` with the fix otherwise. Requires macOS 26 (Tahoe).
- **Fail closed.** If any isolation invariant fails (missing backend, bad envelope, unsafe host bind), Burnbox refuses to boot with a clear receipt rather than degrading silently.
- **Never escalates implicitly, never silent installs.** `run`/`audit`/`doctor` only print the exact command for *you* to run (their only `sudo` call is `sudo -n true`, a non-interactive probe for passwordless sudo). The single command that may run Homebrew, `sudo` and `tart clone` is `burnbox setup --yes` — printed as a plan first, executed only on that explicit flag.
- **Host-side resource ceilings.** vCPU, RAM, sparse-disk, and proxy connection caps are enforced on the host — never trusted to guest cgroups alone.
- **Symlink-fenced deletion** on the host (`remove_under` canonicalizes and blocks `.`, `..`, root itself, and escapes).

---

## Limits & honest truths

- **Proctoring apps.** Burnbox **never** ships anti-VM spoofing. HackerRank's browser-based Secure Mode and Proctor Mode do not block VMs; **HackerRank Desktop App Mode** (employer opt-in) explicitly prevents launching inside a VM. If a recruiter requires Desktop App Mode, ask for a browser test or use a clean dedicated machine. See [docs/PROCTORING.md](docs/PROCTORING.md).
- **Nested virtualization on Apple Silicon.** `Virtualization.framework` supports nested hardware virtualization only for **Linux ARM64 guests on M4+** — never for macOS guests (`HV_UNSUPPORTED`). That is why Android/KVM workloads route to Tier 2 (`linux`), never Tier 3. See [docs/ANDROID.md](docs/ANDROID.md).
- **GPU.** `--gpu` requests `virtio-gpu` + Venus/MoltenVK acceleration (Phase 2 embedded backend). With the Phase 1 Tart backend it is a request that must be verified against the base image; Burnbox says so in the receipt instead of pretending.
- **Guest transport, Phase 1.** Tier 2/3 command execution is `tart exec` and the VM itself is `tart run` — no SSH server or SSH key is involved. A static `burnbox-init` over `virtio-vsock` is a Phase 2 item.
- **Tier 1 is process-level.** `lite` shares the host kernel. It is a fast lane for a single script with `--net none`, not a substitute for a separate-kernel VM on untrusted binaries.
- **Linux hosts, Phase 1.** Tier 1 (`bwrap --unshare-net`, offline) works today. Tier 2/3 via Tart is macOS-only in Phase 1; a native Linux KVM backend is Phase 2. Prebuilt binaries cover macOS Apple Silicon (arm64), Linux x86_64 and Linux arm64; Intel Macs and other Linux arches build from source (`sh install.sh --from-source`).
- **Docker.** The container gives you the CLI, audit receipt, sanitizer, and `--dry-run` plan anywhere. Real VM boot (Tart) needs macOS on the host, so inside a Linux container the receipt correctly shows `[FAIL] Backend` and refuses to boot — or use the deterministic mock backend (`BURNBOX_USE_MOCK=1`) to explore the lifecycle.
- **Warm pool honesty.** `burnbox warm` pools Linux clones only, and only on a host where Tart is ready. It holds no project files, mounts nothing from `$HOME`, and carries no secrets — a claim hands the empty clone to a run, which then applies the same sanitized tar + egress proxy as a cold boot and burns it on exit. `burnbox bench` reports whatever your host actually measured; on a host where a tier is not ready (for example a Linux container without `bwrap`) it prints the exact missing prerequisite instead of inventing numbers.
- **Disk reality.** The default Linux base is a real Ubuntu cloud image — roughly 3 GB compressed to download, ~5 GB on disk once cloned. It is pulled **only** by `burnbox init`, never by `burnbox run`. The ~20 GB macOS desktop base is downloaded **only** when you run `burnbox init --tier macos`.

---

## Architecture & research

Burnbox is built on 2025–2026 systems research: a hypervisor-neutral backend trait (the `NOFire AI/hvi` lesson — never fork the VMM state machine per OS), one-way sanitized sync, capability egress (Anthropic's 2026 containment finding — an allowlisted upload endpoint is an exfiltration path), and a roadmap to copy-on-write delta checkpoints (`DeltaBox`, USENIX ATC '26), in-process minimal VMMs (`Dragonball`, `StratoVirt`), `virtio-balloon` elastic RAM, and on-demand restore (`Cloud Hypervisor` v52).

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — crates, data flow, the `HypervisorBackend` trait, backend matrix
- [docs/RESEARCH.md](docs/RESEARCH.md) — full citations and what Burnbox borrows from each
- [docs/ANDROID.md](docs/ANDROID.md) — Android builds, KVM emulator, nested-virt reality
- [docs/PROCTORING.md](docs/PROCTORING.md) — what works, what doesn't, and what Burnbox refuses to do

---

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p burnbox-cli --bin burnbox
```

The `run` lifecycle can be exercised end-to-end without a hypervisor via the deterministic in-memory backend:

```bash
BURNBOX_USE_MOCK=1 burnbox run tests/fixtures/dirty-repo --tier lite --net none --exec "echo hi"
```

CI runs against that mock backend (and fake `tart` shims), so the Tier 2 paths that need a real hypervisor — the warm VM pool, the streaming port watch + port bridge, `burnbox bench --tier linux`, and the guest-export `diff`/`pull` path for a `--keep` run — are only exercised on real hardware. On an Apple Silicon Mac with Tart + Softnet installed (`burnbox setup --yes`), one command walks through all of them and prints PASS/FAIL per check (it uses an isolated `BURNBOX_HOME` and cleans up after itself):

```sh
sh scripts/smoke-macos.sh
```

## License

MIT — see [LICENSE](LICENSE).
