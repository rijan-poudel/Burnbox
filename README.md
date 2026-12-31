# Burnbox

**Zero-trust, ephemeral sandboxes for untrusted repos, take-home tests, build scripts, and AI coding agents.**
One command strips your secrets, refuses to mount your `$HOME`, blocks your LAN, proves it with a PASS/WARN/FAIL security receipt, and burns the sandbox on exit.
Pure Rust, zero external crates, never escalates privileges — runs on macOS Apple Silicon and Linux.

### Try it in one command

From inside a checkout of this repository (comments omitted so every line pastes cleanly into zsh or bash):

```sh
docker build -t burnbox . && docker run --rm -v "$PWD:/work:ro" burnbox audit /work
```

No Docker? Build and run the binary directly (Rust 1.88+):

```sh
cargo build --release -p burnbox-cli --bin burnbox && ./target/release/burnbox audit tests/fixtures/dirty-repo
```

Install `burnbox` onto your `PATH` (from a checkout; never escalates privileges, never installs packages):

```sh
sh install.sh
```

Then, from inside the checkout, with the bundled sample app:

```sh
burnbox run examples/hello-web --open
burnbox run tests/fixtures/dirty-repo --dry-run
burnbox audit tests/fixtures/dirty-repo
```

For a project of your own, `cd` into that project first and point Burnbox at
the current directory. `.` is a real path, so these lines work as-is — there is
no path to fill in:

```sh
burnbox run . --open
burnbox run . --profile agent --exec "rm -rf /"
```

(One command per line, no trailing `#` comments — interactive zsh treats `#` as
an argument unless `setopt interactive_comments` is on, so comments inside a
pasted block become arguments to the command.)

Tier 2/3 (the Linux VM behind `--open` / `--cmd`) needs Tart, **Softnet** plus
its root setup, and a base image. All of it is one command:

```sh
burnbox setup --yes
```

It prints the plan first and only executes when you pass `--yes`. `burnbox
doctor` shows what is still missing.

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

From a checkout of this repository (no network needed — builds in place and installs to `~/.local/bin`):

```sh
sh install.sh
```

Custom install dir or a different source repo:

```sh
BURNBOX_PREFIX=/usr/local/bin sh install.sh
BURNBOX_REPO=https://github.com/you/Burnbox sh install.sh
```

Once the GitHub repository is **public**, this one-liner also works from anywhere:

```sh
curl -fsSL https://raw.githubusercontent.com/rijan-poudel/Burnbox/main/install.sh | sh
```

While the repository is private, `raw.githubusercontent.com` returns 404 (it does
not serve private repos). Use one of these instead:

```sh
gh repo clone rijan-poudel/Burnbox && cd Burnbox && sh install.sh
gh api repos/rijan-poudel/Burnbox/contents/install.sh -H "Accept: application/vnd.github.raw" | sh
```

The installer is honest by design: by default it **never runs `sudo`** and
**never silently installs packages**. If `cargo` or `git` is missing it stops and
tells you what to install. Requires Rust 1.88+.

To install *and* prepare the host for Tier 2/3 in one command (Tart + Softnet
via Homebrew, Softnet's SUID bit via `sudo`, the base image):

```sh
sh install.sh --setup
```

---

## Why Burnbox

Running `npm install` from a stranger's repo, opening a take-home test, double-clicking a random `.dmg`, or letting an AI agent run autonomous commands are all the same problem: **untrusted code on your machine.**

Burnbox wraps any target in a disposable sandbox, proves it with a security receipt, and burns it on exit:

| Threat | Burnbox's answer |
| :--- | :--- |
| Repo ships `.env`, `id_rsa`, `.aws/credentials`, a `.npmrc` token, a malicious `.git/hooks/pre-commit` | **One-way sanitizer** strips them (and scrubs `.git/config` PATs) before a single byte crosses the boundary |
| Installer / take-home reads `~/.ssh`, `~/.aws`, browser profiles | **Zero host `$HOME` mounts ever**; Tier 1 Seatbelt denies them explicitly; Tier 2/3 get a fresh VM |
| Build script exfiltrates your code to an allowlisted endpoint | **Capability-scoped egress proxy**: read-only domains can only `GET`/`HEAD`; uploads need `--allow-upload <domain>` |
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

burnbox setup [--tier linux|macos|all]  One-time host setup: brew install Tart + Softnet,
                                        set Softnet's SUID bit (sudo), clone the base image.
                                        Prints the plan; --yes executes it.
burnbox init [--tier linux|macos|all]   One-time base image setup with disk-size confirmation
burnbox audit [target]                  Pre-flight PASS/WARN/FAIL security receipt
burnbox doctor                          Check hardware, Apple Silicon gen, backends, disk, perms
burnbox ls                              List active/kept sandboxes, base images, disk usage
burnbox ports [run-id]                  Live forwarded localhost URLs
burnbox diff [run-id]                   Unified diff of changes made inside the sandbox
burnbox pull [run-id] [subpath]         Copy reviewed changes back (with lossless backup)
burnbox undo [run-id]                   Lossless rollback of the last `burnbox pull`
burnbox burn [run-id | --all]           Stop & delete ephemeral clones (protects base images)
burnbox gc                              Reap orphaned/crashed sandboxes
```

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
- **Capability-scoped egress.** HTTP/CONNECT proxy requires a per-run CSPRNG token (32 bytes from `/dev/urandom`, fail-closed — never a weak fallback). Read-only allowlisted domains allow `GET`/`HEAD` only; mutations need `--allow-upload <domain>`. Private/LAN/loopback/metadata/CGNAT CIDRs are always blocked — including IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`) which is unwrapped before matching. DNS is resolved once inside the proxy with every returned IP validated before dialing (DNS-rebinding defense). Sandboxed tools find the proxy through injected `HTTP_PROXY`/`HTTPS_PROXY` (`http://<per-run-token>@host:port`, which curl/npm/pip/git turn into `Proxy-Authorization: Basic`).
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
- **Tier 1 is process-level.** `lite` shares the host kernel. It is a fast lane for a single script with `--net none`, not a substitute for a separate-kernel VM on untrusted binaries.
- **Linux hosts, Phase 1.** Tier 1 (`bwrap --unshare-net`, offline) works today. Tier 2/3 via Tart is macOS-only in Phase 1; a native Linux KVM backend is Phase 2.
- **Docker.** The container gives you the CLI, audit receipt, sanitizer, and `--dry-run` plan anywhere. Real VM boot (Tart) needs macOS on the host, so inside a Linux container the receipt correctly shows `[FAIL] Backend` and refuses to boot — or use the deterministic mock backend (`BURNBOX_USE_MOCK=1`) to explore the lifecycle.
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

## License

MIT — see [LICENSE](LICENSE).
