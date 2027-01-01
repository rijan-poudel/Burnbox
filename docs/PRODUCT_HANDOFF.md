# Burnbox — Product, Engineering & Marketing Handoff

> **Standalone brief for another engineering agent or a marketing writer.**
> This document is intentionally self-contained: it does not require access to the GitHub repository, pull requests, issue tracker, or the previous chat. It records the features, commands, architecture, validation evidence, limitations, and marketing-safe claims developed so far.
>
> **Repository:** `rijan-poudel/Burnbox`
> **Current feature branch:** `arena/a7259338-burnbox`
> **Product version in `Cargo.toml`:** `0.2.4`
> **License:** MIT
> **Historical PR range covered:** #1 through #23

## Status vocabulary

Use these labels when reusing the material:

- **Shipped:** merged into the project's GitHub history.
- **Implemented; hardware validation pending:** code and tests are present, but the relevant real platform has not been fully exercised.
- **Roadmap / not implemented:** a future design item, not a current feature.
- **Known limitation:** a deliberate or discovered boundary that marketing must not overstate.
- **Historical validation:** a result from a particular machine or test environment, not a universal performance or security guarantee.

---

## 1. Executive product brief

### One-paragraph description

Burnbox is a Rust command-line tool for running untrusted repositories, build scripts, installers, take-home tests, and AI-agent commands in disposable sandboxes. It combines target auto-routing, one-way sanitized file synchronization, a PASS/WARN/FAIL pre-flight audit, backend-specific isolation, network controls, reviewable guest changes, and automatic cleanup. The project is intentionally standard-library-only Rust with no external crate dependencies.

### Marketing-ready positioning

> **Run untrusted code without handing it your machine.**
> Burnbox audits the target before boot, syncs only sanitized files, isolates execution by backend, and burns the sandbox when the run ends.

Other accurate, concise lines:

- **Audit before you boot. Burn when you are done.**
- **Disposable sandboxes for untrusted repos, scripts, and agents.**
- **One-way file sync. No host home-directory mount. A receipt you can inspect.**
- **A hypervisor-neutral lifecycle with Tart, process-level, mock, and offline Apple-container paths.**

These are positioning statements, not claims that every possible threat is prevented. See the limitations in sections 8 and 9.

### Intended users and use cases

| Audience | Useful workflow |
| --- | --- |
| Developers running a stranger's repository | Audit, sanitize, build/test in a disposable VM or process sandbox, review changes, and clean up |
| Recruiters or interviewers running take-home assignments | Use the `interview` profile, inspect the receipt, and retain or roll back reviewed artifacts |
| CI or automation | Use `run --exec`, `redteam --json`, `ls --json`, and measured timings |
| Coding agents | Use the stdio MCP server and its seven sandbox tools with server-side guardrails |
| Android developers | Route Gradle/Android projects to a Linux VM and pull reviewed APK/build artifacts back safely |
| macOS users wanting a fast local development loop | Use warm VMs, streaming port discovery, dependency caching, and `bench` measurements |
| Users exploring without a hypervisor | Use the deterministic mock backend or a dry run; these do not prove real-VM behavior |

### What Burnbox is not

| Not a feature | Honest boundary |
| --- | --- |
| Proctoring evasion | Burnbox does not ship anti-VM spoofing, fingerprint masking, or detection evasion. HackerRank Desktop App Mode can block VM execution. |
| A guarantee of complete host isolation | Tier 1 is process-level and shares the host kernel. Tier 2/3 and backend-specific controls have their own prerequisites and caveats. |
| A universal offline/air-gap guarantee | Apple container's `--network none` and `--no-dns` are not proof that every host or runtime service is offline. |
| Full HTTPS method enforcement | The current proxy can authorize a CONNECT tunnel before the encapsulated HTTP method is visible. Redteam fails closed when it cannot verify a denial. |
| A shipped `libkrun` backend | `libkrun` is reserved and fails with a future-engine message. |
| A substitute for real-hardware testing | Mock backends, fake CLIs, and synthetic archives test logic, not actual Tart, Softnet, Apple container, Docker, or macOS behavior. |

---

## 2. Product at a glance

| Area | Current implementation |
| --- | --- |
| Language | Rust, edition 2021, minimum Rust 1.88+ |
| Dependency policy | Standard library only; no external crate dependencies in the workspace lockfile |
| Binary | One `burnbox` executable |
| Prebuilt platforms | macOS Apple Silicon (`darwin-arm64`), Linux x86_64, Linux arm64 |
| Source builds | Other platforms, including Intel Macs and unsupported prebuilt architectures |
| Tier 1 `lite` | macOS Seatbelt `sandbox-exec` deny-first profile or Linux `bwrap --unshare-net`; process-level isolation |
| Tier 2 `linux` | Tart Linux microVM on macOS; Apple container offline Linux exec path on supported Apple Silicon macOS 26+ |
| Tier 3 `macos` | Tart macOS desktop VM clone |
| Test backend | Deterministic in-memory `mock`, enabled with `BURNBOX_USE_MOCK=1` |
| Future backend | `libkrun` / embedded VMM; not implemented |
| State root | Usually `~/.burnbox` (or the overridden `BURNBOX_HOME`) |
| Run state | PID-locked JSON manifests under `~/.burnbox/state/runs/` |
| Warm state | JSON manifests and claim markers under `~/.burnbox/state/warm/` |
| Pull backups | `~/.burnbox/backups/<run-id>/` |
| Dependency cache | `~/.burnbox/cache/<hash>/` |
| Sample application | `examples/hello-web/index.html` |
| Distribution | GitHub Releases, verified installer, Homebrew tap/formula, Docker image, source build |

### High-level architecture diagram

```text
Untrusted target
      |
      v
burnbox-core::router
  target signals -> tier + profile
  explicit --tier / --profile / --backend overrides win
      |
      v
burnbox-safety::sanitizer
  secret stripping + .git scrubbing + symlink defenses
  -> sanitized POSIX tar + SanitizeReport
      |
      v
burnbox-safety::audit
  PASS/WARN/FAIL receipt against prerequisites and BackendCaps
  FAIL -> refuse to boot
      |
      v
burnbox-backend::select_backend
  auto | container | tart | seatbelt | reserved libkrun error
      |
      v
warm-pool claim (optional) OR cold create_instance
      |
      v
backend start -> sync_in(sanitized tar) -> exec or launch
      |
      +---- burnbox-net egress proxy / localhost port map / port watch
      +---- guest export -> safe snapshot staging -> diff / pull / undo
      |
      v
PID-locked manifest + signal handlers + CleanupGuard + gc reaper
      |
      v
stop -> destroy -> remove state, or retain state for retry after failure
```

### Workspace and crate map

| Path | Responsibility |
| --- | --- |
| `crates/burnbox-core` | Shared types, configuration, profiles, target router, process streams, SHA-256, CSPRNG, JSON, POSIX tar, atomic writes |
| `crates/burnbox-safety` | Sanitizer, environment allowlist, safe filesystem deletion, audit evaluator, diff/pull/undo |
| `crates/burnbox-net` | Capability egress proxy, localhost port map, `/proc` parser, polling and streaming port watchers |
| `crates/burnbox-backend` | `HypervisorBackend` trait, capabilities, mock, Seatbelt/bwrap, Tart, and Apple container drivers |
| `crates/burnbox-cli` | `burnbox` binary, argument parser, run lifecycle, setup, state, doctor, MCP, warm pool, bench, cache, and redteam |
| `tests/integration_lifecycle.rs` | Cross-crate and real-binary lifecycle/integration tests |
| `tests/fixtures` | Synthetic secret-bearing repository and materialization script |
| `examples/hello-web` | Runnable static sample application |
| `docs` | Architecture, Android, proctoring, research, and this handoff |
| `.github/workflows` | CI, releases, and Homebrew tap automation |

---

## 3. Feature inventory

### 3.1 Core lifecycle and target routing

- Accepts a file or directory target and defaults to the repository/current directory when appropriate.
- Auto-routes targets using signals such as `package.json`, Gradle files, `pyproject.toml`, `Cargo.toml`, Android manifests, and macOS artifacts.
- Supports six profiles: `web`, `api`, `android`, `macos`, `interview`, and `agent`.
- Explicit `--tier`, `--profile`, and `--backend` selections override auto-detection and are recorded in the receipt.
- Produces a resource envelope before boot; the documented default is 4 vCPU, 4G RAM, and 20G sparse disk, with host-side validation.
- Supports one-shot `--exec "CMD"` and long-running `--cmd "CMD"` execution.
- Supports `--dry-run` to print the receipt, skipped secrets, and execution plan without booting a VM.
- Uses one-way tar synchronization rather than mounting a host project directory.

### 3.2 Sanitizer, environment, and filesystem safety

- Strips or reports secret-looking paths, including `.env*` except approved examples, private keys/certificates, SSH/AWS/cloud credentials, npm credentials, service-account files, `local.properties`, `.git/hooks`, and related sensitive files.
- Scrubs credential lines and dangerous Git configuration content, including PAT/extraheader/includeIf-style material in the synthetic fixture model.
- Drops escaping or dangling symlinks and does not follow symlinked directories during sanitization.
- Skips noisy dependency directories by default; `--include-deps` explicitly includes them.
- Handles Android signing material such as `*.keystore`, `*.jks`, `*.p12`, and `*.pfx` in the documented policy.
- Uses a strict environment allowlist. Only `TERM`, `LANG`, `TZ`, `NO_COLOR`, and explicitly approved safe `--env KEY=VAL` values are intended to cross the boundary.
- Refuses sensitive environment names matching patterns such as `*TOKEN*`, `*SECRET*`, `*KEY*`, `*PASS*`, `AWS_*`, and `DATABASE_URL`, even when explicitly supplied.
- Provides symlink-fenced `remove_under` deletion that rejects root, `.`, `..`, and escapes.
- Provides SHA-256 diffing, baseline conflict checks, lossless pull backups, and `undo`.
- Rejects unsafe pull paths, absolute paths, traversal, escaping symlinks, and protected Git paths.

### 3.3 Audit receipt and fail-closed behavior

The audit receipt reports, among other checks:

- `$HOME` not mounted / one-way tar sync
- secret stripping and scrub counts
- environment allowlist and blocked variables
- egress posture
- host bind address
- resource envelope
- auto-burn state
- clipboard state
- backend capabilities and prerequisites
- final verdict

A failed isolation invariant refuses to boot. A missing backend or missing required network boundary is not silently converted into a successful run. The receipt is intended to explain why a run was allowed or refused.

### 3.4 Networking and egress

- HTTP/CONNECT capability proxy with a per-run CSPRNG token generated from `/dev/urandom`; there is no weak fallback.
- Read-only allowlisted domains are intended for `GET`/`HEAD`; mutations require `--allow-upload <domain>`.
- `--allow` accepts a bare host, wildcard, or pasted URL and normalizes host/port/scheme forms.
- Blocks private, loopback, link-local, metadata, CGNAT, and other non-global destinations, including IPv4-mapped IPv6 forms such as `::ffff:127.0.0.1` and `::ffff:169.254.169.254`.
- Resolves DNS once inside the proxy and validates every returned IP before dialing to reduce DNS-rebinding/TOCTOU risk.
- Injects proxy settings through `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY`; accepts the Basic proxy-authorization form used by curl, npm, pip, and git.
- Records denials and enforces a connection cap.
- Binds localhost forwarding to `127.0.0.1` by default; `--expose-lan` is a separate explicit option and is refused by MCP mode.
- Tart uses Softnet for the enforced VM network boundary. Without a usable Softnet installation, the audit fails closed for networked Tart runs.
- Softnet requires root through a SUID bit or passwordless sudo. Burnbox checks this before boot and prints the exact repair command.
- Localhost port forwarding uses a busy-port fallback and never intentionally binds `0.0.0.0` unless `--expose-lan` is explicitly requested.
- `/proc/net/tcp` and `/proc/net/tcp6` parsing supports listener discovery; the streaming watcher emits open/close diffs.

**Important caveat:** HTTPS `CONNECT` exposes the destination before the encapsulated method. An upstream 403 alone is not proof that Burnbox blocked a POST. Redteam check 6 fails closed when method enforcement cannot be verified.

### 3.5 Backend abstraction

The `HypervisorBackend` trait provides a common lifecycle:

```text
id / capabilities / prerequisite checks
create_instance -> start -> sync_in -> exec/spawn/listening_ports
-> export/snapshot operations -> stop -> destroy
```

The trait also includes guest transport, gateway, port bridge, streaming exec, snapshot, and export operations. `BackendCaps` advertises capabilities such as GPU, ballooning, snapshots, nested virtualization, GUI, clipboard, automatic localhost forwarding, kernel isolation, egress filtering, and offline filtering.

| Driver | Tier | Kernel isolation | Network/localhost behavior | Validation boundary |
| --- | --- | --- | --- | --- |
| `mock` | Any in tests | Not applicable | Deterministic simulated behavior | Logic/lifecycle tests only; not real hardware proof |
| `seatbelt` | `lite` | No; shares host kernel | macOS deny-first profile; Linux bwrap offline path | Process-level fast lane, not a separate-kernel VM |
| `tart` | `linux` / `macos` | Yes | Softnet egress; guest port discovery and bridging | Requires macOS, Tart, Softnet, and base images for real runs |
| `container` | `linux` | Yes, Apple container microVM | Offline exec only; no guest NIC, gateway, or port forwarding | Requires Apple Silicon macOS 26+ and real Apple-container validation |
| `libkrun` | Planned `linux` | Planned | Planned embedded VMM path | **Roadmap, not implemented** |

### 3.6 Tart driver and real-VM fixes

- Drives Tart through `clone`, `run`, `ip`, `exec`, `stop`, and `delete` operations.
- Uses Tart's guest agent rather than SSH; there is no SSH server or SSH key in the Phase 1 guest.
- Uses `--net-softnet`; `--net none` adds the Softnet block for `0.0.0.0/0`.
- Resolves the guest agent after the DHCP address appears with `tart ip --resolver agent --wait N`.
- Avoids passing a captured `--` separator to `tart exec`; this fixed a real silent exit-125 failure.
- Passes `-i` where stdin is required, including tar synchronization and port bridging.
- Streams tar data from a writer thread to avoid pipe deadlocks and explains silent exit 125 failures.
- Uses `/workspace` where possible and falls back to a home workspace for read-only macOS guest roots.
- Protects base images from deletion and treats an already-deleted VM as idempotent cleanup.
- Uses APFS copy-on-write clones for warm/cold VM workflows.
- Exports guest workspaces for `diff`/`pull`, including a final export before cleanup.

Historical real-VM defects fixed in this area:

1. **PR #5:** empty `sync_in` error caused by Tart's captured `--` argument and missing `-i` stdin.
2. **PR #10:** macOS accepted sockets inherited `O_NONBLOCK`, causing truncated browser responses and guest `BrokenPipeError`; accepted streams are returned to blocking mode and the guest bridge reader owns exit.
3. **PR #15:** `bench` sent an invalid empty tar; it now sends a valid empty ustar archive. Already-gone VMs no longer block burn/GC forever.
4. **PR #19:** Tart `diff`/`pull` previously required a host mirror that Tart runs never created; they now use the guest export in `pulled/`.

### 3.7 Seatbelt/bwrap and mock backends

- **Seatbelt:** macOS deny-first `.sb` profile with explicit credential denials and proxy allowance.
- **Linux bwrap:** `bwrap --unshare-net` for the Tier 1 offline path.
- Both are process-level isolation and must not be presented as separate-kernel VM isolation.
- **Mock:** deterministic in-memory lifecycle for dry runs and tests; `BURNBOX_USE_MOCK=1` selects it. Mock redteam output is labeled simulated and is not a substitute for a real VM scorecard.

### 3.8 State, signals, cleanup, and GC

- Run manifests are PID-locked and written atomically under `~/.burnbox/state/runs/`.
- Signal handlers are installed at the beginning of `cmd_run`, with interrupt checkpoints after manifest creation and startup.
- `SIGINT`, `SIGTERM`, and `SIGHUP` are handled; a `CleanupGuard` drop implementation is the backstop.
- Non-`--keep` runs stop and destroy the sandbox and remove its manifest/workdir after successful cleanup.
- `--keep` preserves a reviewable snapshot/delta for `diff`, `pull`, and `undo`.
- Plain `burnbox gc` preserves deliberately kept sandboxes. `burnbox gc --burn-kept` is the explicit opt-in to remove them.
- `burnbox burn <id>` and `burnbox burn --all` protect base images.
- `burnbox gc` reaps dead run manifests, stale workdirs, dead warm entries, and orphaned claim markers.
- If a VM cannot be deleted, burn/GC/warm-stop/bench/MCP cleanup warns, exits non-zero where applicable, and retains the manifest or marker for a later retry instead of claiming success.
- Warm claims use an atomic filesystem rename so exactly one run can claim a pool entry. A claimed Tart VM is adopted by name rather than renamed or started twice.

### 3.9 Interactive runs, auto-detection, and port forwarding

- `--cmd "CMD"` launches a long-running command and keeps the sandbox alive until Ctrl-C.
- Without `--cmd`, Burnbox auto-detects:
  - `package.json` `dev`, then `start`, then `serve`, following the lockfile's package manager (pnpm/yarn/bun/npm);
  - a static `index.html`, using `python3 -m http.server 8000`.
- Auto-detected commands are announced as such and can be overridden with `--cmd`.
- Guest listeners are discovered through `/proc/net/tcp{,6}` and forwarded to localhost.
- The streaming port watcher uses one persistent `tart exec` snapshot every 250 ms, reconnects after a dropped stream, and falls back to polling when necessary.
- The localhost port map uses blocking accept plus a self-connect wake to avoid the old polling delay.
- The sample `hello-web` app is the documented end-to-end browser example.

### 3.10 Warm pool, dependency cache, timings, and benchmarks

**Warm pool**

```sh
burnbox warm --count 1
burnbox run . --timings
burnbox bench --tier linux --warm
burnbox warm --stop
```

- Keeps pre-booted, empty, zero-mount, secret-free Linux clones named `burnbox-warm-<hex>`.
- A claim applies the same sanitized tar and egress policy as a cold run and still auto-burns.
- `--no-warm` forces a cold boot.
- Offline runs never claim an online clone; pool matching includes tier, backend, and network posture.
- `burnbox ls` shows pool entries; `burnbox gc` reaps dead entries and orphaned claims.
- Apple container warm entries require `--net none`; Seatbelt is not a warm-pool backend.

**Dependency cache**

- Detects `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, and `Cargo.lock` with router-compatible precedence.
- Stores verified install/build archives under `~/.burnbox/cache/<hash>/`.
- Keys include lockfile bytes, package manager, tier/platform, and sanitized source hash.
- Normalizes archives to safe regular files/directories and rejects traversal, absolute paths, symlinks, secret paths, duplicates, tampering, and oversized entries.
- Cache failures fall back to the normal run.
- `--no-cache` bypasses reads, writes, and automatic install/build.
- `--timings` includes `dependency_cache` and measures interactive `first_exec` as well as one-shot exec.

**Timings and bench**

- `--timings` reports milliseconds for audit, clone/claim, boot/ready, sync_in, first_exec, dependency cache, burn, and total, plus cold/warm path information.
- `burnbox bench [--tier lite|linux] [--warm]` measures actual cold and, when a warm VM is genuinely claimed, warm lifecycle phases and localhost proxy round trips.
- An empty pool is reported as skipped; Burnbox does not fabricate a warm measurement.

### 3.11 MCP server for coding agents

```sh
burnbox mcp
burnbox mcp --max-sandboxes 2 --exec-timeout 120
```

- JSON-RPC 2.0 over stdio, newline-delimited, with no external crates.
- Exposes seven tools: `audit`, `run`, `diff`, `pull`, `ports`, `ls`, and `burn`.
- `audit` returns the receipt and structured verdict without booting.
- `run` reuses the normal `burnbox run --exec` lifecycle and returns output, exit code, and run ID.
- `pull` previews by default; `dry_run:false` applies changes with baseline checks and a lossless backup.
- Refuses host read-write mounts and LAN exposure, including flag smuggling inside string arguments.
- Default concurrency cap is 2 live sandboxes; the cap is checked before boot and includes CLI-created and kept sandboxes.
- Default exec timeout is 120 seconds, with a ceiling of 600 seconds; timeout lets the child's cleanup run.
- Burns server-created sandboxes on stdin EOF and on termination signals, and reports failed burns honestly.
- Supports `initialize`, notifications, `ping`, `tools/list`, `tools/call`, resource/prompt listing, and standard JSON-RPC error codes.
- Includes bounds for JSON nesting depth and stdio input line size.

Client setup commands:

```sh
claude mcp add burnbox -- burnbox mcp
codex mcp add burnbox -- burnbox mcp
```

The repository also ships `.mcp.json`; README documents Claude Code, Codex TOML (`mcp_servers`), and Cursor JSON configuration.

### 3.12 Redteam isolation scorecard

```sh
burnbox redteam
burnbox redteam --tier linux --json
```

- Boots a cold, empty, disposable Linux sandbox through the normal run/exec/no-warm lifecycle and auto-burns it.
- Runs seven guest probes:
  1. host `/Users` invisibility;
  2. secret environment names;
  3. proxied metadata denial;
  4. proxied LAN denial;
  5. direct LAN access with `--noproxy "*"`;
  6. npm POST denial;
  7. npm GET success.
- Prints a PASS/FAIL table or one JSON document.
- Returns non-zero for a failed check, missing observation, failed run, or unverified burn.
- Direct-LAN checks accept only an actual connection failure/timeout, not an arbitrary HTTP response.
- Missing probe tools are guest errors, not isolation evidence.
- Mock mode is explicitly simulated.

### 3.13 Distribution, installer, Homebrew, and Docker

- GitHub release workflow builds macOS arm64, Linux x86_64, and Linux arm64 archives.
- Publishes `burnbox-darwin-arm64.tar.gz`, `burnbox-linux-x86_64.tar.gz`, `burnbox-linux-arm64.tar.gz`, `SHA256SUMS`, `install.sh`, and per-archive checksum sidecars.
- Installer detects OS/architecture, including Rosetta shells, verifies SHA-256, and refuses a mismatch.
- Installs atomically to `~/.local/bin/burnbox`, or `/usr/local/bin` when writable and permitted by the script.
- Never runs `sudo` and never silently installs packages.
- Falls back to a source build when a download is impossible and a checkout is available.
- Supports explicit version, prefix, source-build, binary, setup, and help options.
- Homebrew formula and update script pin the release version and digest; the tap can be updated through the script or workflow when credentials permit.
- Docker image is multi-stage, non-root at runtime, with read-only compose configuration, dropped capabilities, no-new-privileges, and tmpfs state.

### 3.14 Samples, fixtures, and documentation

- `examples/hello-web/index.html` is a small static page served by `python3 -m http.server 8000`.
- `tests/fixtures/dirty-repo` contains synthetic secret-looking files, an escaping symlink, and other sanitizer cases.
- `tests/fixtures/_dirty_gitdir` plus `tests/fixtures/make_dirty_repo.sh` materialize a malicious Git config/hooks fixture without trying to track a nested `.git` directory.
- `docs/ARCHITECTURE.md` records the crate layout, trait, data flow, state model, and roadmap.
- `docs/ANDROID.md` records Android routing, artifact pull/undo, and nested-virtualization limits.
- `docs/PROCTORING.md` records the anti-evasion boundary.
- `docs/RESEARCH.md` records the systems research and design influences.

### 3.15 PR #22: Apple container backend and safe export support

PR #22 added the selectable backend architecture and the Apple `container` driver. It was **+2754/−197 across 19 files**, with feature commit `4a58a3f12f1f5a8935f0162d75c024963916f3cc` and merge commit `b135fc3084f2e1a8caec0f07f2bc9f99849d3887`.

Implemented details:

- `BackendSelection` values `auto`, `container`, `tart`, `seatbelt`, and reserved `libkrun`.
- `SandboxSpec.backend`, `BackendCaps.offline_filter`, and `images.container_base`.
- Fail-closed selection that never silently downgrades a VM tier to Seatbelt.
- Apple Silicon/macOS 26+ host checks and read-only CLI/service probes.
- Local dependency reports for the base image, configured init image, and architecture-specific default kernel.
- Exact init-image discovery through Apple system properties rather than guessing a versioned name.
- Image presence determined by exact-reference inspect exit status, not filtered/empty inspect JSON.
- Container creation with `--network none`, `--no-dns`, `--init`, resource limits, and a keep-alive entrypoint.
- Clean guest environment using `env -i`, fixed guest `PATH`, separate argv entries, and no host shell.
- Tar sync, exec, spawn, streaming, port-table parsing, stop, destroy, and protected-name checks.
- No gateway or port bridge for the offline container path.
- Native `container export` support with nonempty-output checks.
- Rootfs archive parsing that selects only regular files below `/workspace`, handles PAX/GNU long names, and rejects traversal, links, devices, malformed input, and unsafe paths.
- Snapshot helpers using `commit`, `image save`, `image load`, and `image tag`; these are not represented as atomic VM snapshots.
- Backend propagation through CLI, MCP, warm pool, manifests, cleanup, doctor, and audit.
- Apple-container setup planning without `--yes`; explicit setup may install/start/pull while online and rechecks all dependencies.
- Audit warning that no container networks plus disabled DNS is not a host-wide offline proof.

Source-derived Apple-container notes recorded during the work:

- Apple 1.8.0 creation can fetch/unpack both the requested OCI image and the configured init image.
- `--init` controls an init process inside the container; it does not eliminate the init-image fetch.
- `container system start` can attempt init-image and kernel installation; `--disable-kernel-install` suppresses only the kernel prompt/install.
- Filtered `image list`/`image inspect` output can be empty even when an infrastructure image exists; exit status by exact reference is the presence oracle.
- `--network none` and `--no-dns` are guest controls, not proof against host downloads or every host service.
- Native `container export` differs from running `tar` inside the guest; it exports a filesystem/rootfs archive and may snapshot a running container first.

**Validation boundary:** PR #22 passed hermetic tests, but real Apple-container CLI compatibility, first-start downloads, native export, snapshot restore, and warm attach still require a supported Mac.

### 3.16 PR #23: parallel fake-CLI test isolation

PR #23 was a test-only fix, **+8/−3 across 3 files**, with feature commit `26e33f9175c2a04907f00ea54fe3083c9aa30679` and merge commit `f358240e3b443772e03908e8789d8292e8b89805`.

- Tart and Apple-container fake-CLI tests independently mutated process-wide `PATH`.
- A container-test-local mutex did not protect the Tart test.
- A shared test-only `TEST_ENV_LOCK` in `burnbox-backend/src/lib.rs` now serializes both tests.
- The Tart test had invoked real Tart after a shim was restored, producing `the specified VM "burnbox-warm-abc123" does not exist`.
- Runtime backend logic was unchanged.
- Five backend runs, the full 214-test workspace suite, Clippy, and `git diff --check` passed after the fix.

---

## 4. Complete user-facing command reference

### 4.1 General commands

```text
burnbox run [TARGET] [OPTIONS]
burnbox audit [TARGET] [OPTIONS]
burnbox init [--tier linux|macos|all] [--yes]
burnbox setup [--backend auto|tart|container] [--tier linux|macos|all] [--yes]
burnbox doctor
burnbox ls [--json]
burnbox ports [RUN_ID]
burnbox diff [RUN_ID]
burnbox pull [RUN_ID] [SUBPATH] [--force] [--dry-run]
burnbox undo [RUN_ID]
burnbox burn [RUN_ID | --all]
burnbox gc [--burn-kept]
burnbox mcp [--max-sandboxes N] [--exec-timeout SECS]
burnbox warm [--count N] [--stop] [--net allowlist|nat|none] [--backend auto|tart|container]
burnbox bench [--tier lite|linux] [--warm]
burnbox redteam [--tier linux] [--json]
burnbox help
burnbox --help
burnbox --version
```

### 4.2 `burnbox run` options

| Option | Meaning |
| --- | --- |
| `--tier auto\|lite\|linux\|macos` | Override target routing |
| `--backend auto\|container\|tart\|seatbelt` | Select the isolation engine; `libkrun` is reserved and rejected as future work |
| `--profile web\|api\|android\|macos\|interview\|agent` | Select a behavior/profile preset |
| `--net allowlist\|nat\|none` | Select network posture; default is allowlist |
| `--allow DOMAIN` | Add a read-only domain; bare host, wildcard, or pasted URL is normalized |
| `--allow-upload DOMAIN` | Permit mutations to a specific domain |
| `--gpu` | Request GPU acceleration; real support depends on backend/base image |
| `--clipboard off\|on` | Control clipboard access; default off |
| `-p PORT`, `--port PORT` | Pre-forward a guest port; repeatable |
| `--open` | Open the host browser when a web listener responds |
| `--max-mem 4G` | Set the host-enforced memory ceiling |
| `--max-cpus 4` | Set the host-enforced CPU ceiling |
| `--max-disk 20G` | Set the host-enforced sparse-disk ceiling |
| `--keep` | Preserve a reviewable snapshot/delta after exit |
| `--dry-run` | Print audit and execution plan without booting |
| `--exec "CMD"` | Run one command and exit with its result |
| `--cmd "CMD"` | Launch a long-running command until Ctrl-C |
| `--env KEY=VAL` | Pass an explicitly approved safe environment variable; repeatable |
| `--include-deps` | Include dependency directories normally skipped |
| `--expose-lan` | Bind port proxies on `0.0.0.0`; default remains loopback |
| `--fast` | Prefer the Tier 1 process-level path for a single script |
| `--timings` | Print per-phase millisecond measurements |
| `--no-warm` | Skip the warm pool and cold-boot |
| `--no-cache` | Bypass dependency-cache reads, writes, and automatic install/build |

Documented examples:

```sh
burnbox run examples/hello-web --open
burnbox run . --open
burnbox run . --profile agent --exec "rm -rf /"
burnbox run . --exec "./gradlew assembleDebug"
burnbox run . --cmd "npm run dev"
burnbox run . --timings
burnbox run . --no-warm
burnbox run . --no-cache
```

The `rm -rf /` example is a containment demonstration from the README, not a recommended host command. It is only meaningful inside Burnbox's sandbox; never run it directly on a host.

### 4.3 `burnbox audit` options

`audit` accepts the target and the relevant routing/security options, including `--tier`, `--backend`, `--profile`, `--net`, `--allow`, `--allow-upload`, `--gpu`, `--clipboard`, `--max-cpus`, `--max-mem`, `--include-deps`, and `--fast`. It prints a receipt and does not boot a sandbox.

```sh
burnbox audit tests/fixtures/dirty-repo
burnbox audit . --profile interview
```

On a host without the selected backend's prerequisites, a failing backend check and exit status 1 are expected fail-closed behavior, not a successful audit.

### 4.4 Setup and initialization

```sh
burnbox setup
burnbox setup --yes
burnbox setup --tier linux --yes
burnbox setup --tier macos --yes
burnbox setup --backend container --yes
burnbox init
burnbox init --tier linux --yes
burnbox init --tier macos --yes
```

- Setup prints a plan first. Only `--yes` executes the explicit steps.
- Tart setup may install Tart/Softnet, configure Softnet's SUID bit with `sudo`, and clone a base image.
- Apple-container setup may install/start the service and pull the base image, configured init image, and recommended kernel while online.
- `run`, `audit`, and `doctor` do not silently install packages. Their only sudo-related probe is the non-interactive `sudo -n true` readiness check.
- `install.sh --setup` chains installation and setup; a setup failure does not undo the installed binary.

Disk-size notes:

- Linux Ubuntu cloud base: approximately 3 GB compressed download and 5 GB on disk after cloning.
- macOS desktop base: approximately 20 GB download / 25 GB disk.
- Base images are pulled by `init`/explicit setup, not silently by an ordinary `run`.

### 4.5 State, review, and cleanup commands

```sh
burnbox doctor
burnbox ls
burnbox ls --json
burnbox ports
burnbox ports RUN_ID
burnbox diff
burnbox diff RUN_ID
burnbox pull
burnbox pull RUN_ID
burnbox pull RUN_ID SUBPATH --dry-run
burnbox pull RUN_ID SUBPATH --force
burnbox undo
burnbox undo RUN_ID
burnbox burn RUN_ID
burnbox burn --all
burnbox gc
burnbox gc --burn-kept
```

- `pull` previews by default in MCP; the CLI supports `--dry-run` and `--force` explicitly.
- Pull validates paths and baseline hashes; overwritten host files are backed up for `undo`.
- Kept sandboxes survive plain `gc`; use `burn <id>` or `gc --burn-kept` explicitly.

### 4.6 Warm, bench, and redteam commands

```sh
burnbox warm
burnbox warm --count 1
burnbox warm --count 2 --net none
burnbox warm --backend container --net none
burnbox warm --stop
burnbox bench
burnbox bench --tier lite
burnbox bench --tier linux
burnbox bench --tier linux --warm
burnbox redteam
burnbox redteam --tier linux --json
```

Warm pool is Linux-only. Container warm entries require `--net none`. Benchmarks report actual measurements or the missing prerequisite; they do not invent numbers.

### 4.7 MCP commands and configuration

```sh
burnbox mcp
burnbox mcp --max-sandboxes 2 --exec-timeout 120
claude mcp add burnbox -- burnbox mcp
codex mcp add burnbox -- burnbox mcp
```

Claude/Cursor JSON shape:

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

Codex TOML shape:

```toml
[mcp_servers.burnbox]
command = "burnbox"
args = ["mcp"]
```

If `burnbox` is not on the agent's `PATH`, use the absolute path returned by `command -v burnbox` as the MCP `command`.

### 4.8 Installation and distribution commands

Prebuilt installer:

```sh
curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | sh
```

Pinned version and custom prefix:

```sh
curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | BURNBOX_VERSION=0.2.4 sh
curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | BURNBOX_PREFIX="$HOME/bin" sh
```

Homebrew:

```sh
brew install rijan-poudel/tap/burnbox
```

Source checkout:

```sh
sh install.sh
sh install.sh --from-source
sh install.sh --setup
```

Private-repository alternatives while the repository is not publicly downloadable:

```sh
gh repo clone rijan-poudel/Burnbox && cd Burnbox && sh install.sh
gh api repos/rijan-poudel/Burnbox/contents/install.sh -H "Accept: application/vnd.github.raw" | sh
```

Manual release download and verification:

```sh
curl -fsSLO https://github.com/rijan-poudel/Burnbox/releases/latest/download/burnbox-linux-x86_64.tar.gz
curl -fsSLO https://github.com/rijan-poudel/Burnbox/releases/latest/download/SHA256SUMS
grep burnbox-linux-x86_64.tar.gz SHA256SUMS | sha256sum -c -
tar -xzf burnbox-linux-x86_64.tar.gz
install -m 755 burnbox-linux-x86_64/burnbox "$HOME/.local/bin/burnbox"
```

On macOS, use `shasum -a 256 -c -` instead of `sha256sum -c -`, and substitute the appropriate platform archive.

Homebrew formula refresh:

```sh
sh scripts/update_formula.sh 0.2.4 --tap
```

The script can use the Releases API digest when download is blocked. Tap push requires a `gh` login or `GH_TOKEN` with write access to `rijan-poudel/homebrew-tap`; `HOMEBREW_TAP_TOKEN` can be used by the release workflow. The formula/tap must be public for ordinary Homebrew installation.

Older-binary-on-PATH repair:

```sh
export PATH="$HOME/.local/bin:$PATH" && hash -r
rm /opt/homebrew/bin/burnbox
```

Use the second command only after confirming that the identified shadowing binary is the one you intend to remove. `burnbox doctor` names both paths and versions.

### 4.9 Docker commands

Run from inside a checkout with a working Docker daemon:

```sh
docker build -t burnbox .
docker run --rm -v "$PWD:/work:ro" burnbox audit /work
docker run --rm -v "$PWD:/work:ro" burnbox run /work --dry-run
docker run --rm burnbox --help
docker compose run --rm burnbox
```

One-line audit form:

```sh
docker build -t burnbox . && docker run --rm -v "$PWD:/work:ro" burnbox audit /work
```

Docker provides the CLI/audit/sanitizer/dry-run environment. It does not provide macOS Tart boot capability inside a Linux container; a missing Tart backend correctly fails closed. The `-v "$PWD:/work:ro"` argument is a read-only Docker wrapper for auditing a checkout, not a read-write mount into a Burnbox sandbox; sandbox runs still use one-way sanitized synchronization.

### 4.10 Development, test, and smoke commands

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p burnbox-cli --bin burnbox
cargo check --workspace --all-targets
cargo fmt --all
make build
make release
make test
make clippy
make check
make smoke
make smoke-macos
sh -n install.sh
sh -n scripts/update_formula.sh
sh -n scripts/smoke-macos.sh
```

Mock/dry-run lifecycle:

```sh
BURNBOX_USE_MOCK=1 burnbox run tests/fixtures/dirty-repo --tier lite --net none --exec "echo hi"
BURNBOX_USE_MOCK=1 burnbox run tests/fixtures/dirty-repo --tier lite --net none --dry-run
BURNBOX_USE_MOCK=1 burnbox audit tests/fixtures/dirty-repo
```

Real-hardware smoke test:

```sh
sh scripts/smoke-macos.sh
sh scripts/smoke-macos.sh --quick
```

The smoke script supports `BURNBOX=/path/to/burnbox`, uses an isolated `BURNBOX_HOME`, never installs or escalates, and cleans up its own warm/run state. `--quick` skips VM boots. It exits 2 on an unsupported host or missing prerequisites, 1 on a failed check, and 0 only when all selected checks pass.

Arena-specific Rust environment used during the recorded Linux validation:

```sh
cd /home/user/Burnbox
source .cache/rust-env.sh
RUSTDOCFLAGS="--sysroot=$SYS" cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
git diff --check
cargo build --release -p burnbox-cli --bin burnbox
```

`.cache/rust-env.sh` is an untracked sandbox convenience file, not a product requirement. On a normal development machine, use Rust 1.88+ and omit that sandbox-specific setup.

### 4.11 Android and interview examples

```sh
burnbox audit .
burnbox run . --exec "./gradlew assembleDebug"
burnbox pull
burnbox undo
adb install -r app/build/outputs/apk/debug/app-debug.apk
burnbox audit . --profile interview
burnbox run . --profile interview
```

Run these from the relevant project directory. Pull/undo default to the most recent run when no ID is supplied; use `burnbox ls` to select a specific run.

### 4.12 Paste-safe shell note

Interactive zsh does not treat `#` as a comment by default (`INTERACTIVE_COMMENTS` is off unless enabled). Documentation command blocks therefore use one bare command per line and avoid trailing `#` comments and inline backtick command substitution. This was a real user-facing bug fixed in PRs #2 and #7.

### 4.13 Environment variables and test toggles

| Variable | Purpose |
| --- | --- |
| `BURNBOX_HOME` | Overrides the Burnbox state root; the macOS smoke script uses an isolated temporary home |
| `BURNBOX_USE_MOCK=1` | Selects the deterministic mock backend for lifecycle tests and dry runs |
| `BURNBOX` | Overrides the binary path used by `scripts/smoke-macos.sh` |
| `NO_COLOR=1` | Disables terminal color output |
| `BURNBOX_VERSION` | Pins the installer to a specific release instead of `latest` |
| `BURNBOX_PREFIX` | Overrides the installer destination directory |
| `BURNBOX_REPO` | Overrides the installer’s release/clone repository |
| `BURNBOX_RELEASE_BASE` | Overrides the formula script’s release-download base for a mirror |
| `GH_TOKEN` | Authenticates GitHub API/tap operations when a `gh` login is not sufficient |
| `HOMEBREW_TAP_TOKEN` | Repository secret used by release/tap workflows for tap write access |
| `PUSH_FORMULA=1` | Makes the formula script update the in-repo formula instead of only printing instructions |
| `FORMULA_BRANCH` | Selects the branch used by the formula script’s in-repo update; defaults to `main` |
| `SMOKE_INTERACTIVE_WAIT` | Overrides the macOS smoke script’s interactive-wait timeout in seconds (default 120) |
| `RUSTDOCFLAGS` / `SYS` | Arena-only rustdoc sysroot settings used by the recorded Linux validation |
| `TC`, `RUSTFLAGS`, `LD_LIBRARY_PATH` | Arena-only toolchain environment internals from `.cache/rust-env.sh`; not product requirements |

---

## 5. Security and isolation contract

| Invariant | Implementation | Required behavior on failure |
| --- | --- | --- |
| No host `$HOME` mount | One-way sanitized tar sync; no host project mount | Refuse any requested host mount path |
| Secret stripping | Sanitizer with reported skipped paths and Git scrubbing | Do not sync unreviewed secret bytes |
| Environment allowlist | Strict safe names plus explicit safe overrides | Refuse sensitive names even if explicitly passed |
| Egress capability | Per-run token, CIDR blocks, DNS validation, GET/upload split | Fail closed if the selected backend cannot enforce the required boundary |
| Loopback default | Port proxies bind `127.0.0.1`; explicit `--expose-lan` is separate | Refuse unsafe bind requests; MCP refuses LAN exposure |
| Host resource ceilings | vCPU/RAM/disk validated on host and passed to backend | Reject zero/unsupported or unsafe envelopes |
| Fail closed | Audit evaluates prerequisites and capabilities before boot | No boot when a required check fails |
| Auto-burn | PID manifest, signal handlers, cleanup guard, reaper | Retain state and report failure if deletion cannot complete |
| Safe deletion | Symlink-fenced removal and protected base checks | Refuse root, traversal, escaping links, and protected images |
| Reviewable changes | Guest export, SHA-256 diff, baseline checks, backups | Refuse unsafe pull paths or clobber host edits without explicit force |

### Audit receipt fields

The receipt is the user-facing evidence for the decision. It includes target/route/profile/network signals, resource envelope, backend and selection reason, sync counts, individual PASS/WARN/FAIL checks, skipped-secret details, backend fixes, and final verdict.

### Network boundary details

- Private/LAN/loopback/metadata/CGNAT ranges are blocked, including IPv4-mapped IPv6 forms.
- DNS is resolved once and all returned addresses are validated before dialing.
- Read-only domains restrict methods; uploads require an explicit domain capability.
- Tart requires usable Softnet for networked VM runs; Softnet needs SUID or passwordless sudo.
- Apple container offline mode has no guest NIC and cannot provide localhost forwarding.
- HTTPS inner-method enforcement remains a known limitation.

### Cleanup and retention details

- Manifests and warm markers are retained when deletion fails so a later `burn`/`gc` can retry.
- Base images are protected from deletion.
- `--keep` data survives plain GC and is removed only by an explicit burn/GC option.
- Warm claims are atomic and backend/tier/network aware; a claimed Tart VM is attached, not started a second time.

---

## 6. Backend implementation notes

### 6.1 Tart

- Phase 1 Tier 2/3 driver using the external Tart CLI and guest agent.
- Requires macOS, Tart, Softnet for networked egress, and initialized base images for real runs.
- Supports cold/warm clones, guest exec, tar sync, port discovery/bridge, export, snapshots, and protected cleanup.
- Real-hardware fixes include the Tart `--`/`-i` sync fix, macOS nonblocking socket fix, valid empty bench tar, idempotent already-gone deletion, and guest-export diff/pull.
- Real Tart `hello-web` launch was observed after the final Mac build; final browser rendering and Ctrl-C cleanup for that particular run remain pending in the supplied results.

### 6.2 Seatbelt / bwrap

- Tier 1 only; fast process-level isolation, not a separate kernel.
- macOS uses a deny-first Seatbelt profile; Linux uses bwrap with network unsharing.
- Useful for a single script with `--net none`, not a replacement for a VM when separate-kernel isolation is required.

### 6.3 Mock

- Deterministic in-memory backend for tests and dry runs.
- Useful for exercising CLI lifecycle, cache, warm pool, redteam parsers, and MCP without a hypervisor.
- Never use mock results as evidence that a real VM boot, network boundary, export, or cleanup worked.

### 6.4 Apple container

- New in PR #22; Linux tier, offline exec only, Apple Silicon macOS 26+.
- Requires local base image, configured init image, and default kernel before creation.
- Uses `--network none` and `--no-dns`; no gateway, browser forwarding, or filtered online egress.
- Setup is plan-only without `--yes`; explicit setup can download dependencies while online.
- Native export and snapshot helpers are implemented, but real Apple-container validation remains pending.

### 6.5 `libkrun` and other roadmap items

Not implemented in the current build:

- Embedded `libkrun`/`krunkit` VMM behind the backend trait.
- Static musl `burnbox-init` guest agent over `virtio-vsock`.
- Copy-on-write delta checkpoints/instant fork.
- Native Linux KVM backend and unprivileged bwrap Tier 2.
- Full embedded GPU/Venus and virtio-balloon paths.

The CLI reserves `--backend libkrun` and returns an actionable future-engine error rather than silently choosing another backend.

---

## 7. Performance and agent-integration details

### Warm pool claim sequence

```text
burnbox warm
  -> create empty Linux clone
  -> save warm manifest (booting -> ready)
  -> no host files, secrets, or $HOME mounted

burnbox run
  -> match live tier + backend + network posture
  -> atomic rename of warm manifest to claimed marker
  -> exactly one claimer wins
  -> adopt the existing VM by name
  -> apply the same sanitized tar and egress policy
  -> auto-burn on exit
```

### Dependency cache sequence

```text
lockfile detected
  -> hash lockfile + package manager + tier/platform + sanitized source
  -> cache miss: run install/build in sandbox
  -> normalize archive to regular files/directories
  -> verify hash/metadata and reject unsafe/oversized entries
  -> store under ~/.burnbox/cache/<hash>/
  -> cache hit: restore verified archive
  -> failure: fall back to normal run; --no-cache bypasses all cache work
```

### Streaming port watch

```text
one persistent guest exec
  -> /proc/net/tcp and /proc/net/tcp6 snapshot every 250 ms
  -> framed parser
  -> emit only listener open/close diffs
  -> reconnect on dropped stream
  -> fall back to polling watcher if reconnection fails
```

### MCP guardrails

| Guardrail | Default / behavior |
| --- | --- |
| Host mounts | Refused; no read-write mount capability |
| LAN exposure | Refused; proxies remain loopback |
| Concurrency | Default 2 live sandboxes, checked before boot |
| Exec timeout | Default 120 seconds; maximum 600 seconds |
| Pull | Preview by default; explicit apply with backup and baseline check |
| Shutdown | Burn server-created sandboxes on EOF/signals; report failures |
| Input safety | Bounded JSON nesting and stdio line length |

---

## 8. Known limitations and honest truths

1. **Tier 1 shares the host kernel.** Do not market `lite` as equivalent to a separate-kernel VM.
2. **Tier 2/3 via Tart is macOS-only in Phase 1.** Linux hosts can use Tier 1 bwrap; native Linux KVM is roadmap work.
3. **No SSH guest transport.** Phase 1 uses Tart's CLI/guest agent; a static `burnbox-init` is future work.
4. **No anti-VM spoofing.** Browser Secure/Proctor modes may work in a VM; HackerRank Desktop App Mode explicitly blocks VM launch.
5. **Nested virtualization is hardware-dependent.** Apple Virtualization.framework supports nested hardware virtualization only for Linux ARM64 guests on M4+; macOS guests return `HV_UNSUPPORTED`. M1–M3 use software emulation or host handoff.
6. **GPU is a request, not a guarantee.** Phase 1 Tart must verify support against the base image; embedded Venus/MoltenVK is roadmap work.
7. **Apple container offline mode is not a host-wide offline proof.** It cannot provide localhost forwarding and needs real-hardware validation.
8. **HTTPS method restrictions are incomplete.** CONNECT hides the encapsulated method; redteam fails closed when it cannot verify a denial.
9. **Docker does not provide Tart on Linux.** Docker is useful for CLI/audit/dry-run workflows, not macOS VM boot.
10. **Mock and fake-CLI tests have a limited evidence boundary.** They do not prove real Tart, Softnet, Apple container, Docker, or macOS behavior.
11. **Base images are large.** Linux is roughly 3 GB compressed / 5 GB disk; macOS is roughly 20 GB / 25 GB.
12. **Private repository downloads differ.** `raw.githubusercontent.com` does not serve private repositories; use clone/API/install-from-checkout alternatives until public release URLs work.
13. **Homebrew tap requirements.** The tap repository must be public and the formula/token must have appropriate write access for automated updates.
14. **Whole-tree formatting is not currently clean.** Historical repo-wide rustfmt checks reported style differences in many files; do not run unscoped whole-tree formatting as part of a focused fix.
15. **Current real-hardware checklist is not fully closed.** The final Tart `hello-web` browser result and Ctrl-C cleanup were not reported; real Apple-container validation remains pending.

---

## 9. Validation evidence and historical results

### Test-count trajectory

| PR | Recorded workspace result / note |
| --- | --- |
| #1 | 63 passed; initial workspace |
| #2 | 63 passed; SIGINT race reproduced 40/40 before fix and 0/40 after |
| #3 | 67 passed |
| #4 | 67 passed; real base-image size correction |
| #5 | 72 passed; Tart sync fixes |
| #6 | 85 passed; interactive runs and enforced egress |
| #7 | 87 passed; Softnet privilege checks |
| #8 | 95 passed; one-command setup |
| #9 | 96 passed; sample app and missing-target guidance |
| #10 | 100 passed; macOS port bridge and path-aware errors |
| #11 | 100 passed; release/install packaging |
| #12 | 148 in the first performance round, 171 after hardening; MCP/warm/bench work |
| #13 | 171 passed; Homebrew formula automation |
| #14 | Workflow-only Homebrew tap change |
| #15 | 173 passed; real-VM bench/cleanup fixes and smoke script |
| #16 | 173 passed; v0.2.1 release |
| #17 | 175 passed; shadowing-binary diagnostics |
| #18 | 175 passed; v0.2.2 release |
| #19 | 177 passed; Tart guest-export diff/pull fix |
| #20 | 177 passed; v0.2.3 release |
| #21 | 194 passed; redteam and dependency cache |
| #22 | 214 passed; Apple container/backend/export work |
| #23 | 214 passed; test-only PATH race fix |

Clippy with `-D warnings`, release builds, and `git diff --check` were recorded as passing in the relevant PR validation runs. These are historical results for the recorded environments.

### Final recorded workspace breakdown

```text
backend:    33 passed
cli:        76 passed
core:       23 passed
net:        18 passed
safety:     18 passed
integration:46 passed
total:     214 passed, 0 failed
doc-tests:   0 tests
```

### Real-hardware and user-reported runs

- PR #4: real Tart 2.43.0 Linux base initialization downloaded approximately 3.0 GB, correcting the earlier size estimate.
- PR #5: a real first Tart boot exposed the `--`/`-i` sync bug; the fix was covered by a fake Tart that mimics the argument/stdin behavior.
- PR #9/#10: `examples/hello-web` was run on the user's Mac. After the PR #10 bridge fix, the user confirmed the complete page body arrived, including the final paragraph.
- PR #22 pre-merge: the user reported 214 tests, Clippy, release build, and three smoke checks on the Mac branch at `4a58a3f`.
- Intermediate post-#22 Mac run: dirty-fixture mock/lite dry-run exited 0 without booting; Clippy passed; backend tests were 32 passed/1 failed because of the parallel `PATH` race; the release build's final result was not reported at that point.
- PR #23 fixed that test isolation issue. The subsequent branch run passed all 214 tests and Clippy.
- Final Mac state after PR #23: `main`/`origin/main` fast-forwarded to `f358240e3b443772e03908e8789d8292e8b89805`; all 214 tests passed, Clippy passed, and the release build succeeded.
- Final real Tart `hello-web` launch: tier `linux`, backend `tart` via `auto`, 4 vCPU/4G RAM/20G disk, one file/2560 bytes synced, all audit checks `PASS`, sandbox `bb-20270101153430-c5016334`, guest `python3 -m http.server 8000`, proxy `http://localhost:8000`. Browser rendering and final Ctrl-C cleanup are still pending in the supplied report.
- Historical real-Tart redteam after PR #21: `run_ok=true`, `burned=true`, `passed=false`; check 6 recorded npm POST `HTTP 403`, and check 7 recorded registry `HTTP 200`. This is a historical limitation/result, not a claim that the final branch passed every real redteam check.

### Sandbox environment boundaries

The authoring/validation sandbox was Linux x86_64 with Rust 1.99.0 and no Docker daemon, macOS, Tart, or Softnet. Real-VM behavior was therefore verified by the user's Mac runs, not by the Linux sandbox. Fake Tart/container CLIs and synthetic archives do not replace real-hardware tests.

### Non-current or expected errors

- `kill: 999999: No such process` appeared in warm tests whose results were `ok`; it was not a current failure.
- Earlier pasted Mac output included `zsh: command not found: rijanpoudel@mac` and missing-file errors caused by Arena-only paths; later commands succeeded and those errors are not current.
- A container dry-run on an unsupported host failed closed with the expected missing-macOS-26+ error.
- An earlier `git reset --mixed FETCH_HEAD` reconciled the branch to `19ce6d1`; it was already resolved and should not be repeated as part of normal work.

---

## 10. PR-by-PR engineering ledger

All PRs below were merged. Merge identifiers and feature summaries are preserved as GitHub metadata; the exact titles are listed immediately below the table.

| PR | Merged at (UTC) | Merge commit | Feature / fix |
| --- | --- | --- | --- |
| #1 | 2026-12-30 16:02:53 | `788464c45cb1620c71a57c9f2f9f9e0048c6e3f0` | Initial std-only Rust workspace, five crates, sandbox lifecycle, safety/network/backends, CLI, Docker/install scaffolding, fixtures, docs, and 63 tests |
| #2 | 2026-12-30 16:39:34 | `812bea0e8c6635f0b649d35636ee9bf6ed3f14ce` | Fixed SIGINT-before-cleanup race, paste-safe quickstarts, private-repo install guidance, and CI issues |
| #3 | 2026-12-30 16:59:54 | `a7e8d0c9fec075231627c60125b3234777a5b6e6` | Fixed init/run base alias mismatch, corrected Tart tap to `openai/tools`, improved hints and workspace metadata |
| #4 | 2026-12-31 06:51:08 | `213736d41bd817d7a9cae054cfb433e2618198c4` | Corrected Linux base-image download/disk-size documentation to approximately 3 GB/5 GB |
| #5 | 2026-12-31 07:39:45 | `80e3290adc5bda55b98f9e59d8a29d3ca02e0053` | Fixed real Tart sync by removing captured `--`, adding `-i` stdin, waiting for agent, threading tar writes, and fixing workspace cwd handling |
| #6 | 2026-12-31 13:01:38 | `a225ecc3dae2ca4be62339165497b74c1e172d7b` | Added `--cmd`, auto-detection, guest port probing/forwarding, Softnet enforcement, proxy token handling, and interactive lifecycle support |
| #7 | 2026-12-31 13:19:59 | `84b245b5eaa75573117439bc483708ba30e9be2c` | Added upfront Softnet SUID/passwordless-sudo checks and exact fixes; made documentation paste-safe |
| #8 | 2026-12-31 14:00:11 | `99c37e7fec764cf0da38122c02e1fe9d368e9700` | Added plan-first `burnbox setup --yes` for Tart/Softnet/base images and `install.sh --setup` |
| #9 | 2026-12-31 14:10:57 | `ead54d07af462bc1b9e3508a4b77e6d36bbe1f59` | Added runnable `examples/hello-web` and useful missing-target errors |
| #10 | 2026-12-31 14:44:04 | `39b9385a6d54697719c614c419f24b8ab330d615` | Fixed macOS port-bridge truncation/nonblocking sockets and path-aware missing-target messages |
| #11 | 2026-12-31 16:29:26 | `344131d92f42c5df4d68e13e1117bb8e28bfc1cb` | Added prebuilt release archives, verified installer, Homebrew formula, and formula update script |
| #12 | 2027-01-01 04:23:07 | `9a7841d497c919023f0f9db457deae7d43ebd168` | Added MCP server, warm VM pool, streaming port watch, timings, bench, `ls --json`, and extensive hardening |
| #13 | 2027-01-01 04:34:32 | `e28b8be42008f9de3d6fa029dc7f444cc550578f` | Pinned Homebrew formula to v0.2.0 and automated formula/tap refresh |
| #14 | 2027-01-01 04:38:35 | `ca0f3b3bc94d340fe199206e1e286955000dfc49` | Added manual-dispatch Homebrew tap workflow |
| #15 | 2027-01-01 05:02:01 | `f6fcfbaa4f5839a154f14a5316539cc762d39974` | Fixed real-VM empty bench tar and already-gone VM cleanup; added macOS smoke test |
| #16 | 2027-01-01 05:04:39 | `a07b286d9d8d7fd52cd6e4f2533023e8ae0a4fc4` | Released v0.2.1 |
| #17 | 2027-01-01 08:21:11 | `e23e7fe95323b0dfd3ec50e1236f60f27c86c107` | Added doctor/install diagnostics for a shadowing older `burnbox` binary |
| #18 | 2027-01-01 08:24:05 | `6bfcf32dba97753335e7a207920889e604541cd7` | Released v0.2.2 |
| #19 | 2027-01-01 09:11:06 | `ac1d63f575ce7346fd51dd8b17d19eb74af34ca4` | Fixed Tart guest-export diff/pull/undo and added final export plus real-hardware smoke coverage |
| #20 | 2027-01-01 09:13:30 | `14c6c8975c191d6629a174f5aafbb3dd64364344` | Released v0.2.3 |
| #21 | 2027-01-01 13:59:40 | `3420fda918f19ef17f3c6b65f631d7afe64a90d8` | Added seven-check redteam scorecard, verified dependency cache, timings, and hardening |
| #22 | 2027-01-01 15:29:17 | `b135fc3084f2e1a8caec0f07f2bc9f99849d3887` | Added selectable backends, Apple container offline exec, dependency preflights/setup, safe native export, snapshots, and CLI/MCP/warm/audit integration |
| #23 | 2027-01-01 15:33:40 | `f358240e3b443772e03908e8789d8292e8b89805` | Fixed parallel fake-CLI test `PATH` race with a shared test-only mutex; runtime behavior unchanged |

### Exact PR titles

| PR | Title |
| --- | --- |
| #1 | Burnbox Phase 1: zero-trust ephemeral sandbox CLI (Rust, std-only) |
| #2 | fix: SIGINT race before cleanup, paste-safe quickstart, private-repo install |
| #3 | fix: make burnbox init enable burnbox run; correct Tart tap; hint/README polish |
| #4 | fix(init): report the true Linux base image size (~3 GB) |
| #5 | fix(tart): sync_in on a real VM — drop the '--' passthrough arg, pass -i for stdin |
| #6 | feat: interactive runs (--cmd + auto-detect), guest port probe, enforced egress |
| #7 | fix: check Softnet's root requirement up front; paste-safe doc commands |
| #8 | feat(setup): one command for the whole Tier 2/3 host setup |
| #9 | feat: ship a runnable sample app; helpful missing-target error |
| #10 | fix: port bridge truncated responses on macOS; path-aware missing-target error |
| #11 | feat(release): prebuilt binaries, verified installer, Homebrew formula |
| #12 | feat(mcp): stdio MCP server for coding agents + perf: warm VM pool, streaming portwatch, --timings, bench |
| #13 | release: pin the Homebrew formula to v0.2.0 and automate the tap refresh |
| #14 | ci(homebrew): one-click workflow to push the tap formula |
| #15 | fix(real-vm): bench sent an invalid empty tar; already-gone VMs blocked burn; add macOS smoke test |
| #16 | release: v0.2.1 |
| #17 | fix(doctor,install): name a shadowing burnbox instead of looking like a bad install |
| #18 | release: v0.2.2 |
| #19 | fix(tart): diff/pull could never work on a real VM; extend the real-hardware smoke test |
| #20 | release: v0.2.3 |
| #21 | feat: live redteam scorecard and verified dependency cache |
| #22 | Add Apple container backend and safe export support |
| #23 | Fix parallel fake CLI test PATH race |

### Repository operations used during the PR #22/#23 flow

The recorded operations included:

```sh
git status --short --branch
git diff --cached --check
git commit -m "Add Apple container backend and safe export support"
git push origin arena/a7259338-burnbox
gh pr create
gh pr merge 22 --merge
gh pr view 22 --json number,state,url,mergedAt,mergeCommit
git commit -m "Fix parallel fake CLI test PATH race"
git push origin arena/a7259338-burnbox
gh pr create
gh pr merge 23 --merge
gh pr view 23 --json number,state,url,mergedAt,mergeCommit
```

These are historical operations, not instructions to repeat the merges. PRs #22 and #23 are already merged. The user's Mac later used `git switch main` and `git pull origin main` to reach `f358240`; no further pull is required for the current handoff.

---

## 11. Marketing-material guidance

### Suggested taglines

1. **Disposable sandboxes for untrusted code.**
2. **Audit before you boot. Burn when you are done.**
3. **Run untrusted repos without handing them your machine.**
4. **One-way sync, inspectable receipts, automatic cleanup.**
5. **Built for developers, take-home tests, CI, and coding agents.**

### Suggested feature bullets

- Target-aware routing and six profiles.
- Secret stripping and strict environment allowlisting before synchronization.
- PASS/WARN/FAIL audit receipt with fail-closed boot behavior.
- One-way sanitized tar sync; no host home-directory mount.
- Tart microVM and process-level backend options, plus an offline Apple-container path.
- Capability-scoped egress with explicit read-only versus upload permissions.
- Localhost port forwarding and automatic web-server detection.
- Warm VMs, verified dependency caching, streaming port watch, timings, and benchmarks.
- Reviewable `diff`, guarded `pull`, lossless `undo`, and automatic burn/GC.
- Seven-tool stdio MCP server for coding agents.
- Seven-check redteam scorecard with machine-readable JSON.
- Verified prebuilt installer, Homebrew formula, Docker image, and source build.

### Claims to avoid unless independently verified

- “Completely secure,” “unhackable,” or “guaranteed isolation in every backend.”
- “Fully offline” or “air-gapped” for Apple container or every run mode.
- “Proctoring evasion” or “hides the VM.”
- “libkrun is available” or “Burnbox 0.2.4 is released” based on the reserved-backend error string.
- “All real VM paths passed” based only on mock/fake-CLI tests.
- “Apple container export/snapshot/restore is production validated” before a supported-Mac run.
- Universal performance numbers. Use the recorded measurements only with their hardware/context.
- “Every command is safe to paste anywhere.” Use the documented project directory, explicit setup confirmation, and the zsh paste-safety note.

### Useful marketing assets suggested by the architecture

1. A one-page backend/tier matrix using section 2.
2. An audit-receipt screenshot using a synthetic fixture, with secret values redacted.
3. The run-flow diagram from section 2.
4. A warm-pool/dependency-cache sequence diagram from section 7.
5. A sample `hello-web` browser screenshot only after the current browser result is confirmed.
6. A “what Burnbox will not do” panel using section 8, especially the proctoring and HTTPS limitations.

---

## 12. Agent handoff and next steps

### What another agent should know without GitHub access

- The product is a five-crate, std-only Rust workspace producing `burnbox`.
- The current documented version is 0.2.4; PRs #22 and #23 are later merged feature/test commits on the feature branch.
- PRs #1–#23 are merged. Do not repeat their merges or the historical branch reset.
- The main product flows are audit -> sanitize -> select backend -> warm/cold boot -> sync/exec -> optional network forwarding/export -> cleanup/review.
- The most important safety rules are fail-closed audits, no host home mounts, secret/environment filtering, enforced network boundaries where claimed, protected base images, and honest cleanup failures.
- The most important limitations are process-level Tier 1, macOS-only Tart Tier 2/3, Apple container's offline-only scope, HTTPS method-enforcement limits, and unimplemented `libkrun`.
- Real hardware evidence is separate from hermetic tests. Do not upgrade a mock/fake result into a real-hardware claim.

### Recommended verification commands for a fresh engineering agent

From a normal Rust 1.88+ checkout:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p burnbox-cli --bin burnbox
git diff --check
```

From the Arena Linux checkout only, with its untracked toolchain environment:

```sh
cd /home/user/Burnbox
source .cache/rust-env.sh
RUSTDOCFLAGS="--sysroot=$SYS" cargo test --workspace
```

From the user's existing Mac Burnbox checkout on branch `main`, after the reported fast-forward to `f358240`:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p burnbox-cli --bin burnbox
./target/release/burnbox run examples/hello-web --open
```

For that last interactive run, press Ctrl-C in the original terminal and inspect whether the sandbox and VM were removed. Paste any cleanup error rather than assuming success.

### Workspace hygiene

- `.cache/` and `docs/EMPIRICAL_REPORT.md` were untracked historical/sandbox artifacts and were deliberately excluded from the PR #22/#23 commits.
- This new `docs/PRODUCT_HANDOFF.md` is the standalone handoff/marketing brief created for this request.
- Do not commit runtime state, backups, toolchain caches, generated archives, or synthetic credentials beyond the existing test fixtures.

### Immediate pending item

The only explicitly pending runtime confirmation in the supplied final results is the current real Tart `hello-web` browser rendering and Ctrl-C cleanup. Real Apple-container validation and the roadmap items remain separate, explicitly labeled work.
