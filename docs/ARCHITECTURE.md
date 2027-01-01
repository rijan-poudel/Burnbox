# Burnbox Architecture

> Phase 1 shipped architecture. Phase 2/3 items are marked as such. The guiding
> rule from day 1: **one hypervisor-neutral lifecycle, many drivers — never fork
> the VMM state machine per host OS.**

## 1. Workspace layout

```text
burnbox/
├── Cargo.toml                  # workspace; zero external crates (std-only)
├── Makefile                    # build, test, lint, release, smoke
├── crates/
│   ├── burnbox-core/           # shared types, config, profiles, router, offline primitives
│   │   ├── config.rs           # burnbox.toml loader (TOML subset) + built-in defaults
│   │   ├── profiles.rs         # web, api, android, macos, interview, agent presets
│   │   ├── router.rs           # target detection → tier + profile (overridable)
│   │   ├── procstream.rs       # line-buffered child streams with timeout + process-group kill
│   │   ├── types.rs            # SandboxSpec, AuditReport, RunManifest, WarmManifest, BackendCaps, Tier, …
│   │   └── util.rs             # SHA-256, JSON, POSIX ustar tar, CSPRNG tokens, sizes, atomic writes
│   ├── burnbox-safety/         # the zero-trust boundary
│   │   ├── sanitizer.rs        # one-way secret-stripping tar stream + .git/config scrubber
│   │   ├── env.rs              # strict host env allowlist
│   │   ├── safefs.rs           # symlink-fenced remove_under()
│   │   ├── audit.rs            # PASS/WARN/FAIL pre-flight evaluator
│   │   └── pull.rs             # SHA-256 diff, baseline conflict check, backup, undo
│   ├── burnbox-net/            # userspace networking & capability egress
│   │   ├── egress.rs           # HTTP/CONNECT proxy: token, CIDR/DNS-rebind block, GET vs upload
│   │   ├── portmap.rs          # host 127.0.0.1 auto-proxy (blocking accept + wake-on-stop)
│   │   └── portwatch.rs        # /proc/net/tcp{,6} parser + polling watcher + streaming diff watcher
│   ├── burnbox-backend/        # hypervisor-neutral trait + Phase 1 drivers
│   │   ├── traits.rs           # HypervisorBackend trait + InstanceHandle + BackendCaps
│   │   ├── mock.rs             # deterministic in-memory backend (dry-run & tests)
│   │   ├── seatbelt.rs         # Tier 1 macOS deny-first .sb profile engine (+ Linux bwrap)
│   │   └── tart.rs             # Tier 2/3 Tart CLI driver (clone/run/ip/exec/stop/delete)
│   └── burnbox-cli/            # package; produces the single static `burnbox` binary (`[[bin]] name = "burnbox"`)
│       ├── cli.rs              # dependency-free argument parser
│       ├── run.rs              # lifecycle orchestrator + signal traps + cleanup guard
│       ├── setup.rs            # `burnbox setup`: the one explicit brew/sudo/tart-clone path
│       ├── state.rs            # PID-locked manifests + orphan reaper
│       ├── doctor.rs           # environment diagnostics
│       ├── warm.rs             # `burnbox warm`: pooled pre-booted Linux clones (atomic claim, gc)
│       ├── bench.rs            # `burnbox bench`: measured cold vs warm latency + proxy round-trip
│       ├── mcp.rs              # `burnbox mcp`: JSON-RPC 2.0 over stdio (7 tools, guardrails)
│       ├── ui.rs               # colored receipt, port lines, NO_COLOR-aware
│       └── workdirs.rs         # mirror/baseline helpers
├── docs/
├── tests/
│   ├── fixtures/dirty-repo/    # synthetic secrets, escaping symlink, PAT in .git/config
│   └── integration_lifecycle.rs
└── .github/workflows/ci.yml    # clippy, test, release build on macOS arm64 + Linux
```

## 2. Why std-only?

The build intentionally has **zero external crate dependencies** and **zero CGO**.
That gives fully offline, reproducible builds and a small, auditable dependency
surface (SHA-256, CSPRNG, JSON, and POSIX ustar tar are implemented in
`burnbox-core::util`, all covered by unit tests against known vectors). The
`HypervisorBackend` trait means a future embedded VMM (`libkrun`, `rust-vmm`)
drops in without touching the CLI, state, audit, or router.

## 3. Data flow of `burnbox run`

```text
target repo
   │
   ▼  burnbox-core::router         (signals → tier + profile; CLI overrides win)
SandboxSpec
   │
   ▼  burnbox-safety::sanitizer    (strip secrets, scrub .git/config, drop escapes → tar)
sanitized tar + SanitizeReport
   │
   ▼  burnbox-safety::audit        (evaluate PASS/WARN/FAIL against BackendCaps + prereqs)
AuditReport ──► printed receipt; FAIL ⇒ refuse to boot (fail closed)
   │
   ▼  burnbox-cli::warm            (optional fast path: atomic rename claim of a pooled VM)
   │  claim → adopt the running clone; else create_instance → start
   ▼  burnbox-backend::HypervisorBackend
create_instance → start → sync_in(tar) → [exec | launch + watch ports] → stop → destroy
                                         │
                                         ▼  burnbox-net
   egress proxy (Tier 1: 127.0.0.1:0; VM: bound on the guest's gateway IP; per-run
   token in HTTP_PROXY) + localhost port auto-proxy (Tier 1: host /proc;
   VM: guest /proc/net/tcp{,6} over the exec channel)
                                         │
                                         ▼  burnbox-cli::state
                 PID-locked manifest + signal traps + Drop guard + `burnbox gc` reaper
```

## 4. The `HypervisorBackend` trait

```rust
pub trait HypervisorBackend: Send + Sync {
    fn id(&self) -> &'static str;
    fn caps(&self) -> BackendCaps;
    fn check_prereqs(&self, spec: &SandboxSpec, config: &Config) -> PrereqReport;
    fn create_instance(&self, spec: &SandboxSpec, config: &Config) -> Result<InstanceHandle, String>;
    fn start(&self, handle: &InstanceHandle, spec: &SandboxSpec) -> Result<GuestTransport, String>;
    fn sync_in(&self, handle: &InstanceHandle, tar_bytes: &[u8]) -> Result<(), String>;
    fn exec(&self, handle: &InstanceHandle, cmd: &str, env: &[(String, String)], cwd: &str) -> Result<ExecResult, String>;
    fn spawn(&self, handle: &InstanceHandle, cmd: &str, env: &[(String, String)], cwd: &str) -> Result<(), String>;
    fn listening_ports(&self, handle: &InstanceHandle) -> Result<Vec<u16>, String>;
    fn gateway_addr(&self, handle: &InstanceHandle) -> Option<IpAddr>;
    fn bridge_port(&self, handle: &InstanceHandle, guest_port: u16, host_stream: TcpStream) -> Result<(), String>;
    fn pause_snapshot(&self, handle: &InstanceHandle, path: &Path) -> Result<SnapshotMeta, String>;
    fn restore_snapshot(&self, snap: &SnapshotMeta, new_id: &str) -> Result<InstanceHandle, String>;
    fn stop(&self, handle: &InstanceHandle) -> Result<(), String>;
    fn destroy(&self, handle: &InstanceHandle) -> Result<(), String>;
}
```

`BackendCaps` advertises `gpu`, `balloon`, `snapshots`, `nested_virt`, `gui`,
`clipboard`, `auto_localhost`, `kernel_isolation`, and `egress_filter`. The
router and audit read `caps()` to degrade gracefully with **one clear sentence**
instead of a cryptic crash. No backend duplicates lifecycle logic; they only
implement these methods.

Two trait methods have defaults so a backend opts in only where it makes sense:
`exec_stream` (line-buffered long-lived `tart exec`, used by the streaming port
watcher) and `adopt_warm` (registers an already-running pooled clone as an
instance — the mock backend uses it so the warm claim path is testable).

`spawn` runs a long-running guest command whose output streams to the terminal
(the interactive `burnbox run` path: `--cmd` or an auto-detected `package.json`
script). `listening_ports` is the per-backend port probe behind zero-config
localhost forwarding (host `/proc` for Tier 1, the guest's own `/proc` for a
VM). `gateway_addr` says where a VM can dial a host listener — the capability
egress proxy binds there.

`egress_filter` is the honesty switch for the audit: it is true only when the
backend enforces the egress policy at a boundary the sandbox cannot bypass
(Seatbelt/bwrap deny outbound except the proxy; Tart with a *usable* Softnet,
whose packet filter drops every non-global IPv4 destination). Softnet needs root
(SUID bit or passwordless sudo) to create its vmnet interface, so the Tart
backend probes for that too (`softnet_privilege_state`): present-but-not-root
fails closed with the exact SUID fix, absent names
`brew install openai/tools/softnet`. `burnbox doctor` reports
`softnet found (ready)` or the fix.

### Backend matrix

| Driver | Tier | Kernel isolation | Auto-localhost | Snapshots | Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `mock` | any | n/a | n/a | in-memory | deterministic; `--dry-run` and lifecycle tests |
| `seatbelt` | `lite` | no | n/a (Tier 1 is offline) | workspace tar | macOS `sandbox-exec` deny-first `.sb`; Linux `bwrap --unshare-net` |
| `tart` | `linux` / `macos` | **yes** | yes (guest `/proc` probe) | APFS CoW clone | drives the Tart CLI; Softnet packet filter for egress; protected base images |
| `libkrun` | `linux` | yes | yes | yes | **Phase 2** — embedded VMM, `virtio-balloon`, `virtio-gpu`/Venus |
| `bwrap` (native) | `lite` | no | n/a | no | Tier 1 Linux is handled inside `seatbelt.rs` today |

## 5. Security invariants (enforced in code, checked by `audit`)

1. **No host `$HOME` mount** — files cross only as a sanitized tar stream.
2. **Secret stripping is complete and reported** — every skipped path carries a reason.
3. **Env is allowlisted** — sensitive names refused even via explicit `--env`.
4. **Egress is capability-scoped** — per-run CSPRNG token (32 bytes from `/dev/urandom`, fail-closed, no weak fallback), blocked CIDRs (IPv4-mapped `::ffff:` addresses unwrapped before matching), resolve-once DNS validation, GET-only unless `--allow-upload`.
5. **Host bind is loopback** unless `--expose-lan`.
6. **Host-side resource ceilings** — vCPU / RAM / sparse disk validated before boot.
7. **Fail closed** — any FAIL check refuses the boot.
8. **Auto-burn** — PID-locked manifest + signal traps + Drop guard + reaper.

## 6. State, signals, and the reaper

- Manifests live at `~/.burnbox/state/runs/<run-id>.json` (PID-locked; written atomically).
- `burnbox ls --json` emits one JSON document (`sandboxes`, `warm_pool`,
  `state_bytes`, `backups_bytes`, `home`) built with the same hand-rolled
  `Json` type as the manifests — no external crates, no banner text on stdout.
- `run.rs` installs `SIGINT`/`SIGTERM`/`SIGHUP` handlers that set an atomic flag; the
  wait loop notices and runs cleanup, and a `CleanupGuard` `Drop` impl is the backstop.
- Non-`--keep` runs stop + destroy the sandbox and remove the manifest + workdir.
- `burnbox gc` reaps manifests whose PID is dead (deleting their VM by the
  recorded `vm_name`, which a claimed warm clone keeps), removes stale run dirs,
  and reaps dead warm-pool entries plus orphaned claim markers — **never**
  touching base images (`is_protected_base` is checked before every delete) and
  **never** touching a deliberately kept sandbox (`--keep`): kept sandboxes are
  preserved until `burnbox burn <id>` or the explicit `burnbox gc --burn-kept`.
  Whenever a VM cannot be deleted (tart missing, delete refused — in `gc`,
  `burn`, `warm --stop`, `bench`, the MCP on-exit burn or the auto-burn in
  `run`), the manifest/marker is retained with a warning and the command exits
  non-zero, so the next attempt retries instead of reporting success and
  leaking the VM.
- Warm pool state lives at `~/.burnbox/state/warm/<warm-id>.json`. A claim is a
  single `fs::rename(<id>.json → warm-<id>.claimed.<claimer-pid>)`: exactly one
  run can win, and a crashed claimer leaves a self-describing marker whose dead
  pid `gc` uses to delete the VM. A claim only ever matches a live clone of the
  same tier/backend and net posture (`--net none` never gets an online clone).
  A claimed clone is never renamed (tart cannot safely rename a running VM);
  the run adopts it by name and still auto-burns it on exit. On a real Mac the
  claimed VM already has its own `tart run` (spawned by the pool builder), so
  `TartBackend::start` **attaches** to it — recorded `guest_ip` (else
  `tart ip`) plus the guest-agent wait — and never spawns a second `tart run`.
  A claim marker is only removed once its VM is actually deleted; if the delete
  fails the marker/manifest stays for the next `gc`.
- `burnbox mcp` reuses the same manifest/signal/CleanupGuard machinery: the
  server records every sandbox it creates and burns it on stdin EOF and on
  SIGINT/SIGTERM, and its `run` tool shells out to `burnbox run --exec` so the
  child's own signal handler burns a timed-out run.
- The guest command channel in Phase 1 is the Tart CLI: `tart exec` runs commands
  and `tart run` owns the VM. There is no SSH server or SSH key in the guest;
  the Tier 2/3 VM images ship a guest agent that `tart exec` talks to.

## 7. Phase 2/3 roadmap (not in this build)

- Embed `libkrun`/`krunkit` as an in-process VMM (`crates/burnbox-backend/src/libkrun.rs`),
  with `virtio-balloon` elastic RAM and `--gpu` via Venus/MoltenVK.
- A minimal static `burnbox-init` (musl) speaking RPC over `virtio-vsock` (à la `vminitd`).
- Copy-on-write delta checkpoints + instant `fork` (`DeltaBox` `DeltaFS`/`DeltaCR`).
- Native Linux KVM backend and unprivileged `bwrap` Tier 2.

Shipped since the Phase 1 tag:

- MCP server (`burnbox mcp`, `crates/burnbox-cli/src/mcp.rs`) — JSON-RPC 2.0
  over stdio exposing `audit`, `run`, `diff`, `pull`, `ports`, `ls`, `burn`
  to coding agents, with MCP-only guardrails (no host mounts, no LAN exposure,
  a concurrent-sandbox cap, an exec timeout, preview-only `pull`, burn on
  EOF/SIGTERM).
- Warm VM pool (`burnbox warm`, `crates/burnbox-cli/src/warm.rs`) + the
  automatic claim fast path in `burnbox run` (one atomic rename, `[fast] claimed
  warm VM … in Nms`, still auto-burned), `--timings`, `--no-warm`, and
  `burnbox bench` (measured per-phase cold/warm latency + localhost proxy
  round-trip).
- Streaming port watch: ONE persistent `tart exec` printing
  `/proc/net/tcp{,6}` diffs every 250 ms (`StreamingPortWatcher`), with
  reconnect on drop and automatic fallback to the polling watcher. `PortMap`
  accepts with a blocking accept and wakes on `stop()`, removing the 20 ms poll
  delay from every idle proxied request.
