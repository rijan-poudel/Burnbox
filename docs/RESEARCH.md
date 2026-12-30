# Burnbox Research Foundations

Burnbox is engineered from 2025–2026 peer-reviewed systems work and global
microVM projects. This file records what each source contributes and how it
shows up in the code.

## MicroVM isolation & the backend boundary

| Source | Takeaway | How Burnbox uses it |
| :--- | :--- | :--- |
| **`NOFire AI` (`brig-sh/hvi-vmm`)** — postmortem on Firecracker vs `libkrun` | `libkrun`'s bolted-on macOS port duplicated the Linux/macOS vCPU state machine (`vstate.rs`) and added kqueue/pipe shims. Recommendation: an **explicit host-neutral hypervisor interface from day 1**. | `crates/burnbox-backend/src/traits.rs` defines `HypervisorBackend` + `BackendCaps` *before* any driver. No OS-specific lifecycle code. |
| **`Alibaba Dragonball`** (Kata Containers 3.0/4.0) | Embedding the VMM as an in-process library removes supervisor→VMM RPC hops and cuts restore to 6–20 ms. | Phase 2: `burnbox-backend/src/libkrun.rs` embeds the VMM in-process behind the same trait. |
| **`Huawei StratoVirt`** (Mulan PSL v2, Rust) | Minimal device model, `<50 ms` cold-start target, QEMU-compatible control plane without QEMU's CVE tax. | Design goal for the embedded VMM; Phase 1 already uses a minimal, auditable Rust TCB. |
| **`Intel Cloud Hypervisor` v52 (2026)** | `memory_restore_mode` with `userfaultfd` on-demand paging lets a VM resume before all memory is read from disk. | Phase 2 warm-resume target for dev environments with hot caches. |
| **`apple/containerization` & `vminitd`** (Apple, WWDC 2025–2026) | Per-container microVM on `Virtualization.framework`; `vminitd` is a static `musl` init speaking gRPC over `vsock` — no `sshd`, tiny attack surface. | Phase 2 `burnbox-init`: static `musl` guest agent over `virtio-vsock` replacing SSH. |
| **`libkrun` + `krunkit`** (Red Hat / OSS) | Embeddable Rust VMM (HVF on macOS, KVM on Linux); `krunkit` adds `virtio-gpu` + Mesa **Venus** Vulkan on macOS ARM64. | Phase 2 `--gpu` path (Venus over `virtio-gpu` → MoltenVK). |
| **`smol-machines/smolvm`** | `virtio-balloon` elastic RAM + live CoW `fork`/`branch`; `<200 ms` cold start on `libkrun`. | Phase 2 elastic memory and live fork. |

## Capability egress & containment

| Source | Takeaway | How Burnbox uses it |
| :--- | :--- | :--- |
| **Anthropic Containment Review (cited Dec 2026)** | Domain allowlists alone fail: an allowlisted API endpoint that accepts uploads becomes an exfiltration channel. **Treat every allowed domain as a capability, not a destination.** | `burnbox-net/src/egress.rs`: per-run CSPRNG token auth + **read-only vs upload capability split**; read-only domains allow only `GET`/`HEAD`, uploads need `--allow-upload <domain>`. |
| **DNS-rebinding / TOCTOU defense** | Resolve once inside the proxy, validate *every* returned IP against the blocklist, dial the validated IP directly. | `EgressPolicy::resolve_and_dial` in `egress.rs`; unit + integration tests. |
| **Blocked CIDRs** | Loopback, private, link-local, CGNAT, and metadata ranges must never be reachable from a sandbox. | `BLOCKED_CIDRS` in `egress.rs` (`127/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `100.64/10`, `::1/128`, `fc00::/7`, `fe80::/10`). |

## Copy-on-write & delta rollback

| Source | Takeaway | How Burnbox uses it |
| :--- | :--- | :--- |
| **`DeltaBox`** (`arXiv:2605.22781v3`, **USENIX ATC '26**) | Millisecond-scale checkpoint/rollback via **`DeltaFS`** (CoW delta overlay) and **`DeltaCR`** (userspace checkpoint/rollback). | Phase 1: layered base + per-run workspace with tar snapshots and `diff`/`pull`/`undo`. Phase 2: real CoW delta overlay + instant fork. |
| **`burnbox-safety/src/pull.rs`** | Host-side SHA-256 diff, baseline conflict detection, lossless backup + undo. | `compute_diff`, `pull_changes`, `undo`; backup under `~/.burnbox/backups/<run-id>/`. |

## Resource-limit hardening

| Source | Takeaway | How Burnbox uses it |
| :--- | :--- | :--- |
| **"Enjoy the Free Lunch, Someone Paid for Us"** (`usenixsecurity26-wang-shiwen.pdf`, **USENIX Security '26**, IIE CAS) | MicroVM-container resource-limit escapes can starve the host or leak across sandboxes; never trust guest-side limits alone. | Host-side caps in `audit.rs` (`--max-mem`, `--max-cpus`, `--max-disk`) and `egress.rs` connection cap; host-side ceilings passed to the hypervisor, not guest cgroups. |

## Userspace networking

| Source | Takeaway | How Burnbox uses it |
| :--- | :--- | :--- |
| **`gvisor-tap-vsock` (`gvproxy`) / Lima benchmarks** | Pure-userspace TCP/IP over vsock/socketpair gives ~1.5–2 Gbps without `sudo` or vmnet permission fights. | Phase 1 `burnbox-net` uses host `127.0.0.1` auto-proxy + busy-port fallback (no `0.0.0.0`, no Local Network prompt). Phase 2 moves to gvproxy-style vsock userspace NIC. |

## Honest physical & policy truths

- **Proctoring:** Burnbox never ships anti-VM spoofing. HackerRank browser Secure/Proctor Mode works in a VM; **Desktop App Mode** does not. See [PROCTORING.md](PROCTORING.md).
- **Nested virt:** Apple `Virtualization.framework` supports nested hardware virt only for **Linux ARM64 guests on M4+** (`HV_UNSUPPORTED` for macOS guests). Android/KVM routes to Tier 2 (`linux`). See [ANDROID.md](ANDROID.md).
- **Rust is not CVE-free:** Firecracker (CVE-2019-18960) and Cloud Hypervisor (CVE-2026-45782) show logic bugs and `unsafe` still exist; a small auditable TCB is the defense, not the language alone.

## References

- DeltaBox — arXiv:2605.22781v3 / 2612.33321, USENIX ATC '26.
- NOFire AI `brig-sh/hvi-vmm` — Sept 2026, Apache-2.0.
- Apple `containerization` / `vminitd` — WWDC 2025–2026.
- "Enjoy the Free Lunch, Someone Paid for Us" — `usenixsecurity26-wang-shiwen.pdf`, USENIX Security '26, IIE CAS.
- Alibaba Dragonball (Kata Containers 3.0/4.0); Huawei StratoVirt; Intel Cloud Hypervisor v52 (2026).
- gvisor-tap-vsock / gvproxy; Lima networking benchmarks; `libkrun` + `krunkit`; `smol-machines/smolvm`.
- Anthropic Containment Review (Dec 2026).
