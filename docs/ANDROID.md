# Android Builds & Emulation in Burnbox

Untrusted Android projects are one of the highest-risk targets: a Gradle wrapper,
a build script, or an APK can run arbitrary code on your host. Burnbox isolates
the build in a **Tier 2 Linux microVM** and pulls only the reviewed artifact back.

## Auto-routing

Any of these markers routes a target to `tier = linux`, `profile = android`
(unless you override with `--tier` / `--profile`):

- `build.gradle` / `build.gradle.kts`
- `AndroidManifest.xml`

Verify with `burnbox audit <target>` — the receipt shows the chosen tier,
profile, and detection `signals:`.

## What the sanitizer strips for Android

- `*.keystore`, `*.jks` — signing keys never enter the sandbox.
- `local.properties` — contains `sdk.dir` and often map/API tokens.
- `*.pem`, `*.key`, `*.p12`, `*.pfx` and `credentials.json` / `*serviceAccount*.json`.
- `.gradle/` is skipped by default (cross-OS build cache poison), overridable with `--include-deps`.

Every skipped path is listed in the receipt with its reason.

## Building an APK

`cd` into the Android project, then run these as-is — `.` is the project, and
`pull`/`undo` default to the most recent run:

```bash
burnbox audit .
burnbox run . --exec "./gradlew assembleDebug"
burnbox pull
burnbox undo
```

To bring back only one subtree, pass the run id (`burnbox ls` prints it) before
the subpath; a bare `burnbox pull` copies back everything that changed.

Each line stands alone — `#` is not a comment in interactive zsh unless
`setopt interactive_comments` is enabled, so comments in a pasted block become
arguments. The audit confirms `tier=linux profile=android`, `pull` copies the
artifact back with a lossless backup, and `undo` rolls it back.

`burnbox pull` validates every returned path (no absolute paths, no `..`, no
escaping symlinks, no `.git/hooks|config|index`) and checks the SHA-256 baseline
so it refuses to clobber files you edited on the host since the sandbox started
unless you pass `--force`. The output includes a SHA-256 you can verify before
installing.

## The Android Emulator & nested virtualization — the honest version

| Host | Guest | Nested KVM emulator? |
| :--- | :--- | :--- |
| **Apple Silicon M4+** | Tier 2 **Linux ARM64** | **Yes** — hardware nested virtualization is exposed as `/dev/kvm` in Linux ARM64 guests |
| **Apple Silicon M1–M3** | Tier 2 Linux ARM64 | **No** hardware nested virt — software emulation (QEMU TCG) only, which is slow; prefer host handoff |
| Any Mac | Tier 3 **macOS** guest | **Never** — `Virtualization.framework` returns `HV_UNSUPPORTED` for macOS guests |

This is a physical constraint of Apple's `Virtualization.framework`, **not** a
Burnbox bug. That is exactly why Android builds and emulator workloads route to
**Tier 2 (`linux`)** and never to Tier 3 (`macos`).

### Recommended workflows

1. **Reliable path (all Macs):** build the APK safely in the Tier 2 VM, then
   `burnbox pull` it and install on a physical device:
   ```bash
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```
2. **M4+ with hardware KVM:** run the emulator inside the Tier 2 Linux ARM64
   guest, where `/dev/kvm` is available via nested virtualization.
3. **M1–M3:** host handoff (build isolated, run emulator on the host) or accept
   the slow software-emulation fallback.

Burnbox never claims nested acceleration on hardware that cannot provide it; the
`BackendCaps::nested_virt` flag and the receipt tell you what the selected tier
actually supports.

## Pulling artifacts safely

- Only files that changed inside the sandbox appear in `burnbox diff`.
- `burnbox pull` (optionally with a subpath) copies a reviewed subtree back;
  overwritten host files are backed up under `~/.burnbox/backups/`.
- `burnbox undo` restores those backups and removes files the run added —
  lossless.

## Phase 2 note

The embedded `libkrun`/`krunkit` backend will run the Tier 2 Linux VM without the
external Tart CLI and expose `/dev/kvm` on M4+ through the same nested-virt path.
The routing, sanitization, and pull/undo behavior documented here does not change.
