# Proctoring, Take-Home Tests, and What Burnbox Will Not Do

Burnbox exists so you can run an untrusted take-home repo, script, installer, or
browser assessment **without risking your real machine**. It is a security tool,
not a cheating tool. This page is the honest boundary.

## The one-line rule

**Burnbox never ships anti-VM spoofing, fingerprint masking, or proctoring
evasion.** If an assessment requires something Burnbox cannot honestly provide
inside a VM, we tell you and point you to a compliant alternative.

## HackerRank (verified Dec 22, 2026)

| Mode | Runs inside a VM? | Notes |
| :--- | :---: | :--- |
| Browser **Secure Mode** | **Yes** | Browser-based; VM detection is not enforced |
| Browser **Proctor Mode** | **Yes** | Browser-based; VM detection is not enforced |
| **Desktop App Mode** (employer opt-in) | **No** | Explicitly prevents launching inside a VM |

If your recruiter requires **Desktop App Mode**, Burnbox will not help you evade
it. Ask the recruiter for a browser-based test, or use a clean dedicated machine
for that assessment.

## What Burnbox *is* good for in an interview / take-home

- **`--profile interview`** gives the strictest lockdown:
  - `--net allowlist` (or `--net none` for a fully offline test),
  - `--clipboard off`,
  - mandatory auto-burn,
  - a green `burnbox audit` receipt *before* you start.
- **Isolates the take-home's install/test scripts** from your real `$HOME`, SSH
  keys, cloud credentials, and browser profiles (zero host mounts; secrets stripped).
- **Capability-scoped egress** so a "test" cannot quietly upload your files to an
  allowlisted endpoint.
- **`burnbox diff` / `burnbox pull` / `burnbox undo`** so you can review what the
  take-home actually did and roll it back losslessly.

`cd` into the take-home repo and run these as-is — `.` is the repo:

```bash
burnbox audit . --profile interview
burnbox run . --profile interview
```

`audit` prints the PASS/WARN/FAIL receipt first; `run` boots strict and burns on
exit.

## Common questions

**"Does Burnbox hide that I'm in a VM?"**
No. We do not obfuscate virtualization, CPUID, DMI, or any proctor signal, and we
do not ship such features. That would be dishonest and is against the spirit of
this project.

**"The proctor app blocks VMs — what now?"**
Use a browser-based assessment mode if the employer offers one, or a dedicated
clean machine for that specific test. Burnbox protects your real machine; it does
not defeat proctoring.

**"Can I run a browser assessment in a Burnbox Tier 3 macOS VM?"**
Yes — Tier 3 clones a clean macOS desktop environment (empty Keychain, clipboard
off, no host mounts). Browser Secure/Proctor modes work there. Desktop App Mode
still blocks VMs, by the employer's choice.

## Why this honesty matters

The whole value of Burnbox is that its receipts and guarantees are real. The
moment it started faking hardware or evading detection, you could no longer trust
its `audit` output or its isolation claims. So we keep the boundary crisp:
**protect your machine — yes; deceive a proctor — no.**
