#!/bin/sh
# Real-hardware smoke test for the v0.2.0 paths that CI cannot exercise.
#
# Everything in CI runs against the deterministic mock backend (or a fake
# `tart` shim), so the Tier 2 code paths below only ever run on a real
# Apple Silicon Mac with Tart + Softnet + a Linux base image:
#
#   1. `burnbox doctor` sees Tart, Softnet (root-ready) and the base image
#   2. `burnbox warm` pre-boots a clean clone (boots cleanly, empty workspace)
#   3. `burnbox ls` shows the pool entry, and `burnbox ls --json` parses
#   4. `burnbox run . --exec` CLAIMS the warm VM ([fast] line) and burns it
#   5. the pool is empty again; no warm manifests or claim markers leaked
#   6. `burnbox bench --tier linux` reports the cold path
#   7. a kept run's guest export is visible to `burnbox diff` + `burnbox pull`
#   8. an interactive `--cmd` run forwards the guest listener to localhost
#      (the streaming port watch + the Tart port bridge actually carry bytes)
#   9. a cold `burnbox run ... --exec` completes end to end
#
# Usage:
#   sh scripts/smoke-macos.sh            # run every check, exit 0 only if all pass
#   sh scripts/smoke-macos.sh --quick    # skip the VM boots (1 + 3 only)
#
# It uses an isolated BURNBOX_HOME (never your real ~/.burnbox state) and
# requires `burnbox` on PATH (or BURNBOX=/path/to/burnbox). It never installs
# anything and never escalates: run `burnbox setup --yes` first if doctor says
# Tart / Softnet / the base image are missing.
#
# Exit status: 0 all checks passed, 1 a check failed, 2 cannot run here.
set -eu

QUICK=0
for arg in "$@"; do
    case "$arg" in
        --quick) QUICK=1 ;;
        -h|--help) sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown flag '$arg' (try: sh scripts/smoke-macos.sh --help)" >&2; exit 2 ;;
    esac
done

BURNBOX="${BURNBOX:-}"
if [ -z "$BURNBOX" ]; then
    if command -v burnbox >/dev/null 2>&1; then
        BURNBOX="$(command -v burnbox)"
    elif [ -x target/release/burnbox ]; then
        BURNBOX="target/release/burnbox"
    elif [ -x target/debug/burnbox ]; then
        BURNBOX="target/debug/burnbox"
    else
        echo "error: no burnbox binary found — install it, or set BURNBOX=/path/to/burnbox" >&2
        exit 2
    fi
fi

if [ "$(uname -s 2>/dev/null || echo unknown)" != "Darwin" ]; then
    echo "error: this smoke test exercises the macOS Tart backend — run it on an Apple Silicon Mac" >&2
    exit 2
fi
if [ "$(uname -m 2>/dev/null || echo unknown)" != "arm64" ]; then
    echo "error: Tier 2 needs Apple Silicon (arm64) — this host is $(uname -m)" >&2
    exit 2
fi
for tool in tart softnet; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: '$tool' is not on PATH — run: burnbox setup --yes" >&2
        exit 2
    fi
done

# Isolated state: never touch the real ~/.burnbox, and never leave a pool VM
# behind if the script is interrupted.
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." 2>/dev/null && pwd || true)"
TARGET="."
if [ -n "$ROOT" ] && [ -f "$ROOT/examples/hello-web/index.html" ]; then
    TARGET="$ROOT/examples/hello-web"
fi

SMOKE_HOME="$(mktemp -d "${TMPDIR:-/tmp}/burnbox-smoke.XXXXXX")"
export BURNBOX_HOME="$SMOKE_HOME"
export NO_COLOR=1
cleanup() {
    "$BURNBOX" warm --stop >/dev/null 2>&1 || true
    "$BURNBOX" burn --all >/dev/null 2>&1 || true
    rm -rf "$SMOKE_HOME"
}
trap cleanup EXIT INT TERM

PASS=0
FAIL=0
check() {
    # check <name> <command...>  — runs the command, records pass/fail
    name="$1"
    shift
    if "$@" >"$SMOKE_HOME/out.txt" 2>&1; then
        printf 'PASS  %s\n' "$name"
        PASS=$((PASS + 1))
    else
        printf 'FAIL  %s\n' "$name"
        sed 's/^/      /' "$SMOKE_HOME/out.txt" | tail -n 20
        FAIL=$((FAIL + 1))
    fi
}
expect_in() {
    # expect_in <name> <needle> <command...> — the command must succeed and
    # its combined output must contain <needle>
    name="$1"
    needle="$2"
    shift 2
    if "$@" >"$SMOKE_HOME/out.txt" 2>&1 && grep -qF "$needle" "$SMOKE_HOME/out.txt"; then
        printf 'PASS  %s\n' "$name"
        PASS=$((PASS + 1))
    else
        printf 'FAIL  %s (expected output containing: %s)\n' "$name" "$needle"
        sed 's/^/      /' "$SMOKE_HOME/out.txt" | tail -n 20
        FAIL=$((FAIL + 1))
    fi
}

echo "burnbox smoke test (real macOS + Tart)"
echo "  binary: $BURNBOX"
echo "  home:   $SMOKE_HOME"
echo

# 1. doctor sees the Tier 2 pieces (the backend line is compile-time gated on
# macOS, so on a real Mac it prints a check mark; Tools lists tart and softnet)
expect_in "doctor: tier linux backend is ready" "✓ tier linux (tart + Linux VM)" "$BURNBOX" doctor
expect_in "doctor: tart found" "tart           found" "$BURNBOX" doctor
if "$BURNBOX" doctor >"$SMOKE_HOME/doctor.txt" 2>&1 \
    && grep -q "softnet        found" "$SMOKE_HOME/doctor.txt" \
    && ! grep -q "softnet        found, but cannot get root" "$SMOKE_HOME/doctor.txt"; then
    printf 'PASS  doctor: softnet found and root-ready\n'
    PASS=$((PASS + 1))
else
    printf 'FAIL  doctor: softnet is missing or cannot get root (run: burnbox setup --yes)\n'
    sed 's/^/      /' "$SMOKE_HOME/doctor.txt" | grep -A2 softnet | tail -n 6
    FAIL=$((FAIL + 1))
fi

# 2. warm pool: pre-boot one clean clone
if [ "$QUICK" = "1" ]; then
    echo "SKIP  warm pool boot (--quick)"
else
    expect_in "warm boots one clean Linux clone" "warm sandbox ready" "$BURNBOX" warm --count 1
    # 3. ls shows the pool, and ls --json is a single parseable object
    expect_in "ls lists the pooled warm VM" "burnbox-warm-" "$BURNBOX" ls
    if "$BURNBOX" ls --json >"$SMOKE_HOME/ls.json" 2>"$SMOKE_HOME/ls.err"; then
        JSON_OK=1
        if command -v python3 >/dev/null 2>&1; then
            python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert "warm_pool" in d and "sandboxes" in d' \
                "$SMOKE_HOME/ls.json" 2>>"$SMOKE_HOME/ls.err" || JSON_OK=0
        else
            # No python3 on PATH: at least require one line that looks like the
            # documented object shape.
            grep -q '^{"backups_bytes":' "$SMOKE_HOME/ls.json" || JSON_OK=0
            grep -q '"warm_pool":' "$SMOKE_HOME/ls.json" || JSON_OK=0
            grep -q '"sandboxes":' "$SMOKE_HOME/ls.json" || JSON_OK=0
        fi
        if [ "$JSON_OK" = "1" ]; then
            printf 'PASS  ls --json parses as one object with warm_pool + sandboxes\n'
            PASS=$((PASS + 1))
        else
            printf 'FAIL  ls --json did not parse\n'
            sed 's/^/      /' "$SMOKE_HOME/ls.err" | tail -n 10
            FAIL=$((FAIL + 1))
        fi
    else
        printf 'FAIL  ls --json did not run\n'
        sed 's/^/      /' "$SMOKE_HOME/ls.err" | tail -n 10
        FAIL=$((FAIL + 1))
    fi

    # 4. run claims the warm VM and burns it on exit
    if "$BURNBOX" run "$TARGET" --exec "echo warm-ok" --timings >"$SMOKE_HOME/run.txt" 2>&1 \
        && grep -qF "[fast] claimed warm VM" "$SMOKE_HOME/run.txt" \
        && grep -qF "path         warm" "$SMOKE_HOME/run.txt"; then
        printf 'PASS  run claimed the warm VM ([fast] + path warm)\n'
        PASS=$((PASS + 1))
    else
        printf 'FAIL  run did not take the warm path\n'
        sed 's/^/      /' "$SMOKE_HOME/run.txt" | tail -n 25
        FAIL=$((FAIL + 1))
    fi

    # 5. nothing leaked: pool empty after claim + burn
    if [ -z "$(ls "$SMOKE_HOME/state/warm" 2>/dev/null | grep -E '\.json$|\.claimed\.' || true)" ]; then
        printf 'PASS  pool is empty after claim + burn (no manifests or claim markers)\n'
        PASS=$((PASS + 1))
    else
        printf 'FAIL  warm state leaked after claim + burn:\n'
        ls -la "$SMOKE_HOME/state/warm" | sed 's/^/      /'
        FAIL=$((FAIL + 1))
    fi

    # 6. bench measures the cold path
    expect_in "bench reports the cold path" "cold (linux)" "$BURNBOX" bench --tier linux

    # 7. a kept Tier 2 run exports its guest workspace into `pulled/`; `diff`
    #    and `pull` must read it (they used to require the Tier 1/mock mirror,
    #    which no Tart run ever stages — real-VM-only bug).
    KEPT_ID=""
    if "$BURNBOX" run "$TARGET" --exec "printf 'kept-change\n' > kept-check.txt" --keep \
        >"$SMOKE_HOME/keep.txt" 2>&1; then
        KEPT_ID="$(sed -n 's/.*resume with: burnbox ports \([^ ]*\).*/\1/p' "$SMOKE_HOME/keep.txt" | head -n 1)"
    fi
    if [ -n "$KEPT_ID" ] \
        && "$BURNBOX" diff "$KEPT_ID" >"$SMOKE_HOME/diff.txt" 2>&1 \
        && grep -qF "kept-check.txt" "$SMOKE_HOME/diff.txt" \
        && "$BURNBOX" pull "$KEPT_ID" --dry-run >"$SMOKE_HOME/pull.txt" 2>&1 \
        && grep -qF "kept-check.txt" "$SMOKE_HOME/pull.txt"; then
        printf 'PASS  kept VM run: diff + pull see the guest export\n'
        PASS=$((PASS + 1))
    else
        printf 'FAIL  kept VM run: diff/pull did not see the guest export\n'
        sed 's/^/      /' "$SMOKE_HOME/keep.txt" | tail -n 8
        if [ -f "$SMOKE_HOME/diff.txt" ]; then sed 's/^/      /' "$SMOKE_HOME/diff.txt" | tail -n 8; fi
        if [ -f "$SMOKE_HOME/pull.txt" ]; then sed 's/^/      /' "$SMOKE_HOME/pull.txt" | tail -n 8; fi
        FAIL=$((FAIL + 1))
    fi
    if [ -n "$KEPT_ID" ]; then
        "$BURNBOX" burn "$KEPT_ID" >/dev/null 2>&1 || true
    fi

    # 8. interactive run: ONE streaming `tart exec` discovers the guest
    #    listener, the host bridge relays bytes. curl proves the body arrives.
    INTER_LOG="$SMOKE_HOME/interactive.txt"
    INTER_WAIT="${SMOKE_INTERACTIVE_WAIT:-120}"
    "$BURNBOX" run "$TARGET" --cmd "python3 -m http.server 8000" >"$INTER_LOG" 2>&1 &
    INTER_PID=$!
    URL=""
    WAITED=0
    while [ "$WAITED" -lt "$INTER_WAIT" ]; do
        URL="$(sed -n 's/.*\[proxy\] listening → \(http[^ ]*\).*/\1/p' "$INTER_LOG" | head -n 1)"
        if [ -n "$URL" ]; then break; fi
        if ! kill -0 "$INTER_PID" 2>/dev/null; then break; fi
        sleep 1
        WAITED=$((WAITED + 1))
    done
    BODY=""
    if [ -n "$URL" ]; then
        BODY="$(curl -fsS --max-time 10 "$URL/" 2>/dev/null || true)"
    fi
    kill -INT "$INTER_PID" 2>/dev/null || true
    wait "$INTER_PID" 2>/dev/null || true
    if [ -n "$URL" ] && printf '%s' "$BODY" | grep -qF "Hello from inside a Burnbox sandbox"; then
        printf 'PASS  interactive run forwarded %s and the page body arrived\n' "$URL"
        PASS=$((PASS + 1))
    else
        printf 'FAIL  interactive port forward (url=%s)\n' "${URL:-none}"
        sed 's/^/      /' "$INTER_LOG" | tail -n 20
        FAIL=$((FAIL + 1))
    fi
fi

# 9. a cold run still works end to end (tiny target, never the whole repo)
if "$BURNBOX" run "$TARGET" --exec "echo cold-ok" >"$SMOKE_HOME/cold.txt" 2>&1 \
    && grep -qF "cold-ok" "$SMOKE_HOME/cold.txt"; then
    printf 'PASS  cold run completes an exec\n'
    PASS=$((PASS + 1))
else
    printf 'FAIL  cold run did not complete\n'
    sed 's/^/      /' "$SMOKE_HOME/cold.txt" | tail -n 25
    FAIL=$((FAIL + 1))
fi

echo
echo "passed: $PASS   failed: $FAIL"
[ "$FAIL" -eq 0 ]
