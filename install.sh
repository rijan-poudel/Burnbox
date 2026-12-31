#!/bin/sh
# Burnbox one-command installer.
#
# From a clone (works for private repos too):
#   sh install.sh
#
# Or from anywhere (once the repository is public):
#   curl -fsSL https://raw.githubusercontent.com/rijan-poudel/Burnbox/main/install.sh | sh
#
# Add --setup to also prepare the host for Tier 2/3 in the same command
# (installs Tart + Softnet via Homebrew, sets Softnet's SUID bit with sudo,
# clones the base image):
#   sh install.sh --setup
#
# Builds `burnbox` from source with Cargo (std-only, no external crates, no CGO).
# The installer itself never runs sudo and never silently installs packages —
# if Rust is missing it prints the exact command for you to run. Only the
# explicit `--setup` flag (or `burnbox setup --yes`) runs brew/sudo.
set -eu

REPO="${BURNBOX_REPO:-https://github.com/rijan-poudel/Burnbox}"
BIN_NAME="burnbox"
PREFIX="${BURNBOX_PREFIX:-$HOME/.local/bin}"
CARGO="${CARGO:-cargo}"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

need() {
    if ! command -v "$1" >/dev/null 2>&1; then
        if [ "$1" = "cargo" ]; then
            fail "'cargo' not found. Install Rust 1.88+ first:  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
        fi
        fail "'$1' is required but not found on PATH"
    fi
}

# Resolve this script's directory so a local clone can be built in place.
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)"

say "Burnbox installer"
say "  prefix: $PREFIX"

need cargo

TMPDIR_BUILD=""
cleanup() { [ -n "$TMPDIR_BUILD" ] && rm -rf "$TMPDIR_BUILD"; }
trap cleanup EXIT INT TERM

if [ -n "$HERE" ] && [ -f "$HERE/Cargo.toml" ] && [ -d "$HERE/crates/burnbox-cli" ]; then
    # Running from a checkout: build from it directly (no network needed).
    SRC_DIR="$HERE"
    say "  source: local checkout $SRC_DIR"
else
    need git
    say "  repo:   $REPO"
    say "→ cloning $REPO"
    TMPDIR_BUILD="$(mktemp -d 2>/dev/null || mktemp -d -t burnbox)"
    if ! git clone --depth 1 "$REPO" "$TMPDIR_BUILD/Burnbox" >/dev/null 2>&1; then
        fail "git clone failed (is the repo public or is your SSH/HTTPS auth set up? try: gh repo clone rijan-poudel/Burnbox)"
    fi
    SRC_DIR="$TMPDIR_BUILD/Burnbox"
fi

say "→ building release binary (std-only, offline)"
(
    cd "$SRC_DIR"
    "$CARGO" build --release -p burnbox-cli --bin "$BIN_NAME"
)

SRC="$SRC_DIR/target/release/$BIN_NAME"
[ -x "$SRC" ] || fail "build did not produce $SRC"

mkdir -p "$PREFIX"
if [ ! -w "$PREFIX" ]; then
    fail "cannot write to $PREFIX; re-run with BURNBOX_PREFIX=<writable-dir>"
fi
cp "$SRC" "$PREFIX/$BIN_NAME.tmp.$$"
chmod 755 "$PREFIX/$BIN_NAME.tmp.$$"
mv "$PREFIX/$BIN_NAME.tmp.$$" "$PREFIX/$BIN_NAME"

say "✓ installed $PREFIX/$BIN_NAME"
case ":$PATH:" in
    *":$PREFIX:"*) ;;
    *) say "  note: add $PREFIX to your PATH:  export PATH=\"$PREFIX:\$PATH\"" ;;
esac

SETUP=0
for arg in "$@"; do
    case "$arg" in
        --setup) SETUP=1 ;;
    esac
done
if [ "$SETUP" = "1" ]; then
    say ""
    say "→ preparing the host for Tier 2/3 (burnbox setup --yes)"
    # The freshly built binary is authoritative; run it directly so the user
    # does not need $PREFIX on PATH yet. A non-zero exit from setup must not
    # abort the installer — the binary is already installed.
    "$PREFIX/$BIN_NAME" setup --yes || say "  (setup reported problems — re-run 'burnbox setup' for details)"
fi

say ""
say "Try it:"
say "  $BIN_NAME --version"
say "  $BIN_NAME --help"
