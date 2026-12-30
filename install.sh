#!/bin/sh
# Burnbox one-command installer.
#
#   curl -fsSL https://raw.githubusercontent.com/rijan-poudel/Burnbox/main/install.sh | sh
#
# Builds `burnbox` from source with Cargo (std-only, no external crates, no CGO,
# no sudo) and installs the binary into the first writable dir on PATH.
# Honest by design: it never runs sudo and never silently installs packages —
# if Rust is missing it prints the exact command for you to run.
set -eu

REPO="${BURNBOX_REPO:-https://github.com/rijan-poudel/Burnbox}"
BIN_NAME="burnbox"
PREFIX="${BURNBOX_PREFIX:-$HOME/.local/bin}"
CARGO="${CARGO:-cargo}"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

need() {
    if ! command -v "$1" >/dev/null 2>&1; then
        fail "'$1' is required but not found on PATH"
    fi
}

say "Burnbox installer"
say "  repo:   $REPO"
say "  prefix: $PREFIX"

need cargo
need git

TMPDIR_BUILD="$(mktemp -d 2>/dev/null || mktemp -d -t burnbox)"
cleanup() { rm -rf "$TMPDIR_BUILD"; }
trap cleanup EXIT INT TERM

say "→ cloning $REPO"
if ! git clone --depth 1 "$REPO" "$TMPDIR_BUILD/Burnbox" >/dev/null 2>&1; then
    fail "git clone failed (check network access to $REPO)"
fi

say "→ building release binary (std-only, offline)"
(
    cd "$TMPDIR_BUILD/Burnbox"
    # Build only the CLI package (its workspace siblings are path dependencies,
    # so burnbox-core/safety/net/backend are built automatically).
    "$CARGO" build --release -p burnbox-cli --bin "$BIN_NAME"
)

SRC="$TMPDIR_BUILD/Burnbox/target/release/$BIN_NAME"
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
say ""
say "Try it:"
say "  $BIN_NAME --version"
say "  $BIN_NAME --help"
