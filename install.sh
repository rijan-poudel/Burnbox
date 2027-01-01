#!/bin/sh
# Burnbox one-command installer.
#
#   curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | sh
#
# Installs a prebuilt `burnbox` binary (no Rust toolchain required), verifying
# the release archive's SHA-256. From inside a checkout, `sh install.sh` works
# too and falls back to `cargo build --release` when no prebuilt download is
# possible. Run `sh install.sh --help` for flags and environment variables.
set -eu

REPO="${BURNBOX_REPO:-https://github.com/rijan-poudel/Burnbox}"
REPO="${REPO%/}"
REPO="${REPO%.git}"
BIN_NAME="burnbox"
CARGO="${CARGO:-cargo}"
RELEASE_VERSION="${BURNBOX_VERSION:-latest}"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'EOF'
Burnbox one-command installer.

Installs a prebuilt burnbox binary — no Rust toolchain required:

  curl -fsSL https://github.com/rijan-poudel/Burnbox/releases/latest/download/install.sh | sh

From inside a checkout of this repository (works for private repos too):

  sh install.sh

The installer downloads the release archive for this platform, verifies its
SHA-256 against the release's SHA256SUMS, and installs the binary to
~/.local/bin/burnbox (or /usr/local/bin when that is writable). It never runs
sudo and never installs packages.

If the download is impossible — unsupported platform, offline, or the
repository is private / has no release yet — and you are inside a checkout,
it falls back to building from source with Cargo automatically.

  sh install.sh --from-source   build from the local checkout (or clone)
  sh install.sh --binary        require the prebuilt download (no fallback)
  sh install.sh --setup         install, then run `burnbox setup --yes`
  sh install.sh --help          this text

`--setup` / `burnbox setup --yes` is the one explicit command that may run
Homebrew, sudo (Softnet's SUID bit) and `tart clone`: it prepares the host for
the Tier 2/3 Linux microVM (Tart + Softnet + base image).

Environment:
  BURNBOX_PREFIX    install directory (default: ~/.local/bin, else /usr/local/bin)
  BURNBOX_VERSION   pin a release, e.g. 0.1.0 or v0.1.0 (default: latest)
  BURNBOX_REPO      source repo for releases/clones (default: rijan-poudel/Burnbox)
  CARGO             cargo binary used for source builds (default: cargo)
EOF
}

# ---------------------------------------------------------------- arguments
MODE=auto
SETUP=0
for arg in "$@"; do
    case "$arg" in
        --setup) SETUP=1 ;;
        --from-source|--source) MODE=source ;;
        --binary|--prebuilt) MODE=binary ;;
        -h|--help) usage; exit 0 ;;
        *) fail "unknown argument '$arg' (try: sh install.sh --help)" ;;
    esac
done

# -------------------------------------------------------------------- prefix
if [ -n "${BURNBOX_PREFIX:-}" ]; then
    PREFIX="$BURNBOX_PREFIX"
    mkdir -p "$PREFIX" 2>/dev/null || fail "cannot create $PREFIX; set BURNBOX_PREFIX=<writable-dir>"
    [ -w "$PREFIX" ] || fail "cannot write to $PREFIX; set BURNBOX_PREFIX=<writable-dir>"
elif [ -n "${HOME:-}" ] && mkdir -p "$HOME/.local/bin" 2>/dev/null && [ -w "$HOME/.local/bin" ]; then
    PREFIX="$HOME/.local/bin"
elif [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
    PREFIX=/usr/local/bin
else
    fail "no writable install directory: create ~/.local/bin or set BURNBOX_PREFIX=<writable-dir>"
fi

# --------------------------------------------------------- scratch + cleanup
TMP=""
cleanup() { [ -n "$TMP" ] && rm -rf "$TMP"; }
trap cleanup EXIT INT TERM
ensure_tmp() {
    if [ -z "$TMP" ]; then
        TMP="$(mktemp -d 2>/dev/null || mktemp -d -t burnbox)" || fail "cannot create a temporary directory"
    fi
}

# ------------------------------------------------------ local checkout check
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)"
IN_CHECKOUT=0
if [ -n "$HERE" ] && [ -f "$HERE/Cargo.toml" ] && [ -d "$HERE/crates/burnbox-cli" ]; then
    IN_CHECKOUT=1
fi

# ------------------------------------------------------------ platform match
PLATFORM=""
TARGET=""
UNSUPPORTED=""
detect_platform() {
    os="$(uname -s 2>/dev/null || echo unknown)"
    arch="$(uname -m 2>/dev/null || echo unknown)"
    if [ "$os" = "Darwin" ] && [ "$arch" = "x86_64" ]; then
        # A Rosetta shell reports x86_64 on an Apple Silicon Mac.
        if [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
            arch=arm64
        fi
    fi
    case "$os" in
        Darwin)
            case "$arch" in
                arm64|aarch64) PLATFORM="darwin-arm64"; TARGET="aarch64-apple-darwin" ;;
                *) UNSUPPORTED="macOS $arch (prebuilt builds are Apple Silicon arm64 only; Intel Mac: sh install.sh --from-source)" ;;
            esac ;;
        Linux)
            case "$arch" in
                x86_64|amd64) PLATFORM="linux-x86_64"; TARGET="x86_64-unknown-linux-gnu" ;;
                aarch64|arm64) PLATFORM="linux-arm64"; TARGET="aarch64-unknown-linux-gnu" ;;
                *) UNSUPPORTED="Linux $arch (prebuilt builds are x86_64 and arm64; other arches: sh install.sh --from-source)" ;;
            esac ;;
        *)
            UNSUPPORTED="$os $arch (prebuilt builds exist for macOS arm64, Linux x86_64 and Linux arm64 only)" ;;
    esac
}

# --------------------------------------------------------------- primitives
# download URL DEST — returns non-zero (never exits) when the download fails.
download() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --max-time 300 --retry 2 --retry-delay 1 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 20 -t 2 -O "$2" "$1"
    else
        return 127
    fi
}

# sha256_digest FILE — prints the hex digest, non-zero when no tool exists.
sha256_digest() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -r "$1" 2>/dev/null | awk '{print $1}'
    else
        return 1
    fi
}

# expected_sha256 SUMSFILE ASSET — prints the digest recorded for ASSET.
expected_sha256() {
    awk -v want="$2" '{ n=$2; sub(/^\*/, "", n) } n == want { print $1; exit }' "$1"
}

install_binary() { # SRC
    cp "$1" "$PREFIX/$BIN_NAME.tmp.$$" || fail "cannot copy into $PREFIX"
    chmod 755 "$PREFIX/$BIN_NAME.tmp.$$"
    mv -f "$PREFIX/$BIN_NAME.tmp.$$" "$PREFIX/$BIN_NAME" || fail "cannot replace $PREFIX/$BIN_NAME"
}

version_of() {
    "$1" --version 2>/dev/null || printf 'unknown version'
}

# --------------------------------------------------------------- prebuilt
try_prebuilt() {
    detect_platform
    if [ -z "$PLATFORM" ]; then
        say "  no prebuilt binary: $UNSUPPORTED"
        return 20
    fi
    if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
        say "  no downloader: neither curl nor wget is on PATH"
        return 21
    fi

    case "$RELEASE_VERSION" in
        latest) REL_BASE="$REPO/releases/latest/download"; REL_LABEL="latest release" ;;
        v*)     REL_BASE="$REPO/releases/download/$RELEASE_VERSION"; REL_LABEL="$RELEASE_VERSION" ;;
        *)      REL_BASE="$REPO/releases/download/v$RELEASE_VERSION"; REL_LABEL="v$RELEASE_VERSION" ;;
    esac
    ASSET="burnbox-$PLATFORM.tar.gz"

    say "  platform: $PLATFORM ($TARGET)"
    say "  download: $REL_BASE/$ASSET  [$REL_LABEL]"
    ensure_tmp
    if ! download "$REL_BASE/$ASSET" "$TMP/$ASSET"; then
        say "  download failed (no network, private repo, or no release published yet)"
        return 22
    fi
    if ! download "$REL_BASE/SHA256SUMS" "$TMP/SHA256SUMS"; then
        say "  download of SHA256SUMS failed; refusing to install an unverified binary"
        return 23
    fi

    EXPECTED="$(expected_sha256 "$TMP/SHA256SUMS" "$ASSET")"
    [ -n "$EXPECTED" ] || fail "SHA256SUMS has no entry for $ASSET — refusing to install"
    if ! ACTUAL="$(sha256_digest "$TMP/$ASSET")" || [ -z "$ACTUAL" ]; then
        fail "no SHA-256 tool on PATH (looked for sha256sum, shasum, openssl) — refusing to install an unverified binary"
    fi
    EXPECTED_LC="$(printf '%s' "$EXPECTED" | tr 'A-F' 'a-f')"
    ACTUAL_LC="$(printf '%s' "$ACTUAL" | tr 'A-F' 'a-f')"
    if [ "$EXPECTED_LC" != "$ACTUAL_LC" ]; then
        fail "SHA-256 mismatch for $ASSET: expected $EXPECTED_LC, got $ACTUAL_LC — refusing to install (re-download or use --from-source)"
    fi
    say "  checksum: ok ($ASSET)"

    mkdir -p "$TMP/x"
    tar -xzf "$TMP/$ASSET" -C "$TMP/x" || fail "cannot extract $TMP/$ASSET"
    BIN_SRC="$TMP/x/burnbox-$PLATFORM/$BIN_NAME"
    if [ ! -f "$BIN_SRC" ]; then
        BIN_SRC="$(find "$TMP/x" -type f -name "$BIN_NAME" 2>/dev/null | head -n 1 || true)"
    fi
    [ -n "$BIN_SRC" ] && [ -f "$BIN_SRC" ] || fail "release archive $ASSET does not contain a $BIN_NAME binary"
    chmod 755 "$BIN_SRC"
    if ! "$BIN_SRC" --version >/dev/null 2>&1; then
        say "  downloaded binary does not run on this machine ($("$BIN_SRC" --version 2>&1 | head -n 1 || true))"
        return 24
    fi
    install_binary "$BIN_SRC"
    say "✓ installed $PREFIX/$BIN_NAME ($(version_of "$PREFIX/$BIN_NAME"))"
    return 0
}

# ------------------------------------------------------------ source build
need_cargo() {
    if ! command -v "$CARGO" >/dev/null 2>&1; then
        fail "'$CARGO' not found. Install Rust 1.88+ first:  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    fi
}

build_from_source() {
    need_cargo
    if [ "$IN_CHECKOUT" = "1" ]; then
        SRC_DIR="$HERE"
        say "  source: local checkout $SRC_DIR"
        say "→ building release binary from source (std-only, offline)"
    else
        command -v git >/dev/null 2>&1 || fail "'git' is required to clone $REPO; install git or run from a checkout"
        ensure_tmp
        say "  source: clone of $REPO"
        say "→ cloning $REPO"
        if ! git clone --depth 1 "$REPO" "$TMP/Burnbox" >/dev/null 2>&1; then
            fail "git clone failed (is the repo public, or is your git auth set up? try: gh repo clone rijan-poudel/Burnbox)"
        fi
        SRC_DIR="$TMP/Burnbox"
        say "→ building release binary from source (std-only, offline)"
    fi
    ( cd "$SRC_DIR" && "$CARGO" build --release -p burnbox-cli --bin "$BIN_NAME" ) || fail "cargo build failed"
    BIN_SRC="$SRC_DIR/target/release/$BIN_NAME"
    [ -x "$BIN_SRC" ] || fail "build did not produce $BIN_SRC"
    install_binary "$BIN_SRC"
    say "✓ installed $PREFIX/$BIN_NAME ($(version_of "$PREFIX/$BIN_NAME"))"
}

# ------------------------------------------------------------------- drive
say "Burnbox installer"
say "  prefix:   $PREFIX"

case "$MODE" in
    binary)
        try_prebuilt || fail "prebuilt download failed; re-run with --from-source to build with Cargo"
        ;;
    source)
        build_from_source
        ;;
    auto)
        if try_prebuilt; then
            :
        else
            if [ "$IN_CHECKOUT" = "1" ]; then
                say "  falling back to a source build from the local checkout"
                build_from_source
            else
                say ""
                say "The prebuilt download did not work. Build from source instead:"
                say "  git clone $REPO && cd Burnbox && sh install.sh --from-source"
                exit 1
            fi
        fi
        ;;
esac

# ------------------------------------------------------------- PATH note
case ":${PATH:-}:" in
    *":$PREFIX:"*) ;;
    *)
        say "  note: $PREFIX is not on your PATH yet. Add it with:"
        say "        export PATH=\"$PREFIX:\$PATH\""
        ;;
esac
OTHER="$(command -v "$BIN_NAME" 2>/dev/null || true)"
if [ -n "$OTHER" ] && [ "$OTHER" != "$PREFIX/$BIN_NAME" ]; then
    say "  note: another $BIN_NAME earlier on your PATH: $OTHER"
    say "        ($(version_of "$OTHER"))"
    say "        your shell will run THAT one until $PREFIX is ahead of it on PATH:"
    say "        export PATH=\"$PREFIX:\$PATH\" && hash -r"
    say "        or remove the other copy: rm \"$OTHER\""
fi

# ------------------------------------------------------------------ --setup
if [ "$SETUP" = "1" ]; then
    say ""
    say "→ preparing the host for Tier 2/3 (burnbox setup --yes)"
    # The freshly installed binary is authoritative; run it directly so the
    # user does not need $PREFIX on PATH yet. A non-zero exit from setup must
    # not abort the installer — the binary is already installed.
    "$PREFIX/$BIN_NAME" setup --yes || say "  (setup reported problems — re-run 'burnbox setup' for details)"
fi

say ""
say "Try it:"
say "  $BIN_NAME --version"
say "  $BIN_NAME setup --yes"
say "  $BIN_NAME --help"
