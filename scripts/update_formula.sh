#!/bin/sh
# Point the Homebrew formula at a published release.
#
# Usage:
#   sh scripts/update_formula.sh 0.1.0                 # read SHA256SUMS from the GitHub Release
#   sh scripts/update_formula.sh 0.1.0 --local         # checksum a locally built tarball instead
#
# With no flags the script downloads
#   https://github.com/rijan-poudel/Burnbox/releases/download/v<version>/SHA256SUMS
# picks the digest recorded for burnbox-darwin-arm64.tar.gz, and writes both
# that digest and the version into packaging/homebrew/burnbox.rb. Run it after
# the release workflow has published the assets (the workflow writes the same
# SHA256SUMS file install.sh verifies against).
#
# --local builds burnbox-darwin-arm64.tar.gz from this checkout exactly the way
# .github/workflows/release.yml does (cargo build --release --target
# aarch64-apple-darwin + the same tar layout) and checksums that — useful for
# dry-running the formula before the release exists. It needs macOS + Rust.
#
# BURNBOX_RELEASE_BASE overrides the download base (a mirror hosting
# v<version>/SHA256SUMS); the default is the GitHub Releases download URL.
#
# After it runs:
#   cp packaging/homebrew/burnbox.rb ../homebrew-tap/Formula/burnbox.rb
#   cd ../homebrew-tap && git commit -am "burnbox <version>" && git push
set -eu

REPO="rijan-poudel/Burnbox"
FORMULA="packaging/homebrew/burnbox.rb"
PLATFORM_ASSET="burnbox-darwin-arm64.tar.gz"
MACOS_TARGET="aarch64-apple-darwin"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

VERSION=""
FROM_LOCAL=0
for arg in "$@"; do
    case "$arg" in
        --local) FROM_LOCAL=1 ;;
        -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) fail "unknown flag '$arg' (try: sh scripts/update_formula.sh --help)" ;;
        *) VERSION="${arg#v}" ;;
    esac
done

case "$VERSION" in
    "") fail "usage: sh scripts/update_formula.sh <version> [--local]" ;;
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) fail "expected a version like 0.1.0 (got '$VERSION')" ;;
esac

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$ROOT"
[ -f "$FORMULA" ] || fail "$ROOT/$FORMULA not found"

TMP="$(mktemp -d 2>/dev/null || mktemp -d -t burnbox-formula)"
trap 'rm -rf "$TMP"' EXIT INT TERM

if [ "$FROM_LOCAL" = "1" ]; then
    [ "$(uname -s 2>/dev/null || echo unknown)" = "Darwin" ] || fail "--local builds a macOS arm64 payload: run it on an Apple Silicon Mac, or drop --local to read the published SHA256SUMS"
    [ "$(uname -m 2>/dev/null || echo unknown)" = "arm64" ] || fail "--local needs Apple Silicon (aarch64-apple-darwin)"
    CARGO="${CARGO:-cargo}"
    command -v "$CARGO" >/dev/null 2>&1 || fail "'$CARGO' not found: install Rust 1.88+ first"
    say "→ $CARGO build --release --target $MACOS_TARGET"
    "$CARGO" build --release -p burnbox-cli --bin burnbox --target "$MACOS_TARGET"
    BIN="target/$MACOS_TARGET/release/burnbox"
    [ -x "$BIN" ] || fail "no binary at $BIN"
    TOP="burnbox-darwin-arm64"
    mkdir -p "$TMP/stage/$TOP/examples/hello-web"
    cp "$BIN" "$TMP/stage/$TOP/burnbox"
    chmod 755 "$TMP/stage/$TOP/burnbox"
    cp LICENSE README.md "$TMP/stage/$TOP/"
    cp examples/hello-web/index.html "$TMP/stage/$TOP/examples/hello-web/"
    tar -czf "$TMP/$PLATFORM_ASSET" -C "$TMP/stage" "$TOP"
    if command -v sha256sum >/dev/null 2>&1; then
        SHA="$(sha256sum "$TMP/$PLATFORM_ASSET" | awk '{print $1}')"
    else
        SHA="$(shasum -a 256 "$TMP/$PLATFORM_ASSET" | awk '{print $1}')"
    fi
    say "  checksummed the local build of $PLATFORM_ASSET"
else
    BASE="${BURNBOX_RELEASE_BASE:-https://github.com/$REPO/releases/download}"
    URL="$BASE/v$VERSION/SHA256SUMS"
    say "→ downloading $URL"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --max-time 120 -o "$TMP/SHA256SUMS" "$URL" || fail "download failed: $URL (has v$VERSION been released? try --local to checksum a local build)"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$TMP/SHA256SUMS" "$URL" || fail "download failed: $URL (has v$VERSION been released? try --local to checksum a local build)"
    else
        fail "neither curl nor wget is on PATH"
    fi
    SHA="$(awk -v want="$PLATFORM_ASSET" '{ n=$2; sub(/^\*/, "", n) } n == want { print $1; exit }' "$TMP/SHA256SUMS")"
    [ -n "$SHA" ] || fail "SHA256SUMS for v$VERSION has no entry for $PLATFORM_ASSET"
fi

case "$SHA" in
    *[!0-9a-f]*) fail "not a lowercase hex sha256: $SHA" ;;
esac
[ "${#SHA}" -eq 64 ] || fail "sha256 must be 64 hex chars (got ${#SHA}): $SHA"

say "  version: $VERSION"
say "  sha256:  $SHA"

# Rewrite the two literals the formula pins (works from any working directory,
# and keeps every other line byte-identical).
awk -v version="$VERSION" -v sha="$SHA" '
    /^[[:space:]]*version "/ { sub(/version "[^"]*"/, "version \"" version "\""); }
    /^[[:space:]]*sha256 "/ { sub(/sha256 "[^"]*"/, "sha256 \"" sha "\""); }
    { print }
' "$FORMULA" > "$TMP/burnbox.rb"
cp "$TMP/burnbox.rb" "$FORMULA"

grep -n 'version "' "$FORMULA" | head -n 2
grep -n 'sha256 "' "$FORMULA" | head -n 2
say "✓ updated $FORMULA for burnbox $VERSION"

say ""
say "Next steps:"
say "  1. Put the formula in the tap repository (create it once):"
say "       mkdir -p ../homebrew-tap/Formula"
say "       cp $FORMULA ../homebrew-tap/Formula/burnbox.rb"
say "       cd ../homebrew-tap && git init && git add -A && git commit -m 'burnbox $VERSION'"
say "       gh repo create rijan-poudel/homebrew-tap --public --source=. --push"
say "  2. Users then run:"
say "       brew install rijan-poudel/tap/burnbox"
