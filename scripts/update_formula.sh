#!/bin/sh
# Point the Homebrew formula at a published release.
#
# Usage:
#   sh scripts/update_formula.sh 0.1.0                 # read SHA256SUMS from the GitHub Release
#   sh scripts/update_formula.sh 0.1.0 --tap           # ...and push the formula to the tap repo
#   sh scripts/update_formula.sh 0.1.0 --local         # checksum a locally built tarball instead
#
# With no flags the script downloads
#   https://github.com/rijan-poudel/Burnbox/releases/download/v<version>/SHA256SUMS
# picks the digest recorded for burnbox-darwin-arm64.tar.gz, and writes both
# that digest and the version into packaging/homebrew/burnbox.rb. Run it after
# the release workflow has published the assets (the workflow writes the same
# SHA256SUMS file install.sh verifies against). If that download is blocked,
# it falls back to the asset digest on the GitHub Releases API (api.github.com),
# which carries the same sha256.
#
# --tap pushes the updated packaging/homebrew/burnbox.rb to
# rijan-poudel/homebrew-tap as Formula/burnbox.rb, committing "burnbox <version>".
# It needs a `gh` login (or GH_TOKEN) that can write that repository.
# PUSH_FORMULA=1 does the same for the in-repo formula (a commit on main),
# which is what .github/workflows/release.yml runs after it publishes a
# release — see that workflow for the token it uses.
#
# --local builds burnbox-darwin-arm64.tar.gz from this checkout exactly the way
# .github/workflows/release.yml does (cargo build --release --target
# aarch64-apple-darwin + the same tar layout) and checksums that — useful for
# dry-running the formula before the release exists. It needs macOS + Rust.
#
# BURNBOX_RELEASE_BASE overrides the download base (a mirror hosting
# v<version>/SHA256SUMS); the default is the GitHub Releases download URL.
#
# After it runs (without --tap):
#   cp packaging/homebrew/burnbox.rb ../homebrew-tap/Formula/burnbox.rb
#   cd ../homebrew-tap && git commit -am "burnbox <version>" && git push
set -eu

REPO="rijan-poudel/Burnbox"
TAP_REPO="rijan-poudel/homebrew-tap"
TAP_PATH="Formula/burnbox.rb"
FORMULA="packaging/homebrew/burnbox.rb"
PLATFORM_ASSET="burnbox-darwin-arm64.tar.gz"
MACOS_TARGET="aarch64-apple-darwin"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

VERSION=""
FROM_LOCAL=0
PUSH_TAP=0
for arg in "$@"; do
    case "$arg" in
        --local) FROM_LOCAL=1 ;;
        --tap) PUSH_TAP=1 ;;
        -h|--help) sed -n '2,35p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) fail "unknown flag '$arg' (try: sh scripts/update_formula.sh --help)" ;;
        *) VERSION="${arg#v}" ;;
    esac
done

case "$VERSION" in
    "") fail "usage: sh scripts/update_formula.sh <version> [--local|--tap]" ;;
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
    GOT=0
    if command -v curl >/dev/null 2>&1; then
        if curl -fsSL --connect-timeout 15 --max-time 120 -o "$TMP/SHA256SUMS" "$URL" 2>/dev/null; then GOT=1; fi
    elif command -v wget >/dev/null 2>&1; then
        if wget -q -O "$TMP/SHA256SUMS" "$URL" 2>/dev/null; then GOT=1; fi
    else
        fail "neither curl nor wget is on PATH"
    fi
    SHA=""
    if [ "$GOT" = "1" ]; then
        SHA="$(awk -v want="$PLATFORM_ASSET" '{ n=$2; sub(/^\*/, "", n) } n == want { print $1; exit }' "$TMP/SHA256SUMS")"
    fi
    if [ -z "$SHA" ] && [ "${BURNBOX_RELEASE_BASE:-}" = "" ]; then
        # The asset download is redirected to release-assets.githubusercontent.com,
        # which some networks block. The Releases API carries the same digest the
        # release workflow wrote into SHA256SUMS, so ask api.github.com instead.
        say "  SHA256SUMS download unavailable; falling back to the GitHub Releases API digest"
        API="https://api.github.com/repos/$REPO/releases/tags/v$VERSION"
        BODY="$TMP/release.json"
        if command -v gh >/dev/null 2>&1; then
            # Authenticated when GH_TOKEN is set (CI), which also dodges the
            # 60-requests-per-hour unauthenticated rate limit.
            gh api "repos/$REPO/releases/tags/v$VERSION" > "$BODY" 2>/dev/null || true
        elif command -v curl >/dev/null 2>&1; then
            curl -fsSL --connect-timeout 15 --max-time 60 -o "$BODY" "$API" || true
        elif command -v wget >/dev/null 2>&1; then
            wget -q -O "$BODY" "$API" || true
        fi
        if [ -s "$BODY" ]; then
            # Pair each asset's "name" with the "digest" that follows it in the same
            # object: the JSON is multi-line (or re-encoded compact) depending on the
            # client, so flatten it and read the key/value stream.
            SHA="$(tr -d '\n\r ' < "$BODY" | grep -oE '"(name|digest)":"[^"]*"' \
                | awk -F'"' -v want="$PLATFORM_ASSET" '
                    $2 == "name"   { cur = $4 }
                    $2 == "digest" { if (cur == want) { sub(/^sha256:/, "", $4); print $4; exit } }
                  ')"
        fi
    fi
    [ -n "$SHA" ] || fail "could not determine the sha256 of $PLATFORM_ASSET for v$VERSION (has v$VERSION been released? try --local to checksum a local build)"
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

# Put a copy of the formula into a repository at a path, via the GitHub contents
# API. Needs a token (GH_TOKEN) with write access to that repository; the blob
# sha is read first so an existing file is updated rather than created, and an
# already-identical file is left alone (no empty commit).
put_formula() {
    repo="$1" path="$2" branch="$3" message="$4"
    say "→ pushing $FORMULA to $repo ($path@$branch)"
    NEW_B64="$(base64 < "$FORMULA" | tr -d '\n')"
    OLD_SHA="$(gh api "repos/$repo/contents/$path?ref=$branch" --jq .sha 2>/dev/null || true)"
    if [ -n "$OLD_SHA" ]; then
        OLD_B64="$(gh api "repos/$repo/contents/$path?ref=$branch" --jq .content 2>/dev/null | tr -d '\n' || true)"
        if [ "$OLD_B64" = "$NEW_B64" ]; then
            say "  $repo/$path is already up to date"
            return 0
        fi
    fi
    BODY_JSON="$TMP/put.json"
    {
        printf '{"message":"%s","content":"%s"' "$message" "$NEW_B64"
        if [ -n "$OLD_SHA" ]; then printf ',"sha":"%s"' "$OLD_SHA"; fi
        printf ',"branch":"%s"}' "$branch"
    } > "$BODY_JSON"
    if gh api "repos/$repo/contents/$path" -X PUT --input "$BODY_JSON" >/dev/null 2>"$TMP/tap.err"; then
        say "✓ pushed burnbox $VERSION to $repo ($path)"
    else
        cat "$TMP/tap.err" >&2 || true
        fail "could not write $repo — GH_TOKEN needs write access to that repository"
    fi
}

if [ "$PUSH_TAP" = "1" ]; then
    command -v gh >/dev/null 2>&1 || fail "--tap needs gh on PATH (https://cli.github.com)"
    put_formula "$TAP_REPO" "$TAP_PATH" main "burnbox $VERSION"
elif [ "${PUSH_FORMULA:-0}" = "1" ]; then
    # Used by .github/workflows/release.yml: keep the in-repo formula pinned to
    # the release that was just published, so `main` never carries the
    # all-zeros placeholder once a release is out.
    command -v gh >/dev/null 2>&1 || fail "PUSH_FORMULA=1 needs gh on PATH (https://cli.github.com)"
    FORMULA_REPO="${FORMULA_REPO:-$REPO}"
    FORMULA_BRANCH="${FORMULA_BRANCH:-main}"
    put_formula "$FORMULA_REPO" "$FORMULA" "$FORMULA_BRANCH" "release: pin the Homebrew formula to the v$VERSION tarball"
else
    say ""
    say "Next steps:"
    say "  1. Put the formula in the tap repository (create it once):"
    say "       mkdir -p ../homebrew-tap/Formula"
    say "       cp $FORMULA ../homebrew-tap/Formula/burnbox.rb"
    say "       cd ../homebrew-tap && git init && git add -A && git commit -m 'burnbox $VERSION'"
    say "       gh repo create rijan-poudel/homebrew-tap --public --source=. --push"
    say "     or re-run this script with --tap to push the formula for you."
    say "  2. Users then run:"
    say "       brew install rijan-poudel/tap/burnbox"
fi
