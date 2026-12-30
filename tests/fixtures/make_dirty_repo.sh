#!/bin/sh
# Materializes a complete `dirty-repo` fixture (including fake secrets, an
# escaping symlink, and a malicious `.git/` directory that Git itself refuses to
# track) into the directory given as $1. Used by the integration tests so the
# committed fixture stays small and clean while every test still exercises the
# full secret surface.
set -eu
DEST="${1:?usage: make_dirty_repo.sh <dest-dir>}"
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
SRC="$HERE/dirty-repo"
GITSRC="$HERE/_dirty_gitdir"

rm -rf "$DEST"
mkdir -p "$DEST"
# Copy the committed fixture files (normal files + secret files).
( cd "$SRC" && tar cf - . ) | ( cd "$DEST" && tar xf - )

# Materialize the .git directory from the tracked template.
rm -rf "$DEST/.git"
mkdir -p "$DEST/.git/hooks"
cp "$GITSRC/HEAD" "$DEST/.git/HEAD"
cp "$GITSRC/config" "$DEST/.git/config"
cp "$GITSRC/hooks/pre-commit" "$DEST/.git/hooks/pre-commit"
chmod +x "$DEST/.git/hooks/pre-commit"

# Recreate symlinks (Git tracks the link target string; some transfers lose it).
ln -sfn ../../etc/passwd "$DEST/escape-link"
ln -sfn src/app.js "$DEST/inside-link"
