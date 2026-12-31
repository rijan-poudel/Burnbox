# Burnbox test fixtures

`dirty-repo/` is a synthetic "untrusted repository" used by `burnbox audit`,
`burnbox run --dry-run`, and the integration suite. It intentionally contains
fake secrets and repo metadata that the sanitizer must strip before anything is
synced into a sandbox:

- `.env`, `.env.local` (stripped) vs `.env.example`, `.env.sample` (kept)
- fake `id_rsa`, `id_ed25519.pub`, `server.pem`, `tls.key`
- fake `.aws/credentials`, `.ssh/config`, `.npmrc`, `local.properties`,
  `credentials.json`, `firebase-serviceAccount.json`
- symlinks `escape-link -> ../../etc/passwd` (dropped) and `inside-link -> src/app.js` (kept)
- normal app files (`src/main.rs`, `src/app.js`, `package.json`, `vite.config.ts`, `README.md`)

Every secret above is **fake** and exists only to exercise the sanitizer.

## The `.git/` directory

`dirty-repo/.git/` may be absent in a fresh checkout because Git refuses to
track nested repositories and `.git/` directories. The malicious git metadata
(a `config` with a fake embedded PAT, `extraheader`, and `includeIf`, plus an
exfiltrating `hooks/pre-commit`) is therefore kept in tracked template form:

- `_dirty_gitdir/` — the `.git/` template (tracked).
- `make_dirty_repo.sh <dest>` — materializes the complete fixture into `<dest>`,
  copying `dirty-repo/` and restoring `.git/` from `_dirty_gitdir/` plus both
  symlinks. The integration suite always uses this so the full secret surface
  (including `.git/hooks` stripping and `.git/config` scrubbing) is exercised.

The Makefile smoke targets (`burnbox audit tests/fixtures/dirty-repo`) run
directly against the committed `dirty-repo/` directory.

For an interactive `--open` demo, use the bundled sample app instead:
`burnbox run examples/hello-web --open` serves a static page with
`python3 -m http.server 8000` inside the sandbox.
