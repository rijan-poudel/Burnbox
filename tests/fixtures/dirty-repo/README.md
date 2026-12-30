# dirty-repo

Synthetic fixture used by Burnbox tests. It intentionally contains secret-looking
files and repository metadata that the sanitizer must strip before anything is
synced into a sandbox. Normal application files (`src/`, `package.json`, this
README) must survive the sanitization pass.
