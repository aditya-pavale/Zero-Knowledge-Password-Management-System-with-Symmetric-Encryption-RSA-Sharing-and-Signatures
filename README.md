# Zero-Knowledge Password Management System with Symmetric Encryption, RSA-Based Secure Credential Sharing, and Digital Signature Integrity Verification

A password manager where **everything is encrypted in your browser** before it is uploaded. The server
stores only ciphertext: it can't read passwords, or even item titles. Users can share items with each
other using RSA + AES, and every synced and shared item is digitally signed so tampering is detected.

| Sign in | Vault |
|---|---|
| ![Sign-in screen](docs/screenshots/sign-in.png) | ![Vault, light theme](docs/screenshots/vault.png) |
| **Dark theme** | **On a phone** |
| ![Vault, dark theme](docs/screenshots/vault-dark.png) | ![Vault on a phone](docs/screenshots/vault-mobile.png) |

## Run it on any computer

Needs **Python 3.10+**, **git**, **curl** and, for the demo and the JS tests, **Node.js 20+**.
Tested on Linux (Ubuntu). macOS works the same; on Windows use WSL or Git Bash.

```bash
git clone https://github.com/aditya-pavale/Zero-Knowledge-Password-Management-System-with-Symmetric-Encryption-RSA-Sharing-and-Signatures.git
cd Zero-Knowledge-Password-Management-System-with-Symmetric-Encryption-RSA-Sharing-and-Signatures
./run.sh --demo     # installs everything, creates demo users alice_* / bob_*, starts http://127.0.0.1:8000
```

Then open http://127.0.0.1:8000. `run.sh` creates its own virtual environment and database, so nothing else
needs installing (the first run downloads a few Python packages and can take a few minutes). Other commands:

```bash
./run.sh            # same, without the demo users (create your own account in the page)
./run.sh --test     # all tests (python + node crypto tests)
docker compose up --build      # alternative: a hardened container with PostgreSQL (see docker-compose.yml)
```

The demo prints the exact usernames (`alice_<suffix>` / `bob_<suffix>`). Their passwords are
`alice-demo-master-password!` and `bob-demo-master-password?`. They are public, so delete `db.sqlite3` before
any real use. To make your own account, click "Create an account" (master password: 12+ characters, no
username inside it, strength "Good" or better; there is no recovery).

To use PostgreSQL instead of SQLite (the Docker setup always does):

```bash
sudo -u postgres psql -c "CREATE USER vault WITH PASSWORD 'vault';" -c "CREATE DATABASE vault OWNER vault;"
DATABASE_URL=postgres://vault:vault@localhost:5432/vault ./run.sh
```

## Mapping to the project abstract

| Abstract | Implementation |
|---|---|
| Client-side symmetric encryption before cloud sync | AES-256-GCM in the browser (Web Crypto); server stores only ciphertext |
| Key derived from the master password (PBKDF2 / Argon2) | Argon2id (64 MiB, 3 passes) + HKDF; the encryption key never leaves the browser |
| RSA-wrapped session key for sharing | random AES key per share, wrapped with the recipient's RSA-OAEP public key |
| Digital signatures for origin and integrity of **synced and shared** data | RSA-PSS on shares, on every synced item, and on a manifest of the whole vault; verified by server and browser |
| Server only handles auth and ciphertext | Django: validates formats, verifies signatures, never decrypts |
| PostgreSQL storing blobs, salts, public keys | PostgreSQL via `DATABASE_URL` (Docker uses it); SQLite only for zero-setup local use |
| Web Crypto API client, OpenSSL-backed server utilities | `crypto.subtle` + vendored Argon2 WASM; Python `cryptography` (OpenSSL) |
| Git, Chrome/Firefox testing | this repo; real-Chrome test in `tests/ui.mjs` |

## How it works

```text
master password --Argon2id (in browser)--> master key
   |-- HKDF "auth" --> login hash  --> sent to server (hashed again, stored)
   '-- HKDF "enc"  --> wraps a random vault key (the server stores only the wrapped copy)
vault key --AES-256-GCM--> items, and your RSA private keys
```

* **Signed sync.** Every vault item is also signed (RSA-PSS) by its owner over its user id, a client-made
  UUID, a version number and the ciphertext. The server verifies the signature on every write (so a
  stolen session without your keys can't write items); your browser verifies it again on every read, so
  modified, swapped or replayed-under-another-id items are rejected and shown as "rejected".
* **Signed manifest.** The owner also signs the complete list of items and versions after every change
  (in the same database transaction as the change). On every load the browser checks that list against
  what the server returned, so items that were *hidden, deleted, added, swapped or rolled back* are
  detected on any device and the vault refuses edits until you investigate.
* **Your own keys are checked locally.** After unlocking, the browser derives the public keys from your
  decrypted private keys and refuses to continue if the server's copy differs. Without this, a server
  could substitute its own signing key and re-sign a doctored vault.
* **Login** sends only a derived hash, never the password. The key that decrypts your data comes from a
  different branch of the derivation, so the server can't compute it.
* **Sharing**: a random AES key encrypts the item, RSA-OAEP wraps that key for the recipient, and the
  sender signs the bundle with RSA-PSS. The server checks the signature and so does the recipient's
  browser. Compare the key fingerprint with the recipient out-of-band before sending.
* **Audit log**: each entry hashes the previous one, so editing the database is detectable
  (Activity tab).
* **Account tools** (Settings): change master password, copy your key fingerprints, export a plaintext
  JSON backup, and permanently delete your account (needs the master password).
* **Abuse protection**: per-IP rate limit on auth endpoints, and an account lockout after 10 failed
  logins in 15 minutes. Logins never reveal whether a username exists.
* **Master-password change** re-wraps the vault key (no items are re-encrypted) and logs out every
  other session.
* **Headers**: strict CSP (no inline scripts), `no-store` on API responses, CSRF-protected sessions.

## DevSecOps

```bash
tools/scan.sh                  # Bandit + Semgrep (+ OWASP ZAP if Docker and a running server) -> AI analysis
python tools/analyze.py --bandit b.json --semgrep s.json [--zap z.json] [--offline] [--fail-on high]
```

`tools/analyze.py` normalises scanner reports, drops code snippets, redacts anything secret-looking,
and asks the LLM (`LLM_API_KEY`, model `LLM_MODEL`, default `claude-sonnet-5-5`) to explain each
finding and suggest a fix. Without a key, or on any API error, it uses the built-in CWE knowledge base.
It never touches vault data, which the server can't read anyway.

CI (`.github/workflows/vault-lite-ci.yml`): tests, then SAST (Bandit, Semgrep), Docker build, DAST (ZAP
baseline against the running container), and the AI analysis in the job summary. Add an
`LLM_API_KEY` repository secret to get LLM explanations.

## Files

| File | What |
|---|---|
| `vault/models.py` | User, Item, Share, AuditLog |
| `vault/views.py`, `urls.py` | the whole JSON API (15 endpoints) |
| `vault/crypto.py` | format checks and signature verification for shares and items (server never decrypts) |
| `frontend/static/js/crypto.js` | all browser cryptography |
| `frontend/static/js/app.js` | the UI |
| `tests/` | Python API tests, JS crypto tests, `ui.mjs` (full browser test, see its header) |
| `demo.mjs` | creates demo users and checks browser-crypto/server interop |
| `tools/` | `analyze.py` (AI/offline scanner analysis), `scan.sh`, ZAP rules |
| `Dockerfile`, `docker-compose.yml` | non-root, read-only container |

## What was cut from the full version

Roles and the admin UI, the analyzer's web tab (it is now a command-line tool) and JWT (sessions are
used instead). The earlier full version is kept in [`archive/full-version/`](archive/full-version).

## Security notes and known limits

Defences added after a review of this code: DEBUG is off unless asked for, a real `DJANGO_SECRET_KEY` is
required outside local development, malformed input returns 400 (never 500, including NUL characters that PostgreSQL rejects and absurdly deep JSON, fuzz-tested on both databases), usernames are
case-insensitively unique, storage/spam caps (5000 items, 100 pending shares), per-IP and per-user rate
limits, wrong-password attempts on password change / account deletion are locked out like logins, the audit
endpoint is rate-limited and reveals no system-wide numbers, the client refuses weak *and* absurdly large
Argon2 settings sent by the server, the local dev secret key is random per checkout (never a shared constant),
browser-side rollback memory is keyed per account so a reset database can't cause a false alarm,
the UI blocks double submits and reports an expired session calmly (not as tampering), other users' keys are pinned
(trust-on-first-use) and changes are flagged, the vendored Argon2 build is checked against
`frontend/static/vendor/SHA256SUMS` by a test, and dialogs are wiped when closed.

What this design **cannot** protect against (true of any web-based zero-knowledge vault):

* A compromised or malicious server can serve malicious JavaScript. CSP, no third-party scripts and the
  hash check reduce the risk but can't remove it.
* The first time you see someone's key you must trust it: compare fingerprints out-of-band.
* A server can't silently hide, delete or alter items (the signed manifest catches it), but it *can*
  present an older complete state (items and manifest together) to a device that has never seen a newer
  one. A browser that has seen a newer state remembers it and refuses the older one.
* A database owner can rewrite the whole audit chain. It detects casual edits, not a determined one.
* A forgotten master password can't be recovered.
* Lockout lets anyone lock out a known username for 15 minutes.
* Rate limits use the client IP (`REMOTE_ADDR`) and an in-process counter, so run a single worker (the
  Dockerfile does). Behind a reverse proxy every user would share one IP: configure the proxy accordingly.

Running for real: use HTTPS (a TLS proxy), set `DJANGO_SECRET_KEY` and `DJANGO_ALLOWED_HOSTS`, keep
`DJANGO_DEBUG` unset, and run `python manage.py clearsessions` now and then. `./run.sh` is for local use.
