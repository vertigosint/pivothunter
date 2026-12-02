# ADR-0011: set API keys from the UI, write-only

- Status: proposed (storage option (a) chosen by the analyst, HR-43, 2026-11-15: "pour
  l'instant"; the open points below are in the review queue)
- Date: 2026-11-16
- Task: T1.36 · Related: ADR-0004 (local users), spec §8.3 (secrets), §9.4 (auth)

## Context

A key was set with `uv run tia secrets set <name>` in a terminal, written to `secrets/<name>`,
and mounted read-only into the containers; the stack then had to be restarted, because the
source clients receive their key when the engine is built. The analyst should not need a
terminal (the trigger was the optional GitHub key of T1.32). The analyst asked for it to be
done "de manière sécurisée", for v0.1.

Two storage options were offered (HR-43): (a) a writable secrets volume for the API, read-only
for the worker; (b) envelope-encrypted rows in Postgres, master key from a Docker secret the UI
cannot change. The analyst chose (a) for now.

## Decisions

1. **Write-only.** `PUT /api/v1/settings/keys/{name}` sets or replaces a key,
   `POST /api/v1/settings/keys/{name}/remove` removes one, `GET /api/v1/settings/keys` lists
   status, when and by whom. No route returns a value, not even masked. Settings shows a form
   per key: the value field is `type=password`, autocomplete off, kept only in component state
   and cleared after every submit, whatever the answer. Nothing reaches the browser's storage.
2. **Who.** An admin account (`require_admin`), the CSRF token (global middleware), and the
   account's password re-entered for each write, plus its TOTP code when enrolled. The check is
   `UserStore.authenticate(..., record_login=False)`: a wrong password counts toward the
   account's lockout (5 failures, 15 min), so guessing through this route locks the account; a
   success does not touch `last_login_at`. On top: at most 10 attempts per admin per 10 minutes
   (in process). The legacy token session (zero users) has no account, so it cannot write.
3. **Which keys.** Names from `KNOWN_SECRETS` only (unknown: 422), minus `access_token`, the
   break-glass login token read once at API start: it stays `tia auth token` / `rotate`.
4. **Validation.** `clean_value` (non-empty, one line, at most 4 KB) and a per-key format only
   where the provider documents one (`KEY_FORMATS`): GitHub personal tokens start with
   `github_pat_` (fine-grained) or `ghp_` (classic), per
   <https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats>
   (checked 2026-11-16). The other providers document no format, so none is guessed. The body is
   parsed by hand: a FastAPI validation error would echo the value in its `input` field.
5. **Storage, option (a).** The API mounts `./secrets` writable, the worker read-only. The same
   files the CLI writes, so CLI and UI never disagree. A write goes to a unique temp file
   (`0600`, `O_EXCL`), is fsynced, then renamed over the key (atomic). Writable is detected
   (`os.access`); a read-only mount or the keychain store answers 409 with the CLI command.
   The secret store stays the only reader (`get_secret_store`).
6. **No restart.** `tia.secrets.reload.SecretReloader` keeps a SHA-256 digest of each keyed
   secret in memory and, when one changed, calls `rekey()` on the clients that use it (Shodan,
   Censys, urlscan, VirusTotal, ip-db, GitHub; no key disables the source). The worker refreshes
   before every job; the API refreshes its own copy at most every 2 s and at once after a write.
   LLM providers already read their key per call. A change applies from the next job (an agent
   run resumed after a pause is a new job); the clients are shared, so a run already going may
   see it from that moment too.
7. **Never leaked.** Audit rows (`category: secrets`, actions `key_set`, `key_replaced`,
   `key_removed`, `key_write_refused` with a reason) carry the key name only; log lines carry
   the name and the admin's username. The log redactor now also replaces the **exact value** of
   every key the store reads or writes (`tia.logging.register_secret`, values of 8+ characters),
   since most providers document no format a pattern could catch, plus an `sk-ant-` pattern.
   Errors never repeat what was sent. An HTTPS warning shows in the form when the page is not
   served over HTTPS or from localhost.
8. **Who set it.** The list shows the latest app write per key (audit row, joined to the
   account). If the file changed after that row (CLI, hand edit), it says "set outside the app"
   with the file's time. No new table.

## Consequences

- The API process can now replace keys on disk. An attacker with code execution in the API
  could already read every key; they can now also swap one (for instance to point a source at an
  account they control). The worker cannot write, and nothing else gains write access.
- On Linux hosts `secrets/` must be writable by uid 10001 (the containers' user); Docker
  Desktop on Windows and macOS needs nothing (`secrets/README.md`).
- The rate limit and the password re-check live in the API process (one per stack).
- Option (b) stays possible: it would add encryption at rest and keep the API's filesystem
  read-only, at the cost of a master key to manage.

## Open points (review queue)

- ~~Whether the password re-entry is enough or TOTP must be **required**~~ Analyst 2026-11-17:
  the password is enough for now; TOTP is checked only when the account is enrolled.
- ~~Whether `access_token` stays CLI-only~~ Analyst 2026-11-17: yes.
- Whether option (a) stays after v0.1.
