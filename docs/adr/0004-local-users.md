# ADR-0004: Local user accounts (T2.13)

- **Status:** accepted — implements the ADR-0001 server-mode note ("named users … rate limits, and audit of who ran which hunt") for the local profile — HR-04 (analyst decision 2026-10-30: "prévoir un utilisateur local à terme")
- **Date:** 2026-11-03

## Summary

T2.13 replaces the Jupyter-style shared access token with local user accounts when the app is
used beyond a single trusted local session: `users` table (Alembic `0003`), Argon2id password
hashes (`argon2-cffi`), per-account lockout, optional RFC 6238 TOTP, sessions bound to a user,
and `audit_events.user_id` for per-user attribution.

## Decisions

1. **Bootstrap compatibility.** The shared token keeps working **only while zero users exist**
   (`GET /auth/status` → `{"mode": "token"}`; `POST /auth/login` with a token is refused with 403
   once a user exists, mode `users`). This gives a clean migration: `tia auth create-user` on an
   empty DB, then the token is dead. No dual-mode ambiguity afterwards.
2. **Passwords.** Argon2id via `argon2-cffi` `PasswordHasher` defaults (t=3, m=64 MiB, p=4);
   policy: 12–256 chars, no control characters. Unknown usernames burn a dummy verify
   (timing-equalization) so login latency does not enumerate accounts. Hashes and TOTP secrets
   are never returned by the API, never logged, never in fixtures.
3. **Lockout.** Two layers: the pre-existing app-wide failed-login limiter (5 per 60 s, 429) and
   a per-account lockout — after `login_max_failures` (default 5) consecutive bad passwords the
   account is locked for `user_lockout_seconds` (default 900 s); even the right password gets 429
   while locked. A successful login resets the counter. Settings: `TIA_LOGIN_MAX_FAILURES`,
   `TIA_LOGIN_WINDOW_SECONDS`, `TIA_USER_LOCKOUT_SECONDS`.
4. **TOTP (optional).** RFC 6238 implemented in stdlib (`tia/users/totp.py`: HMAC-SHA1, 30 s
   step, 6 digits, ±1 step window, constant-time compare; RFC test vectors in tests). Managed
   only via CLI (`tia auth totp enable|disable <user>`), which prints the `otpauth://` URL and
   base32 secret once. The secret lives in `users.totp_secret` (DB, not logs/fixtures). Login
   answers 401 "TOTP code required" so the UI reveals the field.
5. **Sessions.** `AuthState.sessions` now maps sid → `Session(expiry, user_id)`; the session
   cookie is bound to the user at login. `enforce_session` stashes `request.state.user_id` and
   sets the `tia.audit.context.current_user_id` contextvar, so every `record_audit` in the request
   is attributed without touching call sites. Deleting a user keeps the audit trail
   (`ON DELETE SET NULL`).
6. **CLI is the account-management surface** (trusted local context, hidden prompts):
   `tia auth list | create-user | passwd | reset | totp enable|disable`. `reset` prints a fresh
   random password once. CLI actions write audit rows (`category=auth`, `by=cli`, no user_id).
   In Docker: `docker compose exec api tia auth …` (venv binaries on PATH in the image).
7. **Not in scope (deliberately):** SSO/OIDC, password policy beyond length (no breach-corpus
   check — local app, Argon2id makes it moot at this scale), account deletion via API, recovery
   codes. Server mode with multiple analysts behind a proxy is still the ADR-0001 follow-up
   (TLS at proxy, `cookie_secure`, HSTS); T2.13 makes the audit trail per-user so that gate can
   land later without rework.

## Addendum 2026-11-03 (T2.13.e): classic account UX, no CLI needed

- **First run:** `GET /auth/status` returns `{"mode": "setup"}` while zero users exist. The login
  page shows a "create the first administrator account" form (`POST /auth/setup`, public but
  self-disabling: 409 once a user exists; race-safe via the username unique constraint inside one
  transaction). The first account gets `role=admin` and is signed in immediately. The legacy
  token form remains reachable via a toggle in that window.
- **Amended 2026-11-22 (T1.44, code review F-026):** setup now requires the startup access token
  (`token` in the body, compared in constant time; a wrong one is a login failure for the
  limiter, 401, nothing created) and answers 404 once a user exists. Reaching the loopback port
  is not enough any more: another local user or process could otherwise claim the admin
  account first. The token is the one printed at boot or stored as the `access_token` secret.
- **Roles:** `users.role` (`admin` | `analyst`, migration `0004`; users created before this change
  are backfilled to `admin`). Only admins see the **Users** button (StatusRail) and can call
  `/api/v1/users/*` (`require_admin`: session user loaded from DB, role admin, not disabled →
  else 403). `GET /api/v1/session` now returns `{status, username, role}` to drive that.
- **Admin API** (`/api/v1/users`): list (never serializes hashes/secrets), create (admin sets the
  password, policy enforced), disable/enable (self-disable refused; disabling revokes the user's
  live sessions), reset-password (fresh random password returned ONCE, sessions revoked),
  totp enable (otpauth URL + base32 secret returned ONCE) / disable, delete (self-delete refused;
  sessions revoked; `audit_events.user_id` → SET NULL keeps the trail). All audited and
  attributed to the acting admin via the request contextvar; CSRF applies (global middleware).
- The CLI (`tia auth …`) stays as the offline/break-glass path.

## Consequences

- New attack surface: password guessing (mitigated by Argon2id + lockout + global limiter),
  session theft (unchanged cookie posture: HttpOnly, SameSite=Strict, server-side expiry, CSRF
  on mutations, Host allowlist), TOTP secret leakage (DB only). Added to `docs/THREAT_MODEL.md`.
- `POST /auth/login` body is now `{token}` xor `{username, password, totp?}` (422 otherwise);
  `GET /auth/status` is public. Frontend login switches on `mode` and reveals the TOTP field on
  "TOTP code required".
- Tests: `tests/test_auth_users.py` (hash/policy, RFC 6238 vectors, store + lockout, login API,
  token refusal, audit attribution); three pre-existing tests that built an app without a DB
  now use the `memory_app` fixture because login reads the user store.
