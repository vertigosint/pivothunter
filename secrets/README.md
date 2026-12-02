# secrets/

API keys for the Docker stack. Everything in this folder except this README is git-ignored.
It is mounted at `/run/secrets/tia` in the `api` (writable, so an admin can set keys from
Settings, ADR-0011) and `worker` (read-only) containers only.

## Add a key

Easiest: sign in with an admin account, then **Settings › API keys › Set**. The key is sent once,
never shown back, and the next run uses it (no restart).

Or from `backend/` (the value is typed in a hidden prompt, so it never lands in shell history):

```
uv run tia secrets list            # which keys are expected / already set (values never shown)
uv run tia secrets set shodan
uv run tia secrets delete shodan
```

The worker re-reads the keys before each run, so no restart is needed (the login token is the
exception: restart the API after `tia auth token` / `rotate`).

Without the CLI, create a file named after the key (`shodan`, `validin`, `anthropic`...)
containing only the key on one line.

## Login token

`uv run tia auth token` creates `secrets/access_token` once and prints it (same value every time); `uv run tia auth rotate` replaces it. Restart the API after creating or rotating it.

## Rules

- Never commit, paste in a ticket, or copy this folder to another machine; rotate a key if it leaks.
- Running the backend natively instead of Docker? Use the OS keychain: `--store keyring`.
- Linux hosts: the containers run as uid 10001, so make the files readable by it
  (`chmod 640` + matching group, or `chown 10001`), and the folder writable by it if keys are
  set from the UI (`chown 10001 secrets`). Docker Desktop on Windows/macOS needs nothing.
- Work laptop: employer keys (Falcon, tenant OpenCTI) stay on that machine only.
