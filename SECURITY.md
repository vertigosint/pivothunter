# Security policy

## Supported versions

PivotHunter is in early release (0.x). Security fixes land on the latest release and on `main`; upgrade
to the latest release to receive them.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability. Report it privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository (*Security › Report a vulnerability*). Include the version or commit, the
steps to reproduce, and the impact you observed. Never include a live API key, a real case's
data or someone else's indicators in a report.

You can expect an acknowledgement within a week and a fix or a decision within 90 days; we
credit reporters in the release notes unless you ask us not to.

**In scope:** anything that lets attacker-controlled data (a certificate, a banner, a page, a
WHOIS record, a repository's code) steer the agent, reach a prompt outside the token gate, be
rendered as HTML or alter a query; authentication, session or CSRF flaws; a key or a secret
leaking to a log, an event, a report, an export or an LLM call; a path that reaches adversary
infrastructure while active transforms are off; an egress-policy bypass.

**Out of scope:** findings that need an attacker who already controls the host or the Docker
daemon; denial of service through your own API quotas; issues in third-party services.

## Deployment model and its assumptions

PivotHunter is built to run on the analyst's own machine or a small trusted server:

- every published port binds to `127.0.0.1`; Postgres and Redis are not published at all;
- put a TLS reverse proxy in front before exposing it to anyone else, and keep the Host
  allowlist (`TIA_ALLOWED_HOSTS`) to the names you serve;
- API keys live in `secrets/` (one file per key, git-ignored), writable by the API only and
  read-only for the worker; they are write-only from the UI and never returned by any route;
- the access token printed at first start only creates the first administrator; then accounts
  use Argon2id passwords, per-account lockout and optional TOTP;
- `secrets/` is plaintext on disk, as a `.env` would be: protect the host, and rotate a key if
  it leaks.

The full threat model (STRIDE and the OWASP Top 10 for LLM applications) is in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Supply chain

CI runs `pip-audit`, `pnpm audit`, Semgrep, Bandit, gitleaks, Trivy on the built images (it
fails on a fixable HIGH or CRITICAL vulnerability) and Syft (an SPDX SBOM per image, kept as a
CI artifact). Every GitHub Action is pinned by commit SHA and every base image by digest.
