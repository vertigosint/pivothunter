"""Athar oracle (T2.25.a, ADR-0016 §7): record what the official `athar` CLI says about a set of
rules, so TIA's own converter can be compared with it in CI without ever running the binary.

Usage (from the repository root, dev machine only):
    python -I scripts/athar_oracle.py record          # write eval/athar/golden/<version>/
    python -I scripts/athar_oracle.py check           # exit 1 if the CLI now answers otherwise

What it does, and nothing else:
- downloads the release archive for this platform from GitHub (`releases/download/<version>/`),
  refuses it unless its SHA-256 equals the value pinned below (copied from the release's
  `checksums.txt`, 2026-11-29), and extracts the one `athar` binary from it;
- runs `athar verify -strict` and `athar convert -json` on each rule set under
  `eval/athar/rules/`, offline: both commands only read files;
- writes the answers, with paths made relative, to `eval/athar/golden/<version>/`.

`athar scan` (active: it connects to hosts) is never run: `_run` refuses any other subcommand
than the ones in `ALLOWED`. The binary is kept in the system temp folder, never in the
repository, and never reaches an image, the API or the worker. `subprocess` runs a fixed argv,
no shell, allowlisted subcommands only. Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import subprocess  # nosec B404
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "eval" / "athar" / "rules"
GOLDEN = REPO / "eval" / "athar" / "golden"
ENGINES = "fofa,shodan,censys,zoomeye,modat,urlscan"
ALLOWED = frozenset({"verify", "convert", "version"})
MAX_ARCHIVE = 64 * 1024 * 1024
TIMEOUT_S = 120

# Pinned from https://github.com/Athar-HQ/Athar/releases/tag/v0.5.0 (checksums.txt, 2026-11-29).
# Tag v0.5.0 = commit 87055a803cee13011ea54511ff115d087fe3811c (spec, rules and binary agree).
RELEASES: dict[str, dict[str, Any]] = {
    "v0.5.0": {
        "commit": "87055a803cee13011ea54511ff115d087fe3811c",
        "assets": {
            ("windows", "amd64"): (
                "athar_v0.5.0_windows_amd64.zip",
                "b0a803780e123cb6aeb8a1427bfd75e170446adf92d40ba37f2c61196673bf8a",
            ),
            ("windows", "arm64"): (
                "athar_v0.5.0_windows_arm64.zip",
                "e6e8a4284f1e1048f6f04d5d26dabcbd618d553609e8b8a8307ea63c12493d19",
            ),
            ("linux", "amd64"): (
                "athar_v0.5.0_linux_amd64.tar.gz",
                "5c70995ce55537bf85641086e2d52f23569eb61a44f0a57861dfbcea806a90d3",
            ),
            ("linux", "arm64"): (
                "athar_v0.5.0_linux_arm64.tar.gz",
                "18cc1a94967be5281e83e8ea503edb1ebd767b1b40c5638ffcc61ff81742ecab",
            ),
            ("darwin", "amd64"): (
                "athar_v0.5.0_darwin_amd64.tar.gz",
                "16e5b99b0afc2d987d5e852495841125b259e9715c3b401db9fc5c524aabe59f",
            ),
            ("darwin", "arm64"): (
                "athar_v0.5.0_darwin_arm64.tar.gz",
                "d3c40a1570eeaf769b244778acf23b2c972f98d0fd1b2903d2dc9ecaf67600f3",
            ),
        },
    }
}
DEFAULT_VERSION = "v0.5.0"


class OracleError(RuntimeError):
    pass


def _platform() -> tuple[str, str]:
    system = {"Windows": "windows", "Linux": "linux", "Darwin": "darwin"}.get(platform.system())
    machine = platform.machine().lower()
    arch = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    if not system or not arch:
        raise OracleError(f"no pinned Athar build for {platform.system()} {machine}")
    return system, arch


def _download(url: str) -> bytes:
    if not url.startswith("https://github.com/Athar-HQ/Athar/releases/download/"):
        raise OracleError("refusing a download outside the pinned release")
    request = urllib.request.Request(url, headers={"User-Agent": "tia-athar-oracle"})  # noqa: S310
    # The URL was checked just above: https and the pinned release path only, never `file://`
    # (semgrep's dynamic-urllib rule, bandit B310 and ruff S310 all flag the call itself).
    opened = urllib.request.urlopen(request, timeout=60)  # noqa: S310  # nosec B310  # nosemgrep
    with opened as response:
        data: bytes = response.read(MAX_ARCHIVE + 1)
    if len(data) > MAX_ARCHIVE:
        raise OracleError("archive larger than the cap")
    return data


def _extract(archive: bytes, name: str, exe: str) -> bytes:
    """The one binary of the archive, read into memory: no other member is written anywhere."""
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            members = [m for m in zf.namelist() if m.rsplit("/", 1)[-1] == exe]
            if len(members) != 1:
                raise OracleError("archive does not hold exactly one athar binary")
            return zf.read(members[0])
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
        found = [m for m in tf.getmembers() if m.isfile() and m.name.rsplit("/", 1)[-1] == exe]
        if len(found) != 1:
            raise OracleError("archive does not hold exactly one athar binary")
        handle = tf.extractfile(found[0])
        if handle is None:
            raise OracleError("unreadable athar member")
        return handle.read()


def binary(version: str) -> tuple[Path, dict[str, str]]:
    release = RELEASES.get(version)
    if release is None:
        raise OracleError(f"version {version} is not pinned in this script")
    system, arch = _platform()
    asset, sha256 = release["assets"][(system, arch)]
    exe = "athar.exe" if system == "windows" else "athar"
    cache = Path(tempfile.gettempdir()) / "tia-athar" / version
    target = cache / exe
    meta = {"version": version, "commit": release["commit"], "asset": asset, "sha256": sha256}
    if target.exists():
        return target, meta
    archive = _download(f"https://github.com/Athar-HQ/Athar/releases/download/{version}/{asset}")
    if hashlib.sha256(archive).hexdigest() != sha256:
        raise OracleError(f"{asset}: SHA-256 differs from the pinned value, refused")
    cache.mkdir(parents=True, exist_ok=True)
    target.write_bytes(_extract(archive, asset, exe))
    if system != "windows":
        target.chmod(0o700)
    return target, meta


def _run(exe: Path, args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    if not args or args[0] not in ALLOWED:
        raise OracleError(f"athar {args[:1]} is not allowed (only {sorted(ALLOWED)})")
    env = {"NO_COLOR": "1", "PATH": os.environ.get("PATH", "")}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
    return subprocess.run(  # noqa: S603  # nosec B603
        [str(exe), *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=TIMEOUT_S,
        check=False,
    )


def _rel(path: str, base: Path) -> str:
    try:
        return Path(path).resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return Path(path).name


def _verify(exe: Path, rule_set: Path) -> dict[str, Any]:
    done = _run(exe, ["verify", "-strict", "-no-color", "."], rule_set)
    lines = []
    for line in (done.stdout + done.stderr).splitlines():
        line = line.rstrip()
        if line:
            lines.append(line.replace("\\", "/").replace("./", ""))
    return {"exit": done.returncode, "output": lines}


def _convert(exe: Path, rule_set: Path) -> list[dict[str, Any]]:
    done = _run(exe, ["convert", "-json", "-no-color", "-t", ENGINES, "."], rule_set)
    if done.returncode != 0:
        raise OracleError(f"convert failed on {rule_set.name}: exit {done.returncode}")
    rows = []
    for line in done.stdout.splitlines():
        if line.strip():
            row = json.loads(line)
            row["path"] = _rel(row.get("path", ""), rule_set)
            rows.append(row)
    rows.sort(key=lambda r: (r["path"], r.get("engine", "")))
    return rows


def _inputs(rule_set: Path) -> list[dict[str, str]]:
    return [
        {
            "path": p.relative_to(rule_set).as_posix(),
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        }
        for p in sorted(rule_set.rglob("*.yml"))
    ]


def answers(version: str) -> dict[str, Any]:
    exe, meta = binary(version)
    version_out = _run(exe, ["version"], REPO).stdout.strip()
    if version_out != f"athar {version}":
        raise OracleError(f"binary reports {version_out!r}, expected athar {version}")
    sets = {}
    for rule_set in sorted(p for p in RULES.iterdir() if p.is_dir()):
        sets[rule_set.name] = {
            "inputs": _inputs(rule_set),
            "verify": _verify(exe, rule_set),
            "convert": _convert(exe, rule_set),
        }
    return {"oracle": meta, "engines": ENGINES.split(","), "sets": sets}


def _write(doc: dict[str, Any], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, data in doc["sets"].items():
        (out / f"{name}.json").write_text(
            json.dumps(data, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    manifest = {
        "oracle": doc["oracle"],
        "engines": doc["engines"],
        "sets": sorted(doc["sets"]),
        "recorded_on": datetime.now(UTC).date().isoformat(),
    }
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )


def _check(doc: dict[str, Any], out: Path) -> int:
    problems = []
    for name, data in doc["sets"].items():
        path = out / f"{name}.json"
        if not path.exists():
            problems.append(f"{name}: no golden file")
            continue
        if json.loads(path.read_text(encoding="utf-8")) != json.loads(
            json.dumps(data, ensure_ascii=False, sort_keys=True)
        ):
            problems.append(f"{name}: the CLI answers differently from {path.name}")
    for problem in problems:
        print(problem, file=sys.stderr)
    print("golden files up to date" if not problems else f"{len(problems)} difference(s)")
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("action", choices=("record", "check"))
    parser.add_argument("--version", default=DEFAULT_VERSION, choices=sorted(RELEASES))
    args = parser.parse_args()
    try:
        doc = answers(args.version)
    except (OracleError, OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"athar oracle: {exc}", file=sys.stderr)
        return 2
    out = GOLDEN / args.version
    if args.action == "record":
        _write(doc, out)
        print(f"recorded {len(doc['sets'])} rule set(s) in {out.relative_to(REPO).as_posix()}")
        return 0
    return _check(doc, out)


if __name__ == "__main__":
    sys.exit(main())
