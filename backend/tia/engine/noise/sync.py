"""Fetch published CDN / cloud IP ranges into `config/noise/ranges/` (T1.13, HR-08).

Only official, provider-published lists (checked 2026-10-30). Like the Pivot Atlas import, the
lists are synced on demand (`tia noise sync`) and committed for review; nothing is fetched at
run time. Every prefix is parsed with `ipaddress`; anything else in a feed is dropped.

| provider | category | URL |
|---|---|---|
| cloudflare | cdn | https://www.cloudflare.com/ips-v4, /ips-v6 |
| fastly | cdn | https://api.fastly.com/public-ip-list |
| aws_cloudfront | cdn | https://ip-ranges.amazonaws.com/ip-ranges.json (service CLOUDFRONT) |
| google_services | cdn | https://www.gstatic.com/ipranges/goog.json minus cloud.json (per Google) |
| aws_ec2 | cloud | ip-ranges.json (service EC2) |
| gcp | cloud | https://www.gstatic.com/ipranges/cloud.json |

Not covered: Akamai (no public list), Azure (weekly-renamed download), Microsoft front doors.

Public certificate authorities (T2.18.b, analyst decision 2026-11-05): `sync_public_cas` reads the
CCADB "All Certificate PEMs" reports (root and intermediate CA certificates of every CA known to
the Apple, Chrome, Microsoft and Mozilla root programs; https://www.ccadb.org/resources, checked
2026-11-05) and writes the exact subject CN and O of each CA certificate to
`config/noise/public_ca.yaml`. Data under CDLA-Permissive-2.0; attribution to the Common CA
Database (CCADB) is required (https://www.ccadb.org/rootstores/usage) and is kept in the file.

MISP warning lists are not synced into the repository: they are read live from GitHub
(`tia.engine.noise.warninglist_feed`, T1.47).
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import unicodedata
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import yaml
from cryptography import x509
from cryptography.x509.oid import NameOID

from tia.engine.noise.filter import is_generic_ca_name

MAX_FEED_BYTES = 16 * 1024 * 1024
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class Provider:
    name: str
    category: str
    urls: tuple[str, ...]
    parse: Callable[[list[bytes]], set[Network]]


def _net(text: Any) -> Network | None:
    try:
        return ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        return None


def _lines(bodies: list[bytes]) -> set[Network]:
    out: set[Network] = set()
    for body in bodies:
        for line in body.decode("utf-8", "replace").splitlines():
            net = _net(line)
            if net is not None:
                out.add(net)
    return out


def _fastly(bodies: list[bytes]) -> set[Network]:
    data = json.loads(bodies[0])
    raw = list(data.get("addresses", [])) + list(data.get("ipv6_addresses", []))
    return {n for n in map(_net, raw) if n is not None}


def _aws(service: str) -> Callable[[list[bytes]], set[Network]]:
    def parse(bodies: list[bytes]) -> set[Network]:
        data = json.loads(bodies[0])
        rows = [(p.get("ip_prefix"), p.get("service")) for p in data.get("prefixes", [])]
        rows += [(p.get("ipv6_prefix"), p.get("service")) for p in data.get("ipv6_prefixes", [])]
        return {n for prefix, svc in rows if svc == service and (n := _net(prefix)) is not None}

    return parse


def _google_prefixes(body: bytes) -> set[Network]:
    data = json.loads(body)
    out: set[Network] = set()
    for p in data.get("prefixes", []):
        net = _net(p.get("ipv4Prefix") or p.get("ipv6Prefix"))
        if net is not None:
            out.add(net)
    return out


def _google_services(bodies: list[bytes]) -> set[Network]:
    # Google: "goog.json minus cloud.json" = ranges for Google's own services.
    return _google_prefixes(bodies[0]) - _google_prefixes(bodies[1])


def _gcp(bodies: list[bytes]) -> set[Network]:
    return _google_prefixes(bodies[0])


AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GOOG = "https://www.gstatic.com/ipranges/goog.json"
GCP = "https://www.gstatic.com/ipranges/cloud.json"

PROVIDERS: tuple[Provider, ...] = (
    Provider(
        "cloudflare",
        "cdn",
        ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"),
        _lines,
    ),
    Provider("fastly", "cdn", ("https://api.fastly.com/public-ip-list",), _fastly),
    Provider("aws_cloudfront", "cdn", (AWS,), _aws("CLOUDFRONT")),
    Provider("google_services", "cdn", (GOOG, GCP), _google_services),
    Provider("aws_ec2", "cloud", (AWS,), _aws("EC2")),
    Provider("gcp", "cloud", (GCP,), _gcp),
)


async def _download(
    http: httpx.AsyncClient,
    url: str,
    *,
    limit: int = MAX_FEED_BYTES,
    params: Any = None,
    headers: dict[str, str] | None = None,
) -> bytes:
    async with http.stream("GET", url, params=params, headers=headers) as response:
        response.raise_for_status()
        raw = bytearray()
        async for chunk in response.aiter_bytes():
            raw += chunk
            if len(raw) > limit:
                raise ValueError(f"{url} exceeds {limit} bytes")
        return bytes(raw)


def render_range_file(provider: Provider, networks: set[Network]) -> str:
    """No fetch date in the file: git history dates it, and an unchanged feed gives no diff."""
    ordered = sorted(networks, key=lambda n: (n.version, n.network_address, n.prefixlen))
    header = [
        f"# provider: {provider.name}",
        f"# category: {provider.category}",
        *(f"# source: {url}" for url in provider.urls),
        f"# prefixes: {len(ordered)}",
        "# Generated by `tia noise sync`; do not edit by hand.",
    ]
    return "\n".join([*header, *(n.compressed for n in ordered)]) + "\n"


async def sync_ranges(out_dir: Path, *, http: httpx.AsyncClient | None = None) -> dict[str, int]:
    """Download every provider, then write all files (nothing is written if one feed fails)."""
    client = http or httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=10.0))
    cache: dict[str, bytes] = {}
    rendered: dict[str, str] = {}
    counts: dict[str, int] = {}
    try:
        for provider in PROVIDERS:
            bodies = []
            for url in provider.urls:
                if url not in cache:
                    cache[url] = await _download(client, url)
                bodies.append(cache[url])
            networks = provider.parse(bodies)
            if not networks:
                raise ValueError(f"{provider.name}: feed parsed to zero prefixes")
            rendered[provider.name] = render_range_file(provider, networks)
            counts[provider.name] = len(networks)
    finally:
        if http is None:
            await client.aclose()
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, text in rendered.items():
        tmp = out_dir / f".{name}.txt.tmp"
        tmp.write_text(text, encoding="utf-8", newline="\n")
        tmp.replace(out_dir / f"{name}.txt")
    return counts


# --- public certificate authorities (CCADB) ---------------------------------------------------

CCADB_PEMS = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat"
CCADB_DECADES = (1990, 2000, 2010, 2020)
MAX_CCADB_BYTES = 128 * 1024 * 1024
MAX_NAME_CHARS = 200


def _clean_name(value: object) -> str | None:
    text = unicodedata.normalize("NFKC", str(value)).strip()
    if not 0 < len(text) <= MAX_NAME_CHARS or any(unicodedata.category(c)[0] == "C" for c in text):
        return None
    return text


def parse_ccadb_pems(body: bytes) -> tuple[set[str], set[str]]:
    """CCADB PEM report (`"SHA-256 Fingerprint","X.509 Certificate (PEM)"`) -> (CNs, Os) of the
    certificates' subjects. Rows that do not parse as a certificate are skipped."""
    cns, orgs, _ = parse_ccadb(body)
    return cns, orgs


def parse_ccadb(body: bytes) -> tuple[set[str], set[str], set[str]]:
    """(CNs, Os, subject key ids) of the CCADB report's certificates. The key id is what a
    certificate the CA issued carries as its authority key id (RFC 5280 §4.2.1.1-2), so it
    proves a certificate named after a public CA really chains to it (code review F-015)."""
    cns: set[str] = set()
    orgs: set[str] = set()
    key_ids: set[str] = set()
    reader = csv.reader(io.StringIO(body.decode("utf-8", "replace")))
    next(reader, None)  # header
    with warnings.catch_warnings():
        # Old CA certificates break a few RFC 5280 rules (negative serials, >64-char names);
        # cryptography warns but parses them, and their names are still public-CA names.
        warnings.simplefilter("ignore")
        _collect(reader, cns, orgs, key_ids)
    return cns, orgs, key_ids


def subject_key_id(cert: x509.Certificate) -> str | None:
    """The certificate's subjectKeyIdentifier, lowercase hex; without the extension, the
    RFC 5280 §4.2.1.2 method (1) value computed from its public key, which is what CAs put in
    their issued certificates' authorityKeyIdentifier when they omit their own SKI.
    https://cryptography.io/en/latest/x509/reference/#cryptography.x509.SubjectKeyIdentifier
    (checked 2026-11-22)."""
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        return ext.value.digest.hex()
    except x509.ExtensionNotFound:
        pass
    except ValueError:
        return None
    try:
        return x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest.hex()
    except (ValueError, TypeError):
        return None


def _collect(reader: Any, cns: set[str], orgs: set[str], key_ids: set[str]) -> None:
    for row in reader:
        if len(row) < 2 or "BEGIN CERTIFICATE" not in row[1]:
            continue
        try:
            cert = x509.load_pem_x509_certificate(row[1].encode("ascii", "ignore"))
        except ValueError:
            continue
        ski = subject_key_id(cert)
        if ski and 8 <= len(ski) <= 128:
            key_ids.add(ski)
        for oid, out in ((NameOID.COMMON_NAME, cns), (NameOID.ORGANIZATION_NAME, orgs)):
            for attribute in cert.subject.get_attributes_for_oid(oid):
                name = _clean_name(attribute.value)
                # Generic names (`Root CA`) are no CA's identity: never hidden (T1.31.e).
                if name and not is_generic_ca_name(name):
                    out.add(name)


def render_public_ca_file(
    cns: set[str], orgs: set[str], key_ids: set[str] | frozenset[str] = frozenset()
) -> str:
    """YAML with a fixed header; no fetch date (git dates it, and no change gives no diff)."""
    header = (
        "# Public certificate authorities: subject CN and O of every root and intermediate CA\n"
        "# certificate in the CCADB (Apple, Chrome, Microsoft, Mozilla root programs), and their\n"
        "# subject key ids (`key_ids`, F-015: a CA name is public only with a matching key).\n"
        f"# source: {CCADB_PEMS}?NotBeforeDecade=<1990..2020>\n"
        "# Data: Common CA Database (CCADB), CDLA-Permissive-2.0, https://www.ccadb.org\n"
        "# Generated by `tia noise sync`; do not edit by hand. Used by the noise filter to tag\n"
        "# cert_cn / cert_org tokens `public_ca` (hidden by default, ADR-0006).\n"
    )

    # Case-insensitive order, ties broken by the exact name, so a re-run gives the same bytes.
    def order(names: set[str]) -> list[str]:
        return sorted(names, key=lambda s: (s.casefold(), s))

    body: dict[str, list[str]] = {"cns": order(cns), "orgs": order(orgs)}
    if key_ids:
        body["key_ids"] = sorted(key_ids)
    return header + yaml.safe_dump(body, allow_unicode=True, sort_keys=False, width=1000)


async def sync_public_cas(dest: Path, *, http: httpx.AsyncClient | None = None) -> dict[str, int]:
    """Download every decade, then write the file (nothing is written if one report fails)."""
    client = http or httpx.AsyncClient(timeout=httpx.Timeout(180.0, connect=10.0))
    cns: set[str] = set()
    orgs: set[str] = set()
    key_ids: set[str] = set()
    try:
        for decade in CCADB_DECADES:
            body = await _download(
                client, CCADB_PEMS, limit=MAX_CCADB_BYTES, params={"NotBeforeDecade": decade}
            )
            found_cns, found_orgs, found_keys = parse_ccadb(body)
            cns |= found_cns
            orgs |= found_orgs
            key_ids |= found_keys
    finally:
        if http is None:
            await client.aclose()
    if len(cns) < 100 or len(orgs) < 50:
        raise ValueError(f"CCADB parsed to too few names ({len(cns)} CNs, {len(orgs)} Os)")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp")
    if len(key_ids) < 100:
        raise ValueError(f"CCADB parsed to too few key ids ({len(key_ids)})")
    tmp.write_text(render_public_ca_file(cns, orgs, key_ids), encoding="utf-8", newline="\n")
    tmp.replace(dest)
    return {"cns": len(cns), "orgs": len(orgs), "key_ids": len(key_ids)}
