"""Validated facts and digest for the privileged planner (spec §9.2)."""

from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, Field

from tia.contracts.trust import TypedFact

# Host labels may carry underscores: DNS service/attribute labels (`_msdcs`, `_dmarc`,
# `_domainkey`, `_sip._tcp`) are real pivots, and some live hostnames use them too. The TLD is
# letters only, or an IDN TLD in punycode (`xn--p1ai`). Underscores and hyphens are not query
# metacharacters for any source renderer, so this does not widen the injection surface.
_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$",
    re.IGNORECASE,
)
MAX_DOMAIN_LEN = 253
_HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")


class FactValidationError(ValueError):
    pass


def validate_ipv4(value: str) -> str:
    try:
        addr = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise FactValidationError("invalid ipv4") from exc
    return str(addr)


def validate_domain(value: str) -> str:
    v = value.strip().lower().rstrip(".")
    if len(v) > MAX_DOMAIN_LEN or not _DOMAIN_RE.fullmatch(v):
        raise FactValidationError("invalid domain")
    return v


def validate_hash(value: str) -> str:
    if not _HASH_RE.match(value.strip()):
        raise FactValidationError("invalid hash")
    return value.lower()


FactKind = Literal[
    "ipv4", "ipv6", "domain", "url", "hash", "asn", "date", "count", "score", "entity_id"
]


def build_typed_fact(
    fact_id: str,
    kind: FactKind,
    value: str | int | float,
) -> TypedFact:
    if kind == "ipv4" and isinstance(value, str):
        value = validate_ipv4(value)
    elif kind == "domain" and isinstance(value, str):
        value = validate_domain(value)
    elif kind == "hash" and isinstance(value, str):
        value = validate_hash(value)
    return TypedFact(fact_id=fact_id, kind=kind, value=value)


class PlannerDigest(BaseModel):
    """Compact digest — no raw attacker free text."""

    facts: list[TypedFact] = Field(default_factory=list)

    def render(self) -> str:
        lines = [f"{f.fact_id} ({f.kind})={f.value}" for f in self.facts]
        return "\n".join(lines)


def build_digest(facts: list[TypedFact]) -> PlannerDigest:
    return PlannerDigest(facts=facts)


class StrRefStore(BaseModel):
    """Maps $STR_n to untrusted strings kept out of the planner digest."""

    strings: dict[str, str] = Field(default_factory=dict)

    def put(self, text: str) -> str:
        ref = f"$STR_{len(self.strings)}"
        self.strings[ref] = text
        return ref

    def get(self, ref: str) -> str | None:
        return self.strings.get(ref)
