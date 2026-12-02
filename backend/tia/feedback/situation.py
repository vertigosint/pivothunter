"""Situation features of a case (T1.35 follow-up, analyst 2026-11-15, option 1).

A library entry is retrieved for a *similar situation*, not only for the same value: a new mkcert
operator with another machine name should still meet the TraderTraitor example. The features are
computed by code from typed facts only: entity types, certificate roles, noise categories and the
shape of a cleared certificate token. No free text, no LLM.

`(ANALYST TUNING)`: the features and their weights.
- **Specific** (weight 3): a choice the operator made, enough on its own to bring an example back.
- **Context** (weight 1): where or how the infrastructure is hosted; several together count.
- **Presence** (`has:<type>`, weight 0.5): a fingerprint type is in the case.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tia.db.models import Entity
from tia.engine.digest import token_cleared, token_roles
from tia.graph.vocabulary import EntityType

SPECIFIC: dict[str, str] = {
    "private_ca_issuer": "certificates issued by a private CA",
    "mkcert_ca": "an mkcert CA (a developer tool on the operator's machine)",
    "operator_name_in_cert": "a user@machine name in a certificate",
}
CONTEXT: dict[str, str] = {
    "cdn_fronted": "hosts behind a CDN",
    "cloud_hosted": "hosts in a cloud range",
    "dynamic_dns": "names under a dynamic DNS or PaaS zone",
    "hoster_rdns": "a hoster's reverse DNS names",
    "default_cert": "a default certificate",
    "default_content": "a default page",
    "prevalent_trait": "a trait shared by many hosts",
}
WEIGHTS = {**dict.fromkeys(SPECIFIC, 3.0), **dict.fromkeys(CONTEXT, 1.0)}
PRESENCE_WEIGHT = 0.5
NOISE_FEATURE = {
    "cdn": "cdn_fronted",
    "cloud": "cloud_hosted",
    "shared_parent": "dynamic_dns",
    "shared_hostname": "hoster_rdns",
    "default_cert": "default_cert",
    "default_content": "default_content",
    "prevalent": "prevalent_trait",
}
FINGERPRINT_TYPES = frozenset(
    {
        EntityType.BANNER_HASH.value,
        EntityType.HTTP_BODY_HASH.value,
        EntityType.HTTP_HEADERS_FP.value,
        EntityType.FAVICON_MMH3.value,
        EntityType.CERT_CN.value,
        EntityType.CERT_OU.value,
        EntityType.CERT_ORG.value,
        EntityType.HTTP_HEADER.value,
        EntityType.JARM.value,
        EntityType.X509_CERTIFICATE.value,
        EntityType.SSH_HOST_KEY_FP.value,
    }
)
# mkcert writes `user@machine (User)` in the OU; a CN may carry the same shape.
_USER_AT_HOST = re.compile(r"^[\w.-]{1,64}@[\w.-]{1,128}( \([^()]{0,64}\))?$")


def _noise_categories(attrs: Mapping[str, Any]) -> set[str]:
    tags = attrs.get("noise")
    return {
        str(t.get("category"))
        for t in (tags if isinstance(tags, list) else [])
        if isinstance(t, dict) and t.get("category")
    }


def features_of(entities: Iterable[Entity], roles: Mapping[uuid.UUID, frozenset[str]]) -> set[str]:
    out: set[str] = set()
    for entity in entities:
        attrs = entity.attributes or {}
        categories = _noise_categories(attrs)
        out |= {NOISE_FEATURE[c] for c in categories if c in NOISE_FEATURE}
        if entity.type in FINGERPRINT_TYPES and not categories:
            out.add(f"has:{entity.type}")
        if entity.type not in (EntityType.CERT_CN.value, EntityType.CERT_OU.value):
            continue
        if not token_cleared(attrs) or "public_ca" in categories:
            continue  # an uncleared token or a public CA says nothing about the operator
        value = entity.value.strip()
        if entity.type == EntityType.CERT_CN.value and "issuer" in roles.get(entity.id, ()):
            out.add("private_ca_issuer")
            if value.casefold().startswith("mkcert "):
                out.add("mkcert_ca")
        if _USER_AT_HOST.match(value.removeprefix("mkcert ").strip()):
            out.add("operator_name_in_cert")
    return out


async def case_situation(session: AsyncSession, case_id: uuid.UUID) -> set[str]:
    entities = list(await session.scalars(select(Entity).where(Entity.case_id == case_id)))
    return features_of(entities, await token_roles(session, case_id))


def weight(feature: str) -> float:
    return PRESENCE_WEIGHT if feature.startswith("has:") else WEIGHTS.get(feature, 0.0)


def describe(features: Iterable[str]) -> str:
    labels = {**SPECIFIC, **CONTEXT}
    named = [labels[f] for f in features if f in labels]
    typed = [f.removeprefix("has:") for f in features if f.startswith("has:")]
    if typed:
        named.append(f"a {', '.join(sorted(typed))}")
    return "; ".join(named)
