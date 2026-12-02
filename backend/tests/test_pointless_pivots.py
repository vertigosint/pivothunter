"""Pivots whose answer is known in advance (analyst feedback 2026-11-12, TraderTraitor case).

- crt.sh only fetches a certificate's SHA-1 from Certificate Transparency: pointless when the
  SHA-1 is known, or when a private CA issued the certificate (CT holds publicly trusted CAs).
- A Shodan search is pointless when its free count is no larger than the hosts the case
  already ties to the entity (`tia.graph.store.known_hosts`)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from tia.contracts.transforms import TransformOutput
from tia.db.models import Case, Entity
from tia.engine.digest import CRT_SH_FINGERPRINT, build_digest
from tia.engine.noise.filter import load_noise_filter
from tia.engine.transforms.catalog import load_transform_specs
from tia.graph.store import known_hosts, merge_output

REPO_ROOT = Path(__file__).resolve().parents[2]
SHA256 = "fcd60ed3712f0f2ce8d5a73f550fdf99de485a1d021ad4ba37ca86672fe09d68"


def _cert(attributes: dict[str, Any]) -> Entity:
    entity = Entity(
        id=uuid.uuid4(),
        case_id=uuid.uuid4(),
        type="x509_certificate",
        value=SHA256,
        normalised_value=SHA256,
        attributes=attributes,
    )
    entity.created_at = datetime.now(UTC)
    return entity


@pytest.mark.parametrize(
    ("attributes", "offered"),
    [
        ({}, True),  # nothing known: crt.sh may hold it
        ({"sha1": "98a44fcbca942d2cd38f6503f52cf3da30b97a88"}, False),  # SHA-1 already known
        ({"untrusted": {"issuer_cn": "mkcert ub@ub-Standard-PC-Q35-ICH9-2009"}}, False),
        ({"untrusted": {"issuer_cn": "Sectigo Public Server Authentication CA DV R36"}}, True),
    ],
)
def test_crtsh_is_offered_only_when_it_can_answer(
    attributes: dict[str, Any], offered: bool
) -> None:
    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    available = {s.source: True for s in specs.values()}
    noise = load_noise_filter(REPO_ROOT / "config" / "noise")
    digest = build_digest([_cert(attributes)], specs, available, set(), noise, budget_credits=5)
    assert (CRT_SH_FINGERPRINT in digest.options["E1"]) is offered
    assert "shodan.cert_to_hosts" in digest.options["E1"]  # the other pivots stay


async def test_known_hosts_counts_direct_hosts_and_hosts_behind_a_certificate(
    memory_app: Any,
) -> None:
    _, factory = memory_app
    case_id = uuid.uuid4()
    issuer = "mkcert ub@ub-Standard-PC-Q35-ICH9-2009"
    other = "a" * 64
    output = TransformOutput(
        entities=[
            {"type": "ipv4", "value": "85.137.56.245", "attributes": {}},
            {"type": "ipv4", "value": "213.111.148.242", "attributes": {}},
            {"type": "x509_certificate", "value": SHA256, "attributes": {}},
            {"type": "x509_certificate", "value": other, "attributes": {}},
            {"type": "cert_cn", "value": issuer, "attributes": {}},
        ],
        relationships=[
            {"type": "presents_certificate", "src": "85.137.56.245", "dst": SHA256},
            {"type": "presents_certificate", "src": "213.111.148.242", "dst": other},
            {
                "type": "shares_cert_cn",
                "src": SHA256,
                "dst": issuer,
                "attributes": {"role": "issuer"},
            },
            {
                "type": "shares_cert_cn",
                "src": other,
                "dst": issuer,
                "attributes": {"role": "issuer"},
            },
        ],
    )
    async with factory() as session:
        session.add(Case(id=case_id, title="t", tlp="AMBER"))
        await session.flush()
        await merge_output(
            session,
            case_id=case_id,
            output=output,
            source="shodan",
            transform_id="shodan.ip_host",
            query="test",
        )
        await session.commit()
        rows = await session.scalars(select(Entity).where(Entity.case_id == case_id))
        ids = {r.value: str(r.id) for r in rows}
        assert await known_hosts(session, case_id, ids[SHA256]) == 1
        assert await known_hosts(session, case_id, ids[issuer]) == 2
        assert await known_hosts(session, case_id, ids["85.137.56.245"]) == 0
        assert await known_hosts(session, case_id, "not-a-uuid") == 0
