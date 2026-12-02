"""Trait census and digest facts (ADR-0007, analyst 2026-11-12).

Code counts and lists facts; the LLM judges them. On the TraderTraitor case the planner never saw
that the FastAPI 404 body hash is on 306,833 hosts while the private CA's issuer CN is on 2."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from sqlalchemy import select

from tia.contracts.transforms import TransformOutput
from tia.db.models import Case, Entity
from tia.engine.census import counted, run_census
from tia.engine.digest import build_digest, token_roles
from tia.engine.noise.filter import load_noise_filter
from tia.engine.transforms.catalog import load_transform_specs
from tia.graph.store import case_host_counts, merge_output

REPO_ROOT = Path(__file__).resolve().parents[2]
ISSUER = "mkcert ub@ub-Standard-PC-Q35-ICH9-2009"
SHA256 = "fcd60ed3712f0f2ce8d5a73f550fdf99de485a1d021ad4ba37ca86672fe09d68"
CLEAN = {"token_check": {"v": 2, "kind": "token", "llm": "clean"}}


class CountingShodan:
    enabled = True

    def __init__(self, totals: dict[str, int], fail: str = "") -> None:
        self.totals, self.fail, self.asked = totals, fail, []

    async def count_stats(self, filters: list[Any], facets: Any = None) -> dict[str, Any]:
        field, value = filters[0]
        self.asked.append(field)
        if field == self.fail:
            raise RuntimeError("source down")
        return {"total": self.totals[field]}


async def _case(factory: Any) -> uuid.UUID:
    case_id = uuid.uuid4()
    output = TransformOutput(
        entities=[
            {"type": "ipv4", "value": "85.137.56.245", "attributes": {}},
            {
                "type": "x509_certificate",
                "value": SHA256,
                "attributes": {
                    "sha1": "98a44fcbca942d2cd38f6503f52cf3da30b97a88",
                    "authority_key_id": "3e02a42599edc38d352de7bae599cbfa07ddedef",
                    "untrusted": {"issuer_cn": ISSUER},
                },
            },
            {"type": "cert_cn", "value": ISSUER, "attributes": dict(CLEAN)},
            {"type": "http_body_hash", "value": "-166216652", "attributes": {}},
            {"type": "jarm", "value": "2" * 62, "attributes": {"shodan_count": {"total": 427894}}},
            {"type": "http_header", "value": "Server: nginx/1.30.4", "attributes": {}},  # pending
        ],
        relationships=[
            {"type": "presents_certificate", "src": "85.137.56.245", "dst": SHA256},
            {
                "type": "shares_cert_cn",
                "src": SHA256,
                "dst": ISSUER,
                "attributes": {"role": "issuer"},
            },
            {"type": "shares_http_body_hash", "src": "85.137.56.245", "dst": "-166216652"},
            {"type": "shares_jarm", "src": "85.137.56.245", "dst": "2" * 62},
            {"type": "shares_http_header", "src": "85.137.56.245", "dst": "Server: nginx/1.30.4"},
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
    return case_id


async def test_the_census_counts_uncounted_cleared_traits_for_free(memory_app: Any) -> None:
    _, factory = memory_app
    case_id = await _case(factory)
    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    noise = load_noise_filter(REPO_ROOT / "config" / "noise")
    shodan = CountingShodan({"ssl.cert.issuer.cn": 2, "http.html_hash": 306833})
    async with factory() as session:
        entities = list(await session.scalars(select(Entity).where(Entity.case_id == case_id)))
        roles = await token_roles(session, case_id)
    done = await run_census(factory, entities, specs, noise, roles, shodan, limit=4)
    # The issuer CN by its issuer filter, the body hash; the JARM is counted already and the
    # pending header token is not cleared.
    assert shodan.asked == ["ssl.cert.issuer.cn", "http.html_hash"]
    assert done == {"cert_cn": 1, "http_body_hash": 1}
    async with factory() as session:
        stored = {
            e.type: counted(e.attributes or {})
            for e in await session.scalars(select(Entity).where(Entity.case_id == case_id))
        }
    assert stored["cert_cn"] == 2 and stored["http_body_hash"] == 306833
    assert stored["jarm"] == 427894 and stored["http_header"] is None


async def test_the_census_is_bounded_and_survives_a_failed_count(memory_app: Any) -> None:
    _, factory = memory_app
    case_id = await _case(factory)
    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    noise = load_noise_filter(REPO_ROOT / "config" / "noise")
    async with factory() as session:
        entities = list(await session.scalars(select(Entity).where(Entity.case_id == case_id)))
        roles = await token_roles(session, case_id)
    shodan = CountingShodan({"http.html_hash": 1}, fail="ssl.cert.issuer.cn")
    assert await run_census(factory, entities, specs, noise, roles, shodan, limit=1) == {}
    assert shodan.asked == ["ssl.cert.issuer.cn"]
    assert await run_census(factory, entities, specs, noise, roles, None, limit=4) == {}


async def test_the_digest_shows_the_facts_next_to_each_trait(memory_app: Any) -> None:
    _, factory = memory_app
    case_id = await _case(factory)
    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    noise = load_noise_filter(REPO_ROOT / "config" / "noise")
    async with factory() as session:
        entities = list(await session.scalars(select(Entity).where(Entity.case_id == case_id)))
        roles = await token_roles(session, case_id)
        hosts = await case_host_counts(session, case_id)
    available = {s.source: True for s in specs.values()}
    digest = build_digest(
        entities,
        specs,
        available,
        set(),
        noise,
        budget_credits=2,
        token_roles=roles,
        host_counts=hosts,
    )
    lines = {line.split(" | ")[1]: line for line in digest.text.splitlines() if " | " in line}
    assert "shodan_hosts=427894" in lines["jarm"] and "case_hosts=1" in lines["jarm"]
    cert = lines["x509_certificate"]
    assert "issuer=private" in cert and "ca_key_id=3e02a42599edc38d" in cert
    assert "role=issuer" in lines["cert_cn"] and "case_hosts=1" in lines["cert_cn"]
    # A recommendation the planner weighs, not a forced step (ADR-0007).
    assert "recommended:private-ca-issuer" in lines["cert_cn"]
    assert "recommended:" not in lines["http_body_hash"]
    assert ISSUER not in cert  # the issuer's name reaches the planner only as a cleared token
