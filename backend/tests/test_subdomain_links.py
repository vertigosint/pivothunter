"""Derived `subdomain_of` links and the noise-free `case_hosts` count (ADR-0008).

Real case 2026-11-13 (TraderTraitor): fa.grenight.com once resolved to 85.137.56.10, a host next
to the seed, but nothing tied fa.grenight.com to grenight.com, so the host fell in a cluster of
its own. And four Cloudflare addresses behind a domain showed as `case_hosts=5`."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select

from tia.contracts.transforms import TransformOutput
from tia.db.models import Case, Entity, Observation, RelationshipRow
from tia.graph.store import case_host_counts, merge_output

CDN = [{"category": "cdn", "provider": "cloudflare", "reason": "in a cloudflare range"}]


async def _new_case(factory: Any) -> uuid.UUID:
    case_id = uuid.uuid4()
    async with factory() as session:
        session.add(Case(id=case_id, title="t", tlp="AMBER"))
        await session.commit()
    return case_id


async def _merge(
    factory: Any,
    case_id: uuid.UUID,
    entities: list[dict[str, Any]],
    relationships: list[dict[str, Any]] | None = None,
    transform_id: str = "shodan.domain_dns_records",
) -> None:
    async with factory() as session:
        await merge_output(
            session,
            case_id=case_id,
            output=TransformOutput(entities=entities, relationships=relationships or []),
            source="shodan",
            transform_id=transform_id,
            query="test",
            strength="medium",
        )
        await session.commit()


def _domain(value: str, noise: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"type": "domain", "value": value, "attributes": {"noise": noise} if noise else {}}


async def _links(factory: Any, case_id: uuid.UUID) -> set[tuple[str, str]]:
    async with factory() as session:
        names = {
            e.id: e.value
            for e in await session.scalars(select(Entity).where(Entity.case_id == case_id))
        }
        rows = await session.scalars(
            select(RelationshipRow).where(
                RelationshipRow.case_id == case_id, RelationshipRow.type == "subdomain_of"
            )
        )
        return {(names[r.src_entity_id], names[r.dst_entity_id]) for r in rows}


async def test_a_subdomain_links_to_its_nearest_parent_in_the_case(memory_app: Any) -> None:
    _, factory = memory_app
    case_id = await _new_case(factory)
    await _merge(factory, case_id, [_domain("grenight.com")])
    await _merge(factory, case_id, [_domain("fa.grenight.com"), _domain("fa.fa.grenight.com")])
    assert await _links(factory, case_id) == {
        ("fa.grenight.com", "grenight.com"),
        ("fa.fa.grenight.com", "fa.grenight.com"),
    }
    # The edge keeps the producing pivot's provenance (so crt.sh names stay unclustered).
    async with factory() as session:
        obs = list(
            await session.scalars(
                select(Observation).where(
                    Observation.case_id == case_id, Observation.relationship_id.is_not(None)
                )
            )
        )
    assert {o.transform_id for o in obs} == {"shodan.domain_dns_records"}
    assert {o.source for o in obs} == {"shodan"}


async def test_a_parent_found_later_collects_its_subdomains(memory_app: Any) -> None:
    _, factory = memory_app
    case_id = await _new_case(factory)
    await _merge(factory, case_id, [_domain("fa.grenight.com"), _domain("other.example")])
    assert await _links(factory, case_id) == set()
    await _merge(factory, case_id, [_domain("grenight.com")])
    assert await _links(factory, case_id) == {("fa.grenight.com", "grenight.com")}


async def test_provider_zones_and_hoster_names_are_never_parents(memory_app: Any) -> None:
    _, factory = memory_app
    case_id = await _new_case(factory)
    ddns = [{"category": "shared_parent", "provider": "duckdns.org", "reason": "provider"}]
    rdns = [{"category": "shared_hostname", "provider": "shodan-count", "reason": "23967 hosts"}]
    await _merge(
        factory,
        case_id,
        [
            _domain("duckdns.org", ddns),
            _domain("actor.duckdns.org", ddns),  # under the provider's zone: no link to it
            _domain("c2.actor.duckdns.org", ddns),  # but the user's own subdomain still links
            _domain("vsys.host"),
            _domain("dedicated.vsys.host", rdns),  # a hoster's reverse DNS name
        ],
    )
    assert await _links(factory, case_id) == {("c2.actor.duckdns.org", "actor.duckdns.org")}


async def test_like_wildcards_in_a_name_match_nothing_else(memory_app: Any) -> None:
    _, factory = memory_app
    case_id = await _new_case(factory)
    await _merge(factory, case_id, [_domain("x.abc.com"), _domain("x.a-c.com")])
    await _merge(factory, case_id, [_domain("a_c.com"), _domain("%.com")])
    assert await _links(factory, case_id) == set()


async def test_case_hosts_leave_out_cdn_addresses(memory_app: Any) -> None:
    _, factory = memory_app
    case_id = await _new_case(factory)
    hosts = ["213.111.148.242", "104.21.34.87", "172.67.202.3"]
    await _merge(
        factory,
        case_id,
        [
            _domain("itcy-sysvalidatorit.shop"),
            {"type": "ipv4", "value": hosts[0], "attributes": {}},
            {"type": "ipv4", "value": hosts[1], "attributes": {"noise": CDN}},
            {"type": "ipv4", "value": hosts[2], "attributes": {"noise": CDN}},
        ],
        [{"type": "resolves_to", "src": "itcy-sysvalidatorit.shop", "dst": h} for h in hosts],
    )
    async with factory() as session:
        counts = await case_host_counts(session, case_id)
        shop = await session.scalar(
            select(Entity.id).where(
                Entity.case_id == case_id, Entity.value == "itcy-sysvalidatorit.shop"
            )
        )
    assert counts[shop] == 1
