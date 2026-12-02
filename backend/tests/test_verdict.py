"""Hunt outcome of a pivot case (T2.27): a URL seed brings its host, and the case says plainly
whether the seeds led to infrastructure (analyst 2026-11-30, case "Test Nico")."""

from __future__ import annotations

import re
import uuid
from typing import Any

import pytest
from httpx import AsyncClient

from tests.conftest import login
from tests.test_runs import FakeSource, crtsh_result, wire
from tia.cases.iocs import detect, url_host_seed
from tia.cases.verdict import CONTEXT_TYPES, SeedFacts, compute_verdict, footprint
from tia.contracts.sources import SourceResult
from tia.engine.runs import RunStatus, execute_run


def _facts(**overrides: Any) -> SeedFacts:
    base: dict[str, Any] = {
        "id": "s1",
        "type": "domain",
        "value": "example.com",
        "entity_ids": ("s1",),
        "lookups": 3,
        "linked": {},
        "blocked": False,
    }
    return SeedFacts(**{**base, **overrides})


# --- pure rules ----------------------------------------------------------------------------------


def test_footprint_tells_context_from_infrastructure() -> None:
    assert footprint({}) == "none"
    assert footprint({"registrar": 1, "nameserver": 2}) == "context_only"
    assert footprint({"asn": 1, "netblock": 1}) == "context_only"
    assert footprint({"registrar": 1, "ipv4": 1}) == "infrastructure"
    assert footprint({"x509_certificate": 0}) == "none"  # a zero count is no link
    assert "ipv4" not in CONTEXT_TYPES and "x509_certificate" not in CONTEXT_TYPES


@pytest.mark.parametrize(
    ("seeds", "clusters", "kind", "tone"),
    [
        ([_facts(lookups=0)], [], "pending", "neutral"),
        ([], [], "pending", "neutral"),
        ([_facts()], [], "no_infrastructure", "negative"),
        ([_facts(linked={"registrar": 1})], [], "registration_only", "weak"),
        ([_facts(linked={"ipv4": 2})], [], "infrastructure", "positive"),
        ([_facts(linked={"ipv4": 2})], ["low", "high"], "clusters", "positive"),
        # Low clusters only: links by rule, not yet a true positive (ruled 2026-12-01, #80).
        ([_facts(linked={"ipv4": 2})], ["low", "low"], "infrastructure", "positive"),
        ([_facts(linked={"ipv4": 2})], ["moderate"], "clusters", "positive"),
        ([_facts(blocked=True, linked={"asn": 1})], [], "known_benign", "negative"),
        # One seed real, one empty: the case found infrastructure.
        ([_facts(), _facts(id="s2", linked={"ipv4": 1})], [], "infrastructure", "positive"),
        # One seed on a warning list, the other empty: not every seed is benign.
        ([_facts(blocked=True), _facts(id="s2")], [], "no_infrastructure", "negative"),
    ],
)
def test_verdict_rules(seeds: list[SeedFacts], clusters: list[str], kind: str, tone: str) -> None:
    verdict = compute_verdict(seeds, clusters).as_dict()
    assert verdict["kind"] == kind and verdict["tone"] == tone
    assert verdict["indicative"] is True
    assert verdict["headline"] and verdict["explanation"] and verdict["next_step"]


def test_verdict_counts_and_top_confidence() -> None:
    verdict = compute_verdict(
        [_facts(lookups=0), _facts(id="s2", linked={"ipv4": 1})], ["low", "moderate"]
    ).as_dict()
    assert verdict["top_confidence"] == "moderate" and verdict["clusters"] == 2
    assert verdict["seeds_unchecked"] == 1 and verdict["lookups"] == 3
    assert verdict["footprints"] == {"infrastructure": 1, "context_only": 0, "none": 1}


def test_false_positive_says_so_plainly() -> None:
    verdict = compute_verdict([_facts()], []).as_dict()
    assert "No infrastructure found" in verdict["headline"]
    assert "false positive" in verdict["headline"]
    assert "not proof" in verdict["explanation"]  # passive sources only
    assert verdict["caveat"] is None


def test_a_url_whose_host_was_never_checked_is_flagged() -> None:
    """A case seeded before T2.27 holds the URL alone: urlscan said nothing, but nobody looked
    at the host's registration or DNS, so the false positive is not established."""
    url = _facts(type="url", value="https://x.example/", lookups=1)
    verdict = compute_verdict([url], []).as_dict()
    assert verdict["kind"] == "no_infrastructure"
    assert verdict["caveat"] and "never checked" in verdict["caveat"]
    with_host = compute_verdict([_facts(type="url", host="x.example")], []).as_dict()
    assert with_host["caveat"] is None


# --- URL host ------------------------------------------------------------------------------------


def test_a_url_seed_brings_its_host() -> None:
    host = url_host_seed(detect("https://www.Example.com/login?x=1"))
    assert host is not None and (host.type, host.normalised_value) == ("domain", "www.example.com")
    assert host.attributes["from_seed_url"] is True
    ip = url_host_seed(detect("http://203.0.113.7:8000/files/ovl.exe"))
    assert ip is not None and (ip.type, ip.normalised_value) == ("ipv4", "203.0.113.7")
    internal = url_host_seed(detect("http://10.0.0.5:8080/admin"))
    assert internal is not None and internal.attributes.get("non_routable") is True
    assert url_host_seed(detect("example.com")) is None


async def _case(client: AsyncClient, h: dict[str, str], text: str, kind: str = "pivot") -> str:
    case_id = (
        await client.post("/api/v1/cases", json={"title": "verdict", "kind": kind}, headers=h)
    ).json()["id"]
    if kind == "pivot":
        await client.post(f"/api/v1/cases/{case_id}/seeds", json={"text": text}, headers=h)
    return str(case_id)


async def test_import_adds_the_host_once(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    wire(app, factory, {})
    h = {"x-csrf-token": await login(client, app)}
    case_id = (await client.post("/api/v1/cases", json={"title": "u"}, headers=h)).json()["id"]
    text = "hxxps://www.todaycamille[.]example/ www.todaycamille.example"
    imported = await client.post(f"/api/v1/cases/{case_id}/seeds", json={"text": text}, headers=h)
    added = imported.json()["added"]
    assert [(s["type"], s["value"]) for s in added] == [
        ("url", "https://www.todaycamille.example/"),
        ("domain", "www.todaycamille.example"),
    ]
    # Pasted again: the URL is reported as already there, its host is not reported twice.
    again = await client.post(f"/api/v1/cases/{case_id}/seeds", json={"text": text}, headers=h)
    assert len(again.json()["already_in_case"]) == 2 and again.json()["added"] == []
    entities = (await client.get(f"/api/v1/cases/{case_id}/entities")).json()
    assert all(e["attributes"]["seed"] is True for e in entities) and len(entities) == 2


# --- end to end ----------------------------------------------------------------------------------


async def _pivot(client: AsyncClient, h: dict[str, str], deps: Any, case_id: str) -> None:
    entities = (await client.get(f"/api/v1/cases/{case_id}/entities")).json()
    domain = next(e for e in entities if e["type"] == "domain")
    created = await client.post(
        f"/api/v1/cases/{case_id}/runs",
        json={"entity_id": domain["id"], "transform_id": "crtsh.domain_to_certs"},
        headers=h,
    )
    assert await execute_run(uuid.UUID(created.json()["id"]), deps) is RunStatus.COMPLETED


def _sentences(markdown: str) -> int:
    body = markdown.split("\n# ", 1)[1].split("\n", 1)[1].split("\n---\n", 1)[0]
    text = re.sub(r"\[E:\d+\]|\*\*", "", body)
    return len([s for s in re.split(r"(?<=[.!?])\s+", text.strip()) if s.strip()])


async def test_a_url_that_leads_nowhere_reads_as_a_false_positive(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    empty = FakeSource("crtsh", SourceResult(entities=[], relationships=[]))
    deps, _ = wire(app, factory, {"crtsh": empty})
    h = {"x-csrf-token": await login(client, app)}
    case_id = await _case(client, h, "https://nothing-here.example/")

    before = (await client.get(f"/api/v1/cases/{case_id}/graph")).json()["verdict"]
    assert before["kind"] == "pending" and before["seeds_total"] == 1  # URL + host = one seed

    await _pivot(client, h, deps, case_id)
    verdict = (await client.get(f"/api/v1/cases/{case_id}/graph")).json()["verdict"]
    assert verdict["kind"] == "no_infrastructure"
    seed = verdict["seeds"][0]
    assert seed["type"] == "url" and seed["host"] == "nothing-here.example"
    assert seed["footprint"] == "none" and seed["lookups"] == 1

    texts = {}
    for template in ("infra_assessment", "infra_executive_summary"):
        exported = await client.post(
            f"/api/v1/cases/{case_id}/reports", json={"template_id": template}, headers=h
        )
        assert exported.status_code == 201, exported.text
        texts[template] = exported.json()["markdown"]
    full, summary = texts["infra_assessment"], texts["infra_executive_summary"]
    assert "## Hunt outcome: No infrastructure found: likely false positive" in full
    assert "hxxps[:]//nothing-here[.]example/ (host nothing-here[.]example)" in full
    assert "Run an assessment of the clusters" not in full  # there is none to assess
    assert "Close the case as a likely false positive" in full
    assert "**Key judgment** (computed signals, indicative): No infrastructure found" in summary
    assert "assess the clusters" not in summary
    assert _sentences(summary) <= 5


async def test_a_url_whose_host_has_certificates_reads_as_real(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    deps, _ = wire(app, factory, {"crtsh": FakeSource("crtsh", crtsh_result())})
    h = {"x-csrf-token": await login(client, app)}
    case_id = await _case(client, h, "https://example.com/login")
    await _pivot(client, h, deps, case_id)
    verdict = (await client.get(f"/api/v1/cases/{case_id}/graph")).json()["verdict"]
    assert verdict["kind"] == "infrastructure" and verdict["tone"] == "positive"
    assert verdict["seeds"][0]["linked"].get("x509_certificate", 0) > 0
    assert "subdomain_of" not in verdict["seeds"][0]["linked"]  # derived links never count


async def test_other_case_kinds_have_no_verdict(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    wire(app, factory, {})
    h = {"x-csrf-token": await login(client, app)}
    case_id = await _case(client, h, "", kind="framework")
    assert (await client.get(f"/api/v1/cases/{case_id}/graph")).json()["verdict"] is None


def test_a_low_cluster_is_not_called_a_true_positive() -> None:
    verdict = compute_verdict([_facts(linked={"x509_certificate": 1})], ["low"]).as_dict()
    assert verdict["kind"] == "infrastructure"
    assert "true positive" not in verdict["headline"].lower()
    assert verdict["clusters"] == 1 and verdict["top_confidence"] == "low"


def test_a_seed_on_a_cloud_address_carries_the_tenant_caveat() -> None:
    cloud = _facts(type="ipv4", value="198.51.100.7", linked={"domain": 1}, shared=True)
    verdict = compute_verdict([cloud], ["moderate"]).as_dict()
    assert verdict["kind"] == "clusters"
    assert verdict["caveat"] and "another tenant" in verdict["caveat"]
    assert verdict["seeds"][0]["shared"] is True
    # Nothing found on it: the caveat is about what it serves, so it is not given.
    empty = compute_verdict([_facts(type="ipv4", value="198.51.100.7", shared=True)], [])
    assert empty.as_dict()["caveat"] is None
    # Not on a shared range: no caveat.
    assert compute_verdict([_facts(linked={"ipv4": 1})], []).as_dict()["caveat"] is None


def test_shared_address_reads_todays_cloud_ranges() -> None:
    from types import SimpleNamespace

    from tia.cases.verdict import shared_address
    from tia.config.settings import REPO_ROOT
    from tia.engine.noise.filter import load_noise_filter

    shared = shared_address(load_noise_filter(REPO_ROOT / "config" / "noise"))
    # 1.178.1.0/24 is in config/noise/ranges/aws_ec2.txt (generated by `tia noise sync`).
    cloud = SimpleNamespace(type="ipv4", value="1.178.1.10", attributes={})
    elsewhere = SimpleNamespace(type="ipv4", value="198.51.100.7", attributes={})
    assert shared(cloud) is True  # type: ignore[arg-type]
    assert shared(elsewhere) is False  # type: ignore[arg-type]
    assert shared_address(None)(cloud) is False  # type: ignore[arg-type]
