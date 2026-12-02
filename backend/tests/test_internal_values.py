"""Code review F-012: values of the analyst's own network never reach a third-party source."""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient

from tests.conftest import login
from tests.test_runs import FakeSource, parse_sse, wire
from tia.contracts.sources import SourceResult
from tia.engine.pivot import execute_pivot
from tia.engine.playbook import Playbook
from tia.engine.runs import RunStatus, execute_run
from tia.trust.internal import REASON, internal_reason


@pytest.mark.parametrize(
    ("etype", "value"),
    [
        ("ipv4", "10.1.2.3"),
        ("ipv4", "172.16.0.1"),
        ("ipv4", "172.31.255.254"),
        ("ipv4", "192.168.1.10"),
        ("ipv4", "100.64.0.1"),  # CGNAT
        ("ipv4", "127.0.0.1"),
        ("ipv4", "169.254.1.1"),
        ("ipv4", "0.0.0.0"),
        ("ipv4", "224.0.0.251"),
        ("ipv6", "::1"),
        ("ipv6", "fe80::1"),
        ("ipv6", "fd12:3456::1"),  # unique local
        ("ipv6", "::ffff:10.0.0.1"),  # IPv4-mapped private
        ("domain", "dc01.corp.internal"),
        ("domain", "printer.local"),
        ("domain", "NAS.Home.Arpa."),
        ("domain", "localhost"),
        ("mx", "mail.internal"),
        ("nameserver", "ns1.lab.local"),
        ("email", "admin@intranet.internal"),
        ("email", "root@[10.0.0.5]"),
        ("url", "http://10.0.0.5:8080/admin"),
        ("url", "https://wiki.corp.internal/page"),
        ("url", "http://[fd00::1]/"),
    ],
)
def test_internal_values_are_recognised(etype: str, value: str) -> None:
    assert internal_reason(etype, value) == REASON


@pytest.mark.parametrize(
    ("etype", "value"),
    [
        ("ipv4", "8.8.8.8"),
        ("ipv4", "172.32.0.1"),  # just outside 172.16/12
        ("ipv4", "100.128.0.1"),  # just outside 100.64/10
        # Documentation ranges stand in for real hosts in the frozen eval worlds.
        ("ipv4", "192.0.2.10"),
        ("ipv4", "198.51.100.7"),
        ("ipv4", "203.0.113.9"),
        ("ipv6", "2001:db8::1"),
        ("ipv6", "2606:4700::1111"),
        ("domain", "evil.example.com"),
        ("domain", "a.invalid"),
        ("domain", "local.example.com"),  # "local" as a label, not the suffix
        ("domain", "internalsite.com"),
        ("email", "ops@evil.example.com"),
        ("url", "https://evil.example.com/local"),
        ("x509_certificate", "e47c6acb33bd038c9df7f773e3422d85f8b9eecd"),
        ("cert_cn", "nightjar.local"),  # a token, not an address: never pivots to a lookup of it
        ("url", "http://[not-an-ip/"),  # malformed: left to the URL validators
    ],
)
def test_public_and_documentation_values_pass(etype: str, value: str) -> None:
    assert internal_reason(etype, value) is None


class _Transform:
    """Fails the test if the pivot reaches the transform."""

    id = "censys.ip_host"

    async def run_with_provenance(self, *_: Any) -> Any:
        raise AssertionError("an internal value reached a source")


class _Noise:
    def blocked(self, *_: Any) -> None:
        return None


async def test_execute_pivot_refuses_internal_values_for_every_caller() -> None:
    entity = {"type": "ipv4", "value": "10.1.2.3", "attributes": {}}
    outcome = await execute_pivot(_Transform(), entity, "cli", _Noise())  # type: ignore[arg-type]
    assert outcome.skipped_reason == REASON and not outcome.expanded


async def test_manual_run_on_an_internal_ip_is_refused(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    censys = FakeSource("censys", SourceResult(entities=[], relationships=[]))
    wire(app, factory, {"censys": censys})
    h = {"x-csrf-token": await login(client, app)}
    case_id = (await client.post("/api/v1/cases", json={"title": "internal"}, headers=h)).json()[
        "id"
    ]
    await client.post(f"/api/v1/cases/{case_id}/seeds", json={"text": "10.1.2.3"}, headers=h)
    entity = (await client.get(f"/api/v1/cases/{case_id}/entities")).json()[0]
    assert entity["attributes"]["non_routable"] is True  # kept and flagged at intake

    created = await client.post(
        f"/api/v1/cases/{case_id}/runs",
        json={"entity_id": entity["id"], "transform_id": "censys.ip_host"},
        headers=h,
    )
    assert created.status_code == 422
    assert "internal network value" in created.json()["detail"]
    assert censys.calls == 0


async def test_playbook_skips_internal_ips_without_calling_the_source(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, factory = memory_app
    censys = FakeSource("censys", SourceResult(entities=[], relationships=[]))
    deps, _ = wire(app, factory, {"censys": censys})
    h = {"x-csrf-token": await login(client, app)}
    case_id = (await client.post("/api/v1/cases", json={"title": "mixed"}, headers=h)).json()["id"]
    await client.post(
        f"/api/v1/cases/{case_id}/seeds", json={"text": "5.6.7.8 192.168.1.10"}, headers=h
    )
    mini = {
        "mini": Playbook.model_validate(
            {
                "id": "mini",
                "title": "Mini lookup playbook",
                "description": "one paid lookup per IP",
                "steps": [{"transform": "censys.ip_host"}],
            }
        )
    }
    monkeypatch.setattr("tia.engine.playbook.load_playbooks", lambda *a, **k: mini)
    monkeypatch.setattr("tia.api.routes.playbook_routes.load_playbooks", lambda *a, **k: mini)
    created = await client.post(
        f"/api/v1/cases/{case_id}/playbooks/mini/runs",
        json={"budget": {"max_api_credits": 5, "max_nodes": 300}},
        headers=h,
    )
    assert created.status_code == 202
    run_id = uuid.UUID(created.json()["id"])
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED

    sent = [str(q.params) for q in censys.queries]
    assert len(sent) == 1 and "5.6.7.8" in sent[0]  # only the public address left
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    skip = next(e[2] for e in events if e[1] == "pivot_skipped")
    assert skip["reason"] == REASON and skip["retryable"] is False
