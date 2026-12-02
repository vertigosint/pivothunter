"""Composite queries (T1.17.a): fuzzing proves values cannot alter query structure; entity refs;
preview and search runs through the API."""

from __future__ import annotations

import json
import random
import re
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from pydantic import ValidationError
from sqlalchemy import func, select

from tests.conftest import login
from tests.test_runs import RecordingDispatcher, seed, wire
from tia.engine.query import SHODAN_FIELDS, Clause, CompositeQuery, QueryError, render, resolve
from tia.engine.runs import RunStatus, execute_run
from tia.gateway.sources.shodan.client import FILTERS, TEXT_FIELD, ShodanSourceClient, render_clause

FIXTURES = Path(__file__).parent / "fixtures" / "shodan"
KEY = "TestShodanKey0000000000000000000"

# --- fuzzing --------------------------------------------------------------------------------

HOSTILE_PARTS = [
    '"',
    "\\",
    " ",
    "  ",
    ":",
    ",",
    "-",
    "+",
    "OR",
    "AND",
    "port:22",
    'org:"x"',
    "\n",
    "\r",
    "\t",
    "\x00",
    "\x7f",
    "é",
    "ʼ",
    "‮",
    "​",
    "'",
    "(",
    ")",
    "*",
    "?",
    "&key=",
    "%22",
    "0",
    "443",
    "AS13335",
    "8.8.8.0/24",
    "a" * 70,
    "ff" * 20,
    "1" * 12,
    "-2091072850",
]
# A rendered token: optional `-`, then either `field:value` or, for the full-text pseudo-field
# `text`, the bare quoted phrase. A quoted value has no quotes or backslashes inside; an unquoted
# value has no whitespace or quotes.
TOKEN_RE = re.compile(
    r'^-?(?:(?P<field>[a-z0-9_.]+):)?(?P<value>"[^"\\\x00-\x1f\x7f]{1,128}"|[^\s"\\]+)$'
)


def _hostile(rng: random.Random) -> str:
    return "".join(rng.choice(HOSTILE_PARTS) for _ in range(rng.randint(1, 5)))


def _tokens(query: str) -> list[str]:
    """Split a rendered query the way Shodan does: on whitespace outside double quotes."""
    out, current, quoted = [], "", False
    for ch in query:
        if ch == '"':
            quoted = not quoted
        if ch.isspace() and not quoted:
            if current:
                out.append(current)
            current = ""
            continue
        current += ch
    assert not quoted, f"unbalanced quotes in {query!r}"
    if current:
        out.append(current)
    return out


def test_fuzz_values_cannot_alter_query_structure() -> None:
    rng = random.Random(20261031)
    fields = sorted(FILTERS)
    accepted = rejected = 0
    for _ in range(6000):
        n = rng.randint(1, 4)
        clauses: list[list[Any]] = []
        for _ in range(n):
            field = rng.choice(fields)
            op = rng.choice(["eq", "eq", "neq"])
            clauses.append([field, _hostile(rng), op])
        clauses[0][2] = "eq"  # at least one positive clause
        try:
            query = render(clauses)  # type: ignore[arg-type]
        except QueryError:
            rejected += 1
            continue
        accepted += 1
        tokens = _tokens(query)
        assert len(tokens) == n, (clauses, query)  # one token per clause, never more
        for token, (field, _, op) in zip(tokens, clauses, strict=True):
            match = TOKEN_RE.match(token)
            assert match, (token, query)
            if field == TEXT_FIELD:
                # T2.18.d: the full-text pseudo-field renders as the bare quoted phrase
                assert match["field"] is None and token == match["value"]
            else:
                assert match["field"] == field  # the value never changed the field
            assert token.startswith("-") == (op == "neq")
    assert rejected > 0 and accepted > 0  # the fuzzer exercised both paths


@pytest.mark.parametrize("field", sorted(FILTERS))
def test_every_field_rejects_breakout_values(field: str) -> None:
    for hostile in ['x" port:22', 'a\\"b', "x\nport:22", "", "\x00", "a" * 300]:
        with pytest.raises(ValueError):
            rendered = render_clause([field, hostile])
            # Values a field accepts must still be a single well-formed token.
            assert TOKEN_RE.match(rendered) and len(_tokens(rendered)) == 1
            raise ValueError("accepted safely")


def test_operators() -> None:
    assert render([["ssl.jarm", "a" * 62, "eq"], ["org", "Cloudflare, Inc.", "neq"]]) == (
        f'ssl.jarm:{"a" * 62} -org:"Cloudflare, Inc."'
    )
    assert render_clause(["port", ["443", 8443, "443"], "in"]) == "port:443,8443"
    for bad in (
        [["org", "x", "neq"]],  # exclusions only
        [["asn", ["AS1", "AS2"], "in"]],  # list on a non-list field
        [["port", ["1"] * 11, "in"]],
        [["port", [], "in"]],
        [["port", "443", "gte"]],
    ):
        with pytest.raises(QueryError):
            render(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "clause",
    [
        {"field": "org"},  # no value
        {"field": "org", "value": "x", "entity_id": str(uuid.uuid4())},  # two sources
        {"field": "port", "op": "in", "value": "443"},  # `in` needs values
        {"field": "port", "values": ["443"]},  # values need `in`
        {"field": "Org; drop", "value": "x"},
        {"field": "org", "value": "x", "extra": 1},
    ],
)
def test_clause_model_rejects(clause: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Clause.model_validate(clause)


def test_every_composite_field_has_a_validator() -> None:
    assert set(SHODAN_FIELDS) <= set(FILTERS)


# --- Modat MQL (T2.21) ------------------------------------------------------------------------


def test_modat_fuzz_values_cannot_alter_query_structure() -> None:
    """Every accepted Modat render parses back (TIA's own MQL parser) into exactly the clauses
    it was built from: a value can never add a clause, change a field or flip a negation."""
    from tia.engine.query_native import parse_native
    from tia.gateway.sources.modat.client import FIELDS as MODAT_FIELDS

    rng = random.Random(20261121)
    fields = sorted(MODAT_FIELDS)
    accepted = rejected = 0
    for _ in range(6000):
        n = rng.randint(1, 4)
        clauses: list[list[Any]] = []
        for _ in range(n):
            field = rng.choice(fields)
            # T2.25.c2: regex and comparisons too (most hostile values are refused)
            op = rng.choice(["eq", "eq", "neq", "exact", "regex", "gt", "lte"])
            clauses.append([field, _hostile(rng), op])
        clauses[0][2] = "eq"  # at least one positive clause
        try:
            query = render(clauses, "modat")  # type: ignore[arg-type]
        except QueryError:
            rejected += 1
            continue
        accepted += 1
        parsed = parse_native(query, source="modat").query.clauses
        assert [(c.field, c.op) for c in parsed] == [(f, o) for f, _, o in clauses], query
    assert rejected > 0 and accepted > 0


def test_modat_every_field_rejects_breakout_values() -> None:
    from tia.gateway.sources.modat.client import FIELDS as MODAT_FIELDS
    from tia.gateway.sources.modat.client import render_clause as modat_clause

    for field in MODAT_FIELDS:
        for hostile in ['x" or port=22', 'a\\"b', "x\nport=22", "", "\x00", "a" * 300]:
            with pytest.raises(ValueError):
                modat_clause([field, hostile])


def test_modat_entity_extractors() -> None:
    """Modat expects the bare SHA-256 of a body (Censys/Modat store `sha256:<hex>`) and the
    certificate SHA-256 from its attributes; Shodan's mmh3 body hashes cannot fill the field."""
    from tia.db.models import Entity
    from tia.engine.query import FIELD_MAPS

    fields = FIELD_MAPS["modat"]
    body = Entity(type="http_body_hash", value="sha256:" + "a" * 64)
    assert fields["http.body_sha256"][1]["http_body_hash"](body) == "a" * 64
    with pytest.raises(QueryError, match="mmh3"):
        fields["http.body_sha256"][1]["http_body_hash"](Entity(type="http_body_hash", value="-12"))
    cert = Entity(type="x509_certificate", value="crtsh:1", attributes={"sha256": "b" * 64})
    assert fields["tls.fingerprint_sha256"][1]["x509_certificate"](cert) == "b" * 64
    assert "cert_cn" in fields["tls.issuer.common_name"][1]
    assert "cert_org" in fields["tls.subject.organization"][1]


# --- entity references ----------------------------------------------------------------------


async def test_entity_references_resolve_server_side(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    wire(app, factory, {})
    h = {"x-csrf-token": await login(client, app)}
    case_id, ip_id = await seed(client, h, "198.51.100.7")
    other_case, other_id = await seed(client, h, "203.0.113.9")
    async with factory() as session:
        q = CompositeQuery(clauses=[Clause(field="net", entity_id=uuid.UUID(ip_id))])
        assert await resolve(q, session, uuid.UUID(case_id)) == [("net", "198.51.100.7/32", "eq")]
        for bad in (
            Clause(field="net", entity_id=uuid.UUID(other_id)),  # other case
            Clause(field="ssl.jarm", entity_id=uuid.UUID(ip_id)),  # wrong type
            Clause(field="vuln", value="x"),  # not in the composite catalog
        ):
            with pytest.raises(QueryError):
                await resolve(CompositeQuery(clauses=[bad]), session, uuid.UUID(case_id))


# --- API: preview + search run --------------------------------------------------------------


def shodan_client(total: int, seen: list[str]) -> ShodanSourceClient:
    host = json.loads((FIXTURES / "host_8.8.8.8.json").read_text(encoding="utf-8"))
    count = {"total": total, "facets": {"org": [{"value": "Google LLC", "count": total}]}}
    search = {"total": total, "matches": host["data"]}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        assert request.url.params["key"] == KEY
        body = count if request.url.path.endswith("/count") else search
        return httpx.Response(200, content=json.dumps(body).encode())

    return ShodanSourceClient(
        KEY,
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        min_interval_seconds=0,
        retry_base_delay=0,
    )


QUERY = {
    "clauses": [
        {"field": "http.title", "value": "Login portal"},
        {"field": "port", "op": "in", "values": [443, 8443]},
    ]
}


async def test_preview_and_search_within_one_page(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    seen: list[str] = []
    deps, dispatcher = wire(app, factory, {"shodan": shodan_client(3, seen)})
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")

    catalog = (await client.get("/api/v1/queries/catalog")).json()
    assert catalog["available"] is True and catalog["search_limit"] == 100
    assert any(f["name"] == "http.title" for f in catalog["fields"])

    preview = await client.post(
        f"/api/v1/cases/{case_id}/queries/preview", json={"query": QUERY}, headers=h
    )
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert body["query"] == 'http.title:"Login portal" port:443,8443'
    assert body["total"] == 3 and body["search_allowed"] is True
    assert seen == ["/shodan/host/count"]  # preview is a free count only

    run = await client.post(
        f"/api/v1/cases/{case_id}/queries/search", json={"query": QUERY}, headers=h
    )
    assert run.status_code == 202 and run.json()["mode"] == "query"
    run_id = uuid.UUID(run.json()["id"])
    assert isinstance(dispatcher, RecordingDispatcher) and dispatcher.run_ids == [run_id]
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    events = (await client.get(f"/api/v1/runs/{run_id}/events")).json()
    assert [e["event_type"] for e in events] == [
        "wave_started",
        "pivot_planned",
        "pivot_executing",
        "pivot_result",
        "budget_update",
        "run_completed",
    ]
    assert events[3]["data"]["credits"] == 1 and events[3]["data"]["new_entities"] > 0
    assert seen[-2:] == ["/shodan/host/count", "/shodan/host/search"]
    graph = (await client.get(f"/api/v1/cases/{case_id}/graph")).json()
    assert any(e["value"] == "8.8.8.8" for e in graph["entities"])

    # The same search again is served from the cache: no request, so no credit charged to the
    # run (code review 2026-11-30: it used to spend the run's credit budget for nothing).
    again = await client.post(
        f"/api/v1/cases/{case_id}/queries/search", json={"query": QUERY}, headers=h
    )
    rerun_id = uuid.UUID(again.json()["id"])
    assert await execute_run(rerun_id, deps) is RunStatus.COMPLETED
    rerun = (await client.get(f"/api/v1/runs/{rerun_id}/events")).json()
    result = next(e for e in rerun if e["event_type"] == "pivot_result")
    assert result["data"]["credits"] == 0
    assert seen.count("/shodan/host/search") == 1


async def test_native_query_goes_through_the_same_gate(
    client: AsyncClient, memory_app: Any
) -> None:
    """T2.18.d: the analyst may write Shodan native syntax; it is parsed, validated and
    re-rendered exactly like the agent's, and the run event records the canonical query plus
    each literal's origin (analyst / entity_ref), never raw source text."""
    app, factory = memory_app
    seen: list[str] = []
    deps, _ = wire(app, factory, {"shodan": shodan_client(3, seen)})
    h = {"x-csrf-token": await login(client, app)}
    case_id, entity_id = await seed(client, h, "example.com")

    preview = await client.post(
        f"/api/v1/cases/{case_id}/queries/preview",
        json={"native": 'ssl:"Mythic" port:443,8443 "ssh"'},
        headers=h,
    )
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert body["query"] == 'ssl:"Mythic" port:443,8443 "ssh"'  # canonical render
    assert body["total"] == 3 and body["search_allowed"] is True
    assert seen == ["/shodan/host/count"]

    # hostile native strings are refused with a short, safe message (allowed filters named,
    # values never echoed)
    for bad in ["foo:bar", '"unterminated', "port:22 " * 9, "a" * 3000, '-"ssh"', "org:a,b"]:
        r = await client.post(
            f"/api/v1/cases/{case_id}/queries/preview", json={"native": bad}, headers=h
        )
        assert r.status_code == 422, bad
        assert len(r.json()["detail"]) < 1200 and "exfiltrate" not in r.json()["detail"]
    assert (
        await client.post(
            f"/api/v1/cases/{case_id}/queries/preview",
            json={"native": "port:443", "query": QUERY},
            headers=h,
        )
    ).status_code == 422  # exactly one of query / native
    assert (
        await client.post(f"/api/v1/cases/{case_id}/queries/preview", json={}, headers=h)
    ).status_code == 422

    run = await client.post(
        f"/api/v1/cases/{case_id}/queries/search",
        json={"native": 'http.title:"Login portal" port:443'},
        headers=h,
    )
    assert run.status_code == 202
    await execute_run(uuid.UUID(run.json()["id"]), deps)
    events = (await client.get(f"/api/v1/runs/{run.json()['id']}/events")).json()
    planned = next(e for e in events if e["event_type"] == "pivot_planned")
    assert planned["data"]["query"] == 'http.title:"Login portal" port:443'
    assert planned["data"]["literals"] == [
        {"field": "http.title", "op": "eq", "origin": "analyst"},
        {"field": "port", "op": "eq", "origin": "analyst"},
    ]

    # a structured query with an entity reference records entity_ref for that literal
    run2 = await client.post(
        f"/api/v1/cases/{case_id}/queries/search",
        json={"query": {"clauses": [{"field": "hostname", "entity_id": entity_id}]}},
        headers=h,
    )
    assert run2.status_code == 202
    await execute_run(uuid.UUID(run2.json()["id"]), deps)
    events2 = (await client.get(f"/api/v1/runs/{run2.json()['id']}/events")).json()
    planned2 = next(e for e in events2 if e["event_type"] == "pivot_planned")
    assert planned2["data"]["query"] == "hostname:example.com"
    assert planned2["data"]["literals"] == [
        {"field": "hostname", "op": "eq", "origin": "entity_ref"}
    ]


async def test_native_censys_query_preview_and_search(client: AsyncClient, memory_app: Any) -> None:
    """T2.18.f: CenQL native syntax through the same gate. The preview only parses and returns
    the canonical render (Censys has no free count, no network call); the search run needs
    confirm_credits, spends one probe, and records the literal origins."""
    from tia.gateway.sources.censys.client import CensysSourceClient

    seen_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_bodies.append(json.loads(request.content))
        return httpx.Response(
            200,
            content=json.dumps(
                {"result": {"hits": [], "total_hits": 3, "next_page_token": None}}
            ).encode(),
        )

    censys = CensysSourceClient(
        "censysTestToken000000000000000000000000",
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        min_interval_seconds=0,
        retry_base_delay=0,
    )
    app, factory = memory_app
    deps, _ = wire(app, factory, {"shodan": shodan_client(3, []), "censys": censys})
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")

    preview = await client.post(
        f"/api/v1/cases/{case_id}/queries/preview",
        json={
            "native": 'host.services.port = "22" and host.location.country_code: "FR"',
            "source": "censys",
        },
        headers=h,
    )
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert body["query"] == 'host.services.port = "22" and host.location.country_code: "FR"'
    assert body["total"] is None and body["search_allowed"] is False
    assert seen_bodies == []  # no count exists on Censys: the preview made no network call

    refused = await client.post(
        f"/api/v1/cases/{case_id}/queries/preview",
        json={"native": "host.ip: 1.1.1.1 or host.services.port: 22", "source": "censys"},
        headers=h,
    )
    assert refused.status_code == 422 and "`or`" in refused.json()["detail"]

    no_confirm = await client.post(
        f"/api/v1/cases/{case_id}/queries/search",
        json={"native": "host.services.port: 22", "source": "censys"},
        headers=h,
    )
    assert no_confirm.status_code == 422 and "confirm" in no_confirm.json()["detail"]
    assert seen_bodies == []

    run = await client.post(
        f"/api/v1/cases/{case_id}/queries/search",
        json={"native": "host.services.port: 22", "source": "censys", "confirm_credits": True},
        headers=h,
    )
    assert run.status_code == 202 and run.json()["mode"] == "query"
    await execute_run(uuid.UUID(run.json()["id"]), deps)
    events = (await client.get(f"/api/v1/runs/{run.json()['id']}/events")).json()
    planned = next(e for e in events if e["event_type"] == "pivot_planned")
    assert planned["data"]["query"] == "host.services.port: 22"
    assert planned["data"]["literals"] == [
        {"field": "host.services.port", "op": "eq", "origin": "analyst"}
    ]
    assert seen_bodies and seen_bodies[0]["query"] == "host.services.port: 22"  # one probe


async def test_native_urlscan_query_preview_and_search(
    client: AsyncClient, memory_app: Any
) -> None:
    """T2.18.g: urlscan query-string syntax through the same gate. Preview renders canonically
    without a network call (urlscan has no free count); the search run spends one request of the
    daily quota and records the literal origins."""
    from tia.gateway.sources.urlscan.client import UrlscanSourceClient

    seen: list[str] = []
    fixture = Path(__file__).parent / "fixtures" / "urlscan" / "search_domain_example_com.json"
    data = json.loads(fixture.read_text(encoding="utf-8"))
    data["total"] = 3
    data["has_more"] = False

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, content=json.dumps(data).encode())

    urlscan = UrlscanSourceClient(
        "urlscan-test-key-not-real",
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        min_interval_seconds=0,
        retry_base_delay=0,
    )
    app, factory = memory_app
    deps, _ = wire(app, factory, {"shodan": shodan_client(3, []), "urlscan": urlscan})
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")

    preview = await client.post(
        f"/api/v1/cases/{case_id}/queries/preview",
        json={
            "native": 'page.domain:"example.com" AND NOT domain:"cdn.example"',
            "source": "urlscan",
        },
        headers=h,
    )
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert body["query"] == 'page.domain:"example.com" AND NOT domain:"cdn.example"'
    assert body["total"] is None and body["search_allowed"] is False
    assert seen == []  # no free count on urlscan: the preview made no network call

    refused = await client.post(
        f"/api/v1/cases/{case_id}/queries/preview",
        json={"native": 'domain:"a.example" or page.ip:1.1.1.1', "source": "urlscan"},
        headers=h,
    )
    assert refused.status_code == 422 and "UPPER-CASE" in refused.json()["detail"]

    run = await client.post(
        f"/api/v1/cases/{case_id}/queries/search",
        json={"native": 'domain:"example.com"', "source": "urlscan"},
        headers=h,
    )
    assert run.status_code == 202 and run.json()["mode"] == "query"
    await execute_run(uuid.UUID(run.json()["id"]), deps)
    events = (await client.get(f"/api/v1/runs/{run.json()['id']}/events")).json()
    planned = next(e for e in events if e["event_type"] == "pivot_planned")
    assert planned["data"]["query"] == 'domain:"example.com"'
    assert planned["data"]["literals"] == [{"field": "domain", "op": "eq", "origin": "analyst"}]
    assert seen and "q=domain%3A%22example.com%22" in seen[0]  # one search, canonical render


@pytest.mark.parametrize("total", [0, 101])
async def test_search_skipped_without_spending(
    client: AsyncClient, memory_app: Any, total: int
) -> None:
    app, factory = memory_app
    seen: list[str] = []
    deps, _ = wire(app, factory, {"shodan": shodan_client(total, seen)})
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")
    preview = (
        await client.post(
            f"/api/v1/cases/{case_id}/queries/preview", json={"query": QUERY}, headers=h
        )
    ).json()
    assert preview["search_allowed"] is False
    run = await client.post(
        f"/api/v1/cases/{case_id}/queries/search", json={"query": QUERY}, headers=h
    )
    await execute_run(uuid.UUID(run.json()["id"]), deps)
    events = (await client.get(f"/api/v1/runs/{run.json()['id']}/events")).json()
    assert "pivot_skipped" in [e["event_type"] for e in events]
    assert "/shodan/host/search" not in seen
    assert (
        next(e for e in events if e["event_type"] == "budget_update")["data"]["api_credits_used"]
        == 0
    )


async def test_query_api_validation(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    wire(app, factory, {"shodan": shodan_client(3, [])})
    h = {"x-csrf-token": await login(client, app)}
    case_id, entity_id = await seed(client, h, "example.com")

    async def post(path: str, body: dict[str, Any]) -> int:
        return (
            await client.post(f"/api/v1/cases/{case_id}/queries/{path}", json=body, headers=h)
        ).status_code

    assert (
        await post("preview", {"query": {"clauses": [{"field": "org", "value": 'x" port:22'}]}})
        == 422
    )
    assert (
        await post("preview", {"query": {"clauses": [{"field": "org", "value": "x", "op": "neq"}]}})
        == 422
    )
    assert await post("preview", {"query": {"clauses": [], "facets": []}}) == 422
    assert await post("search", {"query": QUERY, "max_api_credits": 0}) == 422
    assert await post("search", {"query": QUERY, "anchor_entity_id": str(uuid.uuid4())}) == 422
    no_csrf = await client.post(f"/api/v1/cases/{case_id}/queries/preview", json={"query": QUERY})
    assert no_csrf.status_code == 403
    fields = (await client.get(f"/api/v1/cases/{case_id}/entities/{entity_id}/query-fields")).json()
    assert set(fields) == {"hostname", "ssl.cert.subject.cn"}


def test_netlas_fuzz_values_cannot_alter_query_structure() -> None:
    """Every accepted Netlas render parses back into exactly the clauses it was built from."""
    from tia.engine.query_native import parse_native
    from tia.gateway.sources.netlas.client import FIELDS as NETLAS_FIELDS

    rng = random.Random(20261122)
    fields = sorted(NETLAS_FIELDS)
    accepted = rejected = 0
    for _ in range(6000):
        n = rng.randint(1, 4)
        clauses: list[list[Any]] = []
        for _ in range(n):
            clauses.append([rng.choice(fields), _hostile(rng), rng.choice(["eq", "eq", "neq"])])
        clauses[0][2] = "eq"
        try:
            query = render(clauses, "netlas")  # type: ignore[arg-type]
        except QueryError:
            rejected += 1
            continue
        accepted += 1
        parsed = parse_native(query, source="netlas").query.clauses
        assert [(c.field, c.op) for c in parsed] == [(f, o) for f, _, o in clauses], query
    assert rejected > 0 and accepted > 0


def test_netlas_entity_extractors() -> None:
    from tia.db.models import Entity
    from tia.engine.query import FIELD_MAPS

    fields = FIELD_MAPS["netlas"]
    server = Entity(type="http_header", value="Server: nginx/1.18")
    assert fields["http.headers.server"][1]["http_header"](server) == "nginx/1.18"
    with pytest.raises(QueryError, match="Server"):
        fields["http.headers.server"][1]["http_header"](Entity(type="http_header", value="X: y"))
    body = Entity(type="http_body_hash", value="sha256:" + "c" * 64)
    assert fields["http.body_sha256"][1]["http_body_hash"](body) == "c" * 64


@pytest.mark.parametrize(("total", "searched"), [(3, True), (25, False)])
async def test_netlas_query_run_counts_then_searches_within_one_page(
    client: AsyncClient, memory_app: Any, total: int, searched: bool
) -> None:
    """T2.22 (analyst 2026-11-21, "Count, then search"): a Netlas query run counts first and
    searches only when the total fits one page of 20; each run is recorded at 2 requests."""
    from tia.db.models import ApiCall
    from tia.gateway.sources.netlas.client import NetlasSourceClient

    fixtures = Path(__file__).parent / "fixtures" / "netlas"
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        if request.url.path.endswith("/responses_count/"):
            return httpx.Response(200, content=json.dumps({"count": total}).encode())
        if request.url.path.endswith("/profile_data/"):
            return httpx.Response(200, content=(fixtures / "profile_data.json").read_bytes())
        return httpx.Response(200, content=(fixtures / "responses_ip_8.8.8.8.json").read_bytes())

    netlas = NetlasSourceClient(
        "netlas-test-key-not-real",
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        min_interval_seconds=0,
        retry_base_delay=0,
    )
    app, factory = memory_app
    deps, _ = wire(app, factory, {"shodan": shodan_client(3, []), "netlas": netlas})
    deps.daily_quotas = {"netlas": 40}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")

    run = await client.post(
        f"/api/v1/cases/{case_id}/queries/search",
        json={"native": 'ip:"8.8.8.8" AND port:443', "source": "netlas"},
        headers=h,
    )
    assert run.status_code == 202, run.text
    await execute_run(uuid.UUID(run.json()["id"]), deps)
    events = (await client.get(f"/api/v1/runs/{run.json()['id']}/events")).json()
    planned = next(e for e in events if e["event_type"] == "pivot_planned")
    assert planned["data"]["query"] == 'ip:"8.8.8.8" AND port:443'
    assert ("/api/responses/" in seen) is searched
    assert seen[0] == "/api/users/profile_data/" or seen[0] == "/api/responses_count/"
    entities = (await client.get(f"/api/v1/cases/{case_id}/entities")).json()
    assert any(e["value"] == "8.8.8.8" for e in entities) is searched
    async with factory() as session:
        rows = await session.scalar(
            select(func.count()).select_from(ApiCall).where(ApiCall.source == "netlas")
        )
    assert rows == 2  # recorded at its worst case, count + search


def test_zoomeye_fuzz_values_cannot_alter_query_structure() -> None:
    """T2.23.b: every accepted ZoomEye render parses back into exactly the clauses it was built
    from (a hostile value never adds an operator, a group or a clause)."""
    from tia.engine.query_native import parse_native
    from tia.gateway.sources.zoomeye.client import FIELDS as ZOOMEYE_FIELDS

    rng = random.Random(20261128)
    fields = sorted(ZOOMEYE_FIELDS)
    accepted = rejected = 0
    for _ in range(6000):
        n = rng.randint(1, 4)
        clauses: list[list[Any]] = []
        for _ in range(n):
            op = rng.choice(["eq", "eq", "exact", "neq"])
            clauses.append([rng.choice(fields), _hostile(rng), op])
        clauses[0][2] = "eq"
        try:
            query = render(clauses, "zoomeye")  # type: ignore[arg-type]
        except QueryError:
            rejected += 1
            continue
        accepted += 1
        parsed = parse_native(query, source="zoomeye").query.clauses
        assert [(c.field, c.op) for c in parsed] == [(f, o) for f, _, o in clauses], query
    assert rejected > 0 and accepted > 0


@pytest.mark.parametrize(("total", "searched"), [(3, True), (150, False)])
async def test_zoomeye_query_run_probes_then_searches_within_one_page(
    client: AsyncClient, memory_app: Any, total: int, searched: bool
) -> None:
    """T2.23.b: a ZoomEye query run probes with one record, searches only when the total fits
    the page (100, the fan-out), and is recorded at 2 requests of its daily budget."""
    from tia.db.models import ApiCall
    from tia.gateway.sources.zoomeye.client import ZoomEyeSourceClient

    fixture = Path(__file__).parent / "fixtures" / "zoomeye" / "search_jarm_nginx_de.json"
    sizes: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sizes.append(json.loads(request.content)["pagesize"])
        data = json.loads(fixture.read_bytes())
        data["total"] = total
        data["billing"] = {"charged": 1, "remaining": 5000}
        return httpx.Response(200, content=json.dumps(data).encode())

    zoomeye = ZoomEyeSourceClient(
        "zoomeye-test-key-not-real",
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        min_interval_seconds=0,
        retry_base_delay=0,
    )
    app, factory = memory_app
    deps, _ = wire(app, factory, {"shodan": shodan_client(3, []), "zoomeye": zoomeye})
    deps.daily_quotas = {"zoomeye": 400}
    h = {"x-csrf-token": await login(client, app)}
    case_id, _ = await seed(client, h, "example.com")

    native = 'ssl.jarm="27d27d27d00027d00042d43d00041df04c41293ba84f6efe3a613b22f983e6" && port=443'
    preview = await client.post(
        f"/api/v1/cases/{case_id}/queries/preview",
        json={"native": native, "source": "zoomeye"},
        headers=h,
    )
    assert preview.status_code == 200, preview.text
    assert "1 ZoomEye point" in preview.text and sizes == []  # the preview never calls ZoomEye
    run = await client.post(
        f"/api/v1/cases/{case_id}/queries/search",
        json={"native": native, "source": "zoomeye"},
        headers=h,
    )
    assert run.status_code == 202, run.text
    await execute_run(uuid.UUID(run.json()["id"]), deps)
    events = (await client.get(f"/api/v1/runs/{run.json()['id']}/events")).json()
    planned = next(e for e in events if e["event_type"] == "pivot_planned")
    assert planned["data"]["query"] == native and planned["data"]["transform_id"] == "zoomeye.query"
    assert sizes == ([1, total] if searched else [1])
    entities = (await client.get(f"/api/v1/cases/{case_id}/entities")).json()
    assert any(e["type"] == "ipv4" for e in entities) is searched
    async with factory() as session:
        rows = await session.scalar(
            select(func.count()).select_from(ApiCall).where(ApiCall.source == "zoomeye")
        )
    assert rows == 2  # recorded at its worst case, probe + search
