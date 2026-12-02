"""MISP warning lists (T1.46, T1.47, ADR-0014): parsing, matching, blocking, the analyst's lift,
the live feed (GitHub mocked; `test_warninglists_live.py` reads the real repository)."""

from __future__ import annotations

import json
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select

from tests.conftest import audit_jsonl, login
from tia.cases import qualify
from tia.contracts.transforms import TransformOutput
from tia.db.models import Case, Entity
from tia.engine.digest import build_digest
from tia.engine.noise.filter import NoiseFilter, load_noise_filter
from tia.engine.noise.warninglist_feed import FeedError, WarningListFeed, resolve_commit
from tia.engine.noise.warninglists import (
    OVERRIDE_KEY,
    WarningListConfig,
    WarningListError,
    WarningLists,
    load_config,
    parse_misp_list,
)
from tia.engine.transforms.catalog import load_transform_specs
from tia.graph.store import merge_output
from tia.scoring.service import _node

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures" / "warninglists"
COMMIT = "922dbb3e33f078a1b646eff702e7f77e76734b29"
CHOICES = {
    "public-dns-v4": "block",
    "public-dns-v6": "block",
    "public-dns-hostname": "block",
    "crl-hostname": "block",
    "empty-hashes": "block",
    "tranco10k": "warn",
    # Configured to block, but a substring list can only warn.
    "automated-malware-analysis": "block",
}


def _raw(name: str) -> bytes:
    return (FIXTURES / f"{name}.json").read_bytes()


def _noise_dir(
    tmp_path: Path,
    choices: dict[str, str] = CHOICES,
    pinned: dict[str, list[str]] | None = None,
    ranges: str | None = None,
) -> Path:
    """A config/noise copy whose warning lists are the fixtures (`ranges`: one range file)."""
    out = tmp_path / "noise"
    out.mkdir(parents=True)
    for name in ("policy.yaml", "indicators.yaml"):
        shutil.copy(REPO_ROOT / "config" / "noise" / name, out / name)
    if ranges:
        (out / "ranges").mkdir()
        (out / "ranges" / "test.txt").write_text(ranges, encoding="utf-8")
    pins = pinned or {}
    lines = ["ref: main", "lists:"] + [
        f"  {k}: {{effect: {v}"
        + (f", block_only: {json.dumps(pins[k])}" if k in pins else "")
        + "}"
        for k, v in choices.items()
    ]
    (out / "warninglists.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    # The feed's cache, as a download leaves it: verbatim list.json bytes at one commit.
    (out / "cache" / COMMIT).mkdir(parents=True)
    for name in choices:
        (out / "cache" / COMMIT / f"{name}.json").write_bytes(_raw(name))
    (out / "cache" / "state.json").write_text(
        json.dumps({"commit": COMMIT, "checked_at": datetime.now(UTC).isoformat()}),
        encoding="utf-8",
    )
    return out


def _feed(noise_dir: Path) -> WarningListFeed:
    feed = WarningListFeed(config=load_config(noise_dir), cache_dir=noise_dir / "cache")
    feed.load_cache()
    return feed


def _load(noise_dir: Path) -> NoiseFilter:
    return load_noise_filter(noise_dir, _feed(noise_dir))


@pytest.fixture
def noise(tmp_path: Path) -> NoiseFilter:
    return _load(_noise_dir(tmp_path))


def _hits(noise: NoiseFilter, etype: str, value: str) -> list[tuple[str, str]]:
    return [(h.list, h.effect) for h in noise.warnings({"type": etype, "value": value})]


# --- parsing ------------------------------------------------------------------------------------


def test_a_published_list_parses_into_its_typed_entries() -> None:
    wl = parse_misp_list(_raw("public-dns-v4"), slug="public-dns-v4", commit=COMMIT)
    assert (wl.type, wl.misp_category, wl.dropped) == ("cidr", "false_positive", 0)
    assert "8.8.8.8/32" in wl.entries
    assert wl.entity_types == {"ipv4", "ipv6", "domain", "nameserver"}  # `domain|ip`


def test_known_category_and_hash_lists_parse() -> None:
    hashes = parse_misp_list(_raw("empty-hashes"), slug="empty-hashes", commit=COMMIT)
    assert hashes.entity_types == {"file_hash"}
    assert all(e == e.lower() for e in hashes.entries)


@pytest.mark.parametrize(
    ("body", "error"),
    [
        (b"not json", "not JSON"),
        (b"[]", "not a JSON object"),
        (json.dumps({"name": "x", "type": "regex", "list": ["/a+/"]}).encode(), "regex"),
        (json.dumps({"name": "x", "type": "glob", "list": ["a"]}).encode(), "unknown list type"),
        (json.dumps({"name": "x", "category": "evil", "list": ["a"]}).encode(), "unknown category"),
        (json.dumps({"name": "bad\nname", "list": ["a"]}).encode(), "unsafe name"),
        (json.dumps({"name": "x‮", "list": ["a"]}).encode(), "unsafe name"),  # bidi override
        (json.dumps({"name": "x", "list": []}).encode(), "empty list"),
        (json.dumps({"name": "x", "type": "cidr", "list": ["nope"]}).encode(), "no usable entry"),
        (json.dumps({"name": "x", "list": ["a"] * 200_001}).encode(), "too many entries"),
        (
            json.dumps({"name": "x", "matching_attributes": "ip-src", "list": ["a"]}).encode(),
            "list of strings",
        ),
    ],
)
def test_hostile_or_unusable_lists_are_refused(body: bytes, error: str) -> None:
    with pytest.raises(WarningListError, match=error):
        parse_misp_list(body, slug="hostile", commit=COMMIT)


def test_unusable_entries_are_dropped_and_counted() -> None:
    body = json.dumps(
        {
            "name": "mixed",
            "type": "cidr",
            "list": ["8.8.8.8", "not-an-ip", "1.1.1.1\x00", "9" * 3000, 42, "2001:4860::/32"],
        }
    ).encode()
    wl = parse_misp_list(body, slug="mixed", commit=COMMIT)
    assert wl.entries == ("2001:4860::/32", "8.8.8.8/32") and wl.dropped == 4


@pytest.mark.parametrize(
    ("kind", "entry"),
    [
        ("cidr", "198.51.100.0/24"),
        ("cidr", "203.0.113.7"),
        ("cidr", "192.0.0.0/16"),  # overlaps TEST-NET-1
        ("cidr", "2001:db8::1"),
        ("hostname", "example.com"),  # on public-dns-hostname at 922dbb3e
        ("hostname", "ns1.example.net"),
        ("hostname", "resolver.test"),
        ("string", "www.example.org"),
    ],
)
def test_documentation_names_and_ranges_are_never_listed(kind: str, entry: str) -> None:
    """The eval worlds and the tests use them (RFC 2606 / 5737 / 3849 / 6761)."""
    body = json.dumps({"name": "x", "type": kind, "list": [entry, "dns.google", "8.8.8.8"]})
    wl = parse_misp_list(body.encode(), slug="doc", commit=COMMIT)
    assert wl.dropped >= 1 and not any("example" in e or "db8" in e for e in wl.entries)


@pytest.mark.parametrize("slug", ["../x", "a/b", "", ".hidden", "a..b"])
def test_list_names_cannot_leave_the_lists_directory(slug: str) -> None:
    with pytest.raises(ValueError, match="invalid list names"):
        WarningListConfig.model_validate({"lists": {slug: {"effect": "block"}}})


def test_the_ref_cannot_walk_the_api_path() -> None:
    with pytest.raises(ValueError):
        WarningListConfig.model_validate({"ref": "main/../../users", "lists": {}})


# --- matching (PyMISPWarningLists semantics) ------------------------------------------------------


def test_cidr_lists_match_addresses(noise: NoiseFilter) -> None:
    assert _hits(noise, "ipv4", "8.8.8.8") == [("public-dns-v4", "block")]
    assert _hits(noise, "ipv4", "8.8.8.9") == []
    assert _hits(noise, "ipv4", "198.51.100.23") == []  # documentation range: never a hit


def test_hostname_lists_match_the_name_and_its_children_only(noise: NoiseFilter) -> None:
    assert ("public-dns-hostname", "block") in _hits(noise, "domain", "dns.google")
    assert ("public-dns-hostname", "block") in _hits(noise, "domain", "eu.dns.google")
    assert _hits(noise, "domain", "notdns.google") == []
    assert ("public-dns-hostname", "block") in _hits(noise, "url", "https://dns.google/resolve")


def test_string_lists_match_exactly_case_insensitively(noise: NoiseFilter) -> None:
    assert _hits(noise, "domain", "C.PKI.GOOG") == [("crl-hostname", "block")]
    assert _hits(noise, "domain", "x.c.pki.goog") == []


def test_a_substring_list_only_warns_whatever_the_configuration(noise: NoiseFilter) -> None:
    hits = _hits(noise, "domain", "app.any.run.example.net")
    assert hits == [("automated-malware-analysis", "warn")]
    entity = {"type": "domain", "value": "app.any.run.example.net", "attributes": {}}
    assert noise.blocked("crtsh.subdomains_via_certs", entity) is None


def test_matching_attributes_restrict_the_entity_types(noise: NoiseFilter) -> None:
    empty_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    on_list = [h for h in noise.warninglists.lists["empty-hashes"][0].entries]
    value = empty_sha256 if empty_sha256 in on_list else on_list[0]
    assert _hits(noise, "file_hash", value) == [("empty-hashes", "block")]
    assert _hits(noise, "domain", value) == []  # a hash list never tags a domain


def test_a_warning_list_set_to_warn_adds_no_noise_tag(noise: NoiseFilter) -> None:
    entity = {"type": "domain", "value": "google.com", "attributes": {}}
    assert _hits(noise, "domain", "google.com") == [("tranco10k", "warn")]
    assert noise.classify(entity) == []


# --- blocking and the analyst's lift ------------------------------------------------------------


def test_a_blocking_list_blocks_every_pivot(noise: NoiseFilter) -> None:
    entity = {"type": "ipv4", "value": "8.8.8.8", "attributes": {}}
    tags = noise.classify(entity)
    assert [(t.category, t.provider) for t in tags] == [("warninglist", "public-dns-v4")]
    for transform in ("shodan.ip_lookup", "rdap.ip_registration", "anything.at_all"):
        assert noise.blocked(transform, entity) is not None


def test_the_lift_unblocks_only_the_warning_list(noise: NoiseFilter) -> None:
    lifted = {OVERRIDE_KEY: {"reason": "botnet node also serves DNS", "lists": ["public-dns-v4"]}}
    entity = {"type": "ipv4", "value": "8.8.8.8", "attributes": lifted}
    assert noise.blocked("shodan.ip_lookup", entity) is None
    sinkhole = {"category": "sinkhole", "provider": "indicators", "reason": "x"}
    both = {**lifted, "noise": [sinkhole]}
    assert noise.blocked("shodan.ip_lookup", {**entity, "attributes": both}) is not None


@pytest.mark.parametrize("override", [{"reason": ""}, {"lists": ["x"]}, "yes", True, None])
def test_a_malformed_lift_lifts_nothing(noise: NoiseFilter, override: Any) -> None:
    entity = {"type": "ipv4", "value": "8.8.8.8", "attributes": {OVERRIDE_KEY: override}}
    assert noise.blocked("shodan.ip_lookup", entity) is not None


def test_a_source_output_cannot_carry_the_lift(noise: NoiseFilter) -> None:
    output = TransformOutput(
        entities=[
            {"type": "ipv4", "value": "8.8.8.8", "attributes": {OVERRIDE_KEY: {"reason": "x"}}}
        ],
        relationships=[],
    )
    annotated = noise.annotate(output)
    attrs = annotated.entities[0]["attributes"]
    assert OVERRIDE_KEY not in attrs
    assert attrs["noise"][0]["category"] == "warninglist"


@pytest.mark.asyncio
async def test_merge_output_never_writes_the_lift(memory_app: Any) -> None:
    _, factory = memory_app
    async with factory() as session:
        case = Case(title="t", tlp="AMBER", tags=[], kind="pivot")
        session.add(case)
        await session.flush()
        entity = Entity(
            case_id=case.id,
            type="ipv4",
            value="8.8.8.8",
            normalised_value="8.8.8.8",
            attributes={"seed": True},
        )
        session.add(entity)
        await session.commit()
        forged = {"type": "ipv4", "value": "8.8.8.8", "attributes": {OVERRIDE_KEY: {"reason": "x"}}}
        new = {"type": "ipv4", "value": "8.8.4.4", "attributes": {OVERRIDE_KEY: {"reason": "x"}}}
        await merge_output(
            session,
            case_id=case.id,
            output=TransformOutput(entities=[forged, new], relationships=[]),
            source="test",
            transform_id="test.t",
            query="q",
        )
        await session.commit()
        rows = (await session.scalars(select(Entity).where(Entity.case_id == case.id))).all()
        assert all(OVERRIDE_KEY not in (row.attributes or {}) for row in rows)


def _entity(attrs: dict[str, Any], value: str = "8.8.8.8") -> Entity:
    entity = Entity(
        id=uuid.uuid4(),
        case_id=uuid.uuid4(),
        type="ipv4",
        value=value,
        normalised_value=value,
        attributes=attrs,
    )
    entity.created_at = datetime.now(UTC)
    return entity


def test_the_digest_shows_the_block_and_the_lift(noise: NoiseFilter) -> None:
    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    available = {s.source: True for s in specs.values()}
    blocked = build_digest(
        [_entity({"seed": True})], specs, available, set(), noise, budget_credits=5
    )
    assert "noise:warninglist" in blocked.text and blocked.options["E1"] == []
    lift = {"seed": True, OVERRIDE_KEY: {"reason": "force majeure"}}
    lifted = build_digest([_entity(lift)], specs, available, set(), noise, budget_credits=5)
    assert "warninglist-lifted-by-analyst" in lifted.text
    assert "noise:warninglist" not in lifted.text and lifted.options["E1"]
    assert "force majeure" not in lifted.text  # the reason never reaches the planner


def test_scoring_drops_a_lifted_warning_list_tag(
    noise: NoiseFilter, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tia.scoring import service as scoring

    monkeypatch.setattr(scoring, "repo_noise_filter", lambda: noise)  # the live lists
    tag = {"category": "warninglist", "provider": "public-dns-v4", "reason": "x"}
    assert _node(_entity({"noise": [tag]})).noise == ("warninglist",)
    assert _node(_entity({"noise": [tag], OVERRIDE_KEY: {"reason": "r"}})).noise == ()


def test_an_empty_selection_matches_nothing() -> None:
    assert WarningLists().match("ipv4", "8.8.8.8") == []


# --- the live feed (T1.47): GitHub mocked -------------------------------------------------------

NEW = "a" * 40


def _github(
    calls: list[httpx.Request], *, commit: str = COMMIT, fail: str | None = None
) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.host == "api.github.com":
            return httpx.Response(200, text=commit)
        name = request.url.path.split("/lists/")[1].split("/")[0]
        if name == fail:
            return httpx.Response(404, text="Not Found")
        return httpx.Response(200, content=_raw(name))

    return httpx.MockTransport(handler)


def _empty_feed(tmp_path: Path, choices: dict[str, str] | None = None) -> WarningListFeed:
    noise_dir = _noise_dir(tmp_path, choices or {"public-dns-v4": "block", "tranco10k": "warn"})
    shutil.rmtree(noise_dir / "cache")
    return WarningListFeed(config=load_config(noise_dir), cache_dir=noise_dir / "cache")


async def _refresh(
    feed: WarningListFeed, calls: list[httpx.Request], *, force: bool = False, **kw: Any
) -> Any:
    async with httpx.AsyncClient(transport=_github(calls, **kw)) as http:
        return await feed.refresh(http=http, force=force)


def _overdue(feed: WarningListFeed) -> None:
    feed.checked_at = datetime(2020, 1, 1, tzinfo=UTC)
    feed._write_state()


@pytest.mark.asyncio
async def test_the_feed_reads_every_list_at_one_commit_from_github(tmp_path: Path) -> None:
    feed = _empty_feed(tmp_path)
    assert feed.state() == "unavailable" and feed.match("ipv4", "8.8.8.8") == []
    calls: list[httpx.Request] = []
    status = await _refresh(feed, calls)
    assert (status["state"], status["commit"], status["error"]) == ("fresh", COMMIT, None)
    commit_call, *list_calls = calls
    assert str(commit_call.url) == (
        "https://api.github.com/repos/MISP/misp-warninglists/commits/main"
    )
    assert commit_call.headers["accept"] == "application/vnd.github.sha"
    assert {str(c.url) for c in list_calls} == {
        f"https://raw.githubusercontent.com/MISP/misp-warninglists/{COMMIT}/lists/{n}/list.json"
        for n in ("public-dns-v4", "tranco10k")
    }
    # A generic client name, no query string: nothing about the analyst or a case is sent.
    assert all(c.headers["user-agent"] == "tia-warninglists" and not c.url.query for c in calls)
    assert [h.list for h in feed.match("ipv4", "8.8.8.8")] == ["public-dns-v4"]
    assert feed.cache_dir is not None
    assert (feed.cache_dir / COMMIT / "public-dns-v4.json").read_bytes() == _raw("public-dns-v4")


@pytest.mark.asyncio
async def test_the_feed_calls_github_only_when_due_and_downloads_only_a_new_commit(
    tmp_path: Path,
) -> None:
    feed = _empty_feed(tmp_path)
    calls: list[httpx.Request] = []
    await _refresh(feed, calls)
    calls.clear()
    await _refresh(feed, calls)
    assert calls == []  # not due: no request at all
    _overdue(feed)
    await _refresh(feed, calls)
    assert [c.url.host for c in calls] == ["api.github.com"]  # same commit: nothing downloaded
    calls.clear()
    _overdue(feed)
    status = await _refresh(feed, calls, commit=NEW)
    assert status["commit"] == NEW and len(calls) == 3
    assert feed.cache_dir is not None and not (feed.cache_dir / COMMIT).exists()  # pruned


@pytest.mark.asyncio
async def test_a_failed_download_keeps_the_previous_lists(tmp_path: Path) -> None:
    feed = _empty_feed(tmp_path)
    await _refresh(feed, [])
    _overdue(feed)
    status = await _refresh(feed, [], commit=NEW, fail="tranco10k")
    assert status["commit"] == COMMIT and "HTTP 404" in status["error"]
    assert status["state"] == "stale"
    assert [h.list for h in feed.match("ipv4", "8.8.8.8")] == ["public-dns-v4"]
    assert feed.cache_dir is not None and not (feed.cache_dir / NEW / "tranco10k.json").exists()


@pytest.mark.asyncio
async def test_github_unreachable_leaves_the_lists_unavailable_not_broken(tmp_path: Path) -> None:
    feed = _empty_feed(tmp_path)

    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(down)) as http:
        status = await feed.refresh(http=http)
    assert status["state"] == "unavailable" and "unreachable" in status["error"]
    assert feed.match("ipv4", "8.8.8.8") == []


@pytest.mark.asyncio
@pytest.mark.parametrize("body", ["../../etc", "", "<html>rate limited</html>", "A" * 40])
async def test_the_feed_refuses_an_answer_that_is_not_a_commit(body: str) -> None:
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text=body))
    ) as http:
        with pytest.raises(FeedError, match="no commit SHA"):
            await resolve_commit(http, "main")


@pytest.mark.asyncio
async def test_a_hostile_list_is_refused_and_nothing_is_installed(tmp_path: Path) -> None:
    feed = _empty_feed(tmp_path, {"public-dns-v4": "block"})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            return httpx.Response(200, text=COMMIT)
        return httpx.Response(200, json={"name": "x", "type": "regex", "list": ["(a+)+$"]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        status = await feed.refresh(http=http)
    assert status["state"] == "unavailable" and "not usable" in status["error"]


@pytest.mark.asyncio
async def test_an_oversized_answer_is_cut(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from tia.engine.noise import warninglist_feed

    monkeypatch.setattr(warninglist_feed, "MAX_LIST_BYTES", 100)
    feed = _empty_feed(tmp_path, {"public-dns-v4": "block"})
    status = await _refresh(feed, [])
    assert "larger than 100 bytes" in status["error"]


@pytest.mark.asyncio
async def test_a_process_serves_what_the_other_one_downloaded(tmp_path: Path) -> None:
    worker = _empty_feed(tmp_path)
    api = WarningListFeed(config=worker.config, cache_dir=worker.cache_dir)
    await _refresh(worker, [])
    calls: list[httpx.Request] = []
    await _refresh(api, calls)
    assert calls == []  # a fresh state in the shared cache: no second download
    assert api.commit == COMMIT and [h.list for h in api.match("ipv4", "8.8.8.8")]


def test_a_tampered_cache_file_is_validated_again(tmp_path: Path) -> None:
    noise_dir = _noise_dir(tmp_path, {"public-dns-v4": "block", "tranco10k": "warn"})
    (noise_dir / "cache" / COMMIT / "tranco10k.json").write_text(
        json.dumps({"name": "x", "type": "regex", "list": ["(a+)+$"]}), encoding="utf-8"
    )
    feed = _feed(noise_dir)
    assert set(feed.lists) == {"public-dns-v4"}
    assert feed.status()["missing_lists"] == ["tranco10k"] and feed.due()


@pytest.mark.asyncio
async def test_a_forced_check_is_rate_limited(tmp_path: Path) -> None:
    feed = _empty_feed(tmp_path)
    calls: list[httpx.Request] = []
    await _refresh(feed, calls, force=True)
    calls.clear()
    await _refresh(feed, calls, force=True)
    assert calls == []


def test_the_status_names_pins_no_longer_on_their_list(tmp_path: Path) -> None:
    feed = _feed(
        _noise_dir(
            tmp_path,
            {"public-dns-v4": "warn"},
            pinned={"public-dns-v4": ["8.8.8.8", "203.0.114.1"]},
        )
    )
    assert feed.missing_pins() == {"public-dns-v4": ["203.0.114.1"]}


def test_the_repository_pins_block_and_documentation_ranges_never_match(tmp_path: Path) -> None:
    """The repository's own public-dns-v4 pins, on the fixture subset of the real list."""
    import yaml

    config = yaml.safe_load(
        (REPO_ROOT / "config" / "noise" / "warninglists.yaml").read_text(encoding="utf-8")
    )
    pins = list(config["lists"]["public-dns-v4"]["block_only"])
    noise = _load(_noise_dir(tmp_path, {"public-dns-v4": "warn"}, pinned={"public-dns-v4": pins}))
    assert noise.blocked("shodan.ip_lookup", {"type": "ipv4", "value": "8.8.8.8"}) is not None
    for value in ("192.0.2.10", "198.51.100.23", "203.0.113.5"):
        assert noise.warnings({"type": "ipv4", "value": value}) == [], value


def test_a_noise_filter_gets_no_lists_unless_given_a_feed() -> None:
    """The eval and offline tools stay deterministic: they never read GitHub."""
    noise = load_noise_filter(REPO_ROOT / "config" / "noise")
    assert noise.warnings({"type": "ipv4", "value": "8.8.8.8"}) == []


@pytest.mark.asyncio
async def test_the_status_route_and_the_admin_refresh(
    client: AsyncClient, memory_app: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tests.test_auth_users import _login_as
    from tia.api.routes import noise_routes

    app, _ = memory_app
    feed = _feed(_noise_dir(tmp_path))
    monkeypatch.setattr(noise_routes, "repo_warninglist_feed", lambda: feed)
    forced: list[bool] = []

    async def no_network(*, force: bool = False, **_: Any) -> dict[str, Any]:
        forced.append(force)
        return feed.status()

    monkeypatch.setattr(feed, "refresh", no_network)
    assert (await client.get("/api/v1/noise/warninglists")).status_code == 401
    h = {"x-csrf-token": await login(client, app)}
    body = (await client.get("/api/v1/noise/warninglists", headers=h)).json()
    assert body["commit"] == COMMIT and body["state"] == "fresh"
    assert {r["list"] for r in body["lists"]} >= {"public-dns-v4", "tranco10k"}
    # The shared-token session is no admin: it may read the status, not force a check.
    assert (await client.post("/api/v1/noise/warninglists/refresh", headers=h)).status_code == 403
    csrf, _store = await _login_as(client, app, memory_app, "root", role="admin")
    done = await client.post("/api/v1/noise/warninglists/refresh", headers={"x-csrf-token": csrf})
    assert done.status_code == 200 and forced == [True]
    assert "warninglists_refresh" in await audit_jsonl(memory_app)


# --- API: preview, import, lift -----------------------------------------------------------------


@pytest.fixture
def fixture_lists(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> NoiseFilter:
    noise = _load(_noise_dir(tmp_path))
    monkeypatch.setattr(qualify, "repo_noise", lambda: noise)
    return noise


async def _entities(client: AsyncClient, case_id: str) -> dict[str, Any]:
    rows = (await client.get(f"/api/v1/cases/{case_id}/entities")).json()
    return {e["value"]: e for e in rows}


async def _case(client: AsyncClient, headers: dict[str, str]) -> str:
    created = await client.post("/api/v1/cases", json={"title": "wl"}, headers=headers)
    return str(created.json()["id"])


@pytest.mark.asyncio
async def test_preview_and_import_show_the_warning_lists(
    client: AsyncClient, memory_app: Any, fixture_lists: NoiseFilter
) -> None:
    app, _ = memory_app
    h = {"x-csrf-token": await login(client, app)}
    text = "8.8.8.8 google.com 198.51.100.23"
    preview = (await client.post("/api/v1/iocs/parse", json={"text": text}, headers=h)).json()
    by_value = {s["value"]: s["attributes"] for s in preview["seeds"]}
    assert by_value["8.8.8.8"]["warninglists"][0]["effect"] == "block"
    assert by_value["google.com"]["warninglists"] == [
        {
            "list": "tranco10k",
            "name": "Top 10K most-used sites from Tranco",
            "effect": "warn",
            "misp_category": "false_positive",
        }
    ]
    assert "warninglists" not in by_value["198.51.100.23"]

    case_id = await _case(client, h)
    imported = await client.post(f"/api/v1/cases/{case_id}/seeds", json={"text": text}, headers=h)
    assert len(imported.json()["added"]) == 3  # flagged seeds are still imported
    entities = await _entities(client, case_id)
    assert entities["8.8.8.8"]["attributes"]["noise"][0]["category"] == "warninglist"
    assert "noise" not in entities["google.com"]["attributes"]
    assert '"on_warning_lists":2' in (await audit_jsonl(memory_app)).replace(" ", "")


@pytest.mark.asyncio
async def test_the_analyst_lifts_and_restores_a_block(
    client: AsyncClient, memory_app: Any, fixture_lists: NoiseFilter
) -> None:
    app, _ = memory_app
    h = {"x-csrf-token": await login(client, app)}
    case_id = await _case(client, h)
    await client.post(f"/api/v1/cases/{case_id}/seeds", json={"text": "8.8.8.8 1.2.3.4"}, headers=h)
    entities = await _entities(client, case_id)
    url = f"/api/v1/cases/{case_id}/entities/{entities['8.8.8.8']['id']}/warninglist-override"
    other = f"/api/v1/cases/{case_id}/entities/{entities['1.2.3.4']['id']}/warninglist-override"
    reason = {"reason": "C2 also answers DNS (case note 12)"}

    assert (await client.put(other, json=reason, headers=h)).status_code == 409  # not blocked
    assert (await client.put(url, json={"reason": "x"}, headers=h)).status_code == 422
    assert (await client.put(url, json={"reason": "a\x00bc"}, headers=h)).status_code == 422
    assert (await client.put(url, json=reason)).status_code == 403  # CSRF

    lifted = await client.put(url, json=reason, headers=h)
    assert lifted.status_code == 200
    override = lifted.json()["attributes"][OVERRIDE_KEY]
    assert override["reason"] == reason["reason"] and override["lists"] == ["public-dns-v4"]
    entity = {"type": "ipv4", "value": "8.8.8.8", "attributes": lifted.json()["attributes"]}
    assert fixture_lists.blocked("shodan.ip_lookup", entity) is None
    assert (await client.put(url, json=reason, headers=h)).status_code == 409  # already lifted

    restored = await client.delete(url, headers=h)
    assert restored.status_code == 200 and OVERRIDE_KEY not in restored.json()["attributes"]
    assert (await client.delete(url, headers=h)).status_code == 409

    audit = (await audit_jsonl(memory_app)).replace(" ", "")
    assert '"action":"warninglist_block_lifted"' in audit
    assert '"action":"warninglist_block_restored"' in audit
    assert "C2alsoanswersDNS" in audit

    other_case = await _case(client, h)
    entity_id = entities["8.8.8.8"]["id"]
    foreign = f"/api/v1/cases/{other_case}/entities/{entity_id}/warninglist-override"
    assert (await client.put(foreign, json=reason, headers=h)).status_code == 404


# --- llm-council arbitration (2026-11-28): pins, guards, settings changes, measurement ----------


def test_a_warn_list_blocks_only_its_pinned_entries(tmp_path: Path) -> None:
    noise = _load(
        _noise_dir(
            tmp_path,
            {"public-dns-v4": "warn"},
            pinned={"public-dns-v4": ["8.8.8.8", "203.0.114.1"]},  # the second is not listed
        )
    )
    assert _hits(noise, "ipv4", "8.8.8.8") == [("public-dns-v4", "block")]
    assert _hits(noise, "ipv4", "8.8.4.4") == [("public-dns-v4", "warn")]  # an open resolver
    entity = {"type": "ipv4", "value": "8.8.4.4", "attributes": {}}
    assert noise.blocked("shodan.ip_host", entity) is None


def test_a_block_never_lands_on_a_cdn_or_cloud_address_unless_pinned(tmp_path: Path) -> None:
    ranges = "# provider: google_services\n# category: cdn\n8.8.4.0/24\n8.8.8.0/24\n"
    noise = _load(
        _noise_dir(
            tmp_path,
            {"public-dns-v4": "block", "public-dns-v6": "warn"},
            pinned={"public-dns-v6": []},
            ranges=ranges,
        )
    )
    hit = noise.warnings({"type": "ipv4", "value": "8.8.4.4"})[0]
    assert hit.effect == "warn" and "google_services" in hit.note
    pinned = _load(
        _noise_dir(
            tmp_path / "p",
            {"public-dns-v4": "warn"},
            pinned={"public-dns-v4": ["8.8.8.8"]},
            ranges=ranges,
        )
    )
    assert pinned.warnings({"type": "ipv4", "value": "8.8.8.8"})[0].effect == "block"


def test_a_block_never_covers_a_shared_parent_zone(tmp_path: Path) -> None:
    noise_dir = _noise_dir(tmp_path)
    (noise_dir / "indicators.yaml").write_text(
        "shared_parent_domains: [dns.google]\n", encoding="utf-8"
    )
    noise = _load(noise_dir)
    hit = next(h for h in noise.warnings({"type": "domain", "value": "x.dns.google"}))
    assert hit.effect == "warn" and "shared zone dns.google" in hit.note


def test_a_stored_tag_follows_today_s_settings(noise: NoiseFilter) -> None:
    """A list moved from block to warn unblocks the entities tagged before."""
    stale = {"category": "warninglist", "provider": "tor-exit-nodes", "reason": "old setting"}
    entity = {"type": "ipv4", "value": "5.6.7.8", "attributes": {"noise": [stale]}}
    assert noise.blocked("shodan.ip_host", entity) is None


def test_discovered_entities_carry_their_warnings(noise: NoiseFilter) -> None:
    output = TransformOutput(
        entities=[{"type": "domain", "value": "google.com", "attributes": {}}], relationships=[]
    )
    attrs = noise.annotate(output).entities[0]["attributes"]
    assert attrs["warninglists"][0]["list"] == "tranco10k" and "noise" not in attrs
    specs = load_transform_specs(REPO_ROOT / "catalog" / "transforms")
    available = {s.source: True for s in specs.values()}
    domain = Entity(
        id=uuid.uuid4(),
        case_id=uuid.uuid4(),
        type="domain",
        value="google.com",
        normalised_value="google.com",
        attributes={},
    )
    domain.created_at = datetime.now(UTC)
    digest = build_digest([domain], specs, available, set(), noise, budget_credits=5)
    assert "warninglist:tranco10k" in digest.text and digest.options["E1"]


def test_matches_are_cached_per_value(noise: NoiseFilter) -> None:
    first = noise.warninglists.match("ipv4", "8.8.8.8")
    assert noise.warninglists.match("ipv4", "8.8.8.8") == first
