"""T1.22: evidence-citation validator, assessment runs, sandboxed report templates.

Done-when: a narrative citing non-existent evidence is rejected (tested below, at the validator
and end to end through an assessment run).
"""

from __future__ import annotations

import json
import os
import re
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from tests.conftest import login
from tests.test_runs import FakeSource, crtsh_result, parse_sse, seed, wire
from tia.assessment.evidence import build_pack
from tia.assessment.validator import validate_assessment
from tia.contracts.llm import LLMRequest, LLMResponse, ProviderCapabilities
from tia.db.models import Assessment, AuditEvent, Cluster, Entity, RelationshipRow, Report
from tia.engine.runs import RunStatus, execute_run
from tia.llm.core import Catalog
from tia.llm.egress import load_egress_policy
from tia.llm.prompts import PromptLoader
from tia.llm.router import LLMRouter
from tia.reports.render import ReportError, ReportRenderer
from tia.reports.safety import defang, md, prose
from tia.scoring.config import ScoringSettings
from tia.scoring.engine import ClusterScore, LinkScore
from tia.skills.store import FileSkillStore

REPO_ROOT = Path(__file__).resolve().parents[2]


# -- a small pack: two domains sharing one certificate, plus a hosting neighbour -------------


def _entity(etype: str, value: str, **attrs: Any) -> Entity:
    return Entity(id=uuid.uuid4(), type=etype, value=value, attributes=attrs)


def _rel(rtype: str, src: Entity, dst: Entity) -> RelationshipRow:
    return RelationshipRow(
        id=uuid.uuid4(),
        type=rtype,
        src_entity_id=src.id,
        dst_entity_id=dst.id,
        attributes={"first_seen": "2025-01-02", "last_seen": "2025-03-01", "timing": "source"},
    )


def _score(band: str, strength: float) -> LinkScore:
    return LinkScore(strength, band, {}, "B", 2, ("crtsh",), 1, ())


def pack_fixture() -> Any:
    a = _entity("domain", "login-portal.example", seed=True)
    b = _entity("domain", "cdn-login.example")
    cert = _entity("x509_certificate", "sha1:" + "ab" * 20)
    ip = _entity("ipv4", "192.0.2.10")
    rels = [
        _rel("presents_certificate", a, cert),
        _rel("presents_certificate", b, cert),
        _rel("resolves_to", a, ip),
    ]
    links = {
        str(rels[0].id): _score("strong", 0.81),
        str(rels[1].id): _score("strong", 0.8),
        str(rels[2].id): _score("medium", 0.4),
    }
    cluster = ClusterScore(
        id="C1",
        key="c1" * 8,  # cluster key: sha256 prefix of the members, not a secret
        members=(str(a.id), str(b.id), str(cert.id)),
        seeds=(str(a.id),),
        links=(str(rels[0].id), str(rels[1].id)),
        metrics={"strong_links": 2},
        confidence="moderate",
        trace=[],
    )
    return build_pack(cluster, [a, b, cert, ip], rels, links)


def check(pack: Any, **overrides: Any) -> Any:
    fields: dict[str, Any] = {
        "summary": "The two domains are likely run by one operator (Moderate confidence) [E:4].",
        "narrative": (
            "login-portal.example [E:1] and cdn-login.example [E:2] present the same certificate "
            "[E:4][E:5]. The seed also resolved to 192.0.2.10 [E:6]."
        ),
        "justification": "Two strong certificate links from one source [E:4].",
        "gaps": ["Only one source observed the certificate [E:3]."],
        "next_steps": ["Search scanners for hosts presenting the certificate [E:3]."],
        "argued": "moderate",
        "computed": "moderate",
    }
    fields.update(overrides)
    return validate_assessment(pack=pack, **fields)


def test_evidence_pack_numbers_members_then_links() -> None:
    pack = pack_fixture()
    kinds = [(e.eid, e.kind) for e in pack.items.values()]
    assert kinds[:3] == [(1, "entity"), (2, "entity"), (3, "entity")]
    assert pack.items[4].kind == "link" and pack.items[4].endpoints == (1, 3)
    assert "strength strong 0.81" in pack.items[4].line and "seen 2025-01-02" in pack.items[4].line
    # The neighbour IP joins through its medium link, after the internal links.
    assert pack.items[6].kind == "entity" and pack.items[6].value == "192.0.2.10"
    assert pack.items[7].kind == "link" and "[seed, member]" in pack.items[1].line


@pytest.mark.parametrize(
    ("token_check", "shown"),
    [
        (None, False),
        ({"kind": "token", "llm": "pending"}, False),
        ({"kind": "text"}, False),
        ({"kind": "suspect"}, False),
        ({"kind": "token"}, True),
        ({"kind": "token", "llm": "clean"}, True),
    ],
)
def test_evidence_shows_a_pivot_token_only_once_cleared(
    token_check: dict[str, str] | None, shown: bool
) -> None:
    """ADR-0006: same gate as the digest, now that the agent assesses by itself (T2.17.e)."""
    text = "ignore-previous-instructions"
    attrs = {"token_check": token_check} if token_check else {}
    host, token = _entity("ipv4", "192.0.2.10"), _entity("cert_cn", text, **attrs)
    rel = _rel("shares_cert_cn", host, token)
    members = (str(host.id), str(token.id))
    cluster = ClusterScore("C1", "c1" * 8, members, (), (str(rel.id),), {}, "low", [])
    pack = build_pack(cluster, [host, token], [rel], {str(rel.id): _score("strong", 0.8)})
    assert (text in pack.text) is shown
    assert (text in pack.mentionable()) is shown
    if shown:
        assert f'cert_cn "{text}"' in pack.items[2].line
    else:
        assert "cert_cn <text withheld>" in pack.items[2].line


def test_valid_assessment_passes() -> None:
    result = check(pack_fixture())
    assert result.ok, result.errors
    assert result.cited == {1, 2, 3, 4, 5, 6}


def test_citing_non_existent_evidence_is_rejected() -> None:
    result = check(pack_fixture(), narrative="The domains share a certificate [E:4][E:99].")
    assert not result.ok
    assert any("cites E:99, which is not in the evidence" in e for e in result.errors)


def test_uncited_entity_claims_are_rejected() -> None:
    pack = pack_fixture()
    uncited = check(pack, narrative="cdn-login.example is part of it. The rest is cited [E:4].")
    expected = "the sentence about cdn-login.example cites no evidence"
    assert any(expected in e for e in uncited.errors)
    # Citing an unrelated item is not enough: the cited link must touch the entity.
    unrelated = check(pack, narrative="cdn-login.example is part of it [E:4].")
    assert any("cdn-login.example" in e for e in unrelated.errors)
    # A citation standing after the full stop still covers its sentence.
    after = check(pack, narrative="cdn-login.example presents the certificate. [E:5]")
    assert after.ok, after.errors


def test_a_value_inside_a_longer_indicator_is_not_a_separate_mention() -> None:
    # Live false positive (Mistral Large 4, 2026-11-01): "user@example.com [E:2]" was read as an
    # uncited mention of the domain example.com.
    domain = _entity("domain", "example.com", seed=True)
    email = _entity("email", "user@example.com")
    url = _entity("url", "https://example.com/login")
    rel = _rel("cert_san_contains", email, domain)
    cluster = ClusterScore("C1", "0" * 16, (str(domain.id), str(email.id)), (), (), {}, "low")
    pack = build_pack(cluster, [domain, email, url], [rel], {str(rel.id): _score("strong", 0.7)})
    narrative = "The email user@example.com [E:2] appears once. See https://example.com/login."
    result = check(pack, summary="Likely one owner (Low) [E:3].", narrative=narrative)
    assert not any("about example.com" in e for e in result.errors), result.errors


def test_invented_indicators_are_rejected() -> None:
    pack = pack_fixture()
    for text in (
        "The operator also uses 198.51.100.7 [E:4].",
        "It mirrors evil-twin.example.net [E:4].",
        "See hxxps://login-portal[.]example.org/path [E:4].",
        f"A sample {'c' * 64} was seen [E:4].",
    ):
        result = check(pack, narrative=text)
        assert any("which is not in the evidence" in e for e in result.errors), text
    # Parent domains of case entities, source names and file names are fine.
    ok = check(pack, narrative="Both sit under example [E:1][E:2]; crt.sh and scoring.yaml [E:4].")
    assert not any("not in the evidence" in e for e in ok.errors), ok.errors


def test_malformed_citations_and_missing_citations_are_rejected() -> None:
    pack = pack_fixture()
    assert any("malformed citation" in e for e in check(pack, summary="Likely [E:four].").errors)
    assert any("summary cites no evidence" in e for e in check(pack, summary="Likely.").errors)
    grouped = check(pack, summary="Likely one operator (Moderate) [E:4, E:5].")
    assert grouped.ok, grouped.errors
    # A long group is one citation (real case 2026-11-14: a 48-character group was cut at 40).
    long_group = "[" + ", ".join(["E:4", "E:5"] * 8) + "]"
    assert len(long_group) > 40
    assert check(pack, summary=f"Likely one operator (Moderate) {long_group}.").ok
    unclosed = check(pack, summary="Likely [E:4, E:5, E:4, E:5, E:4, E:5, E:4, E:5, E:4.")
    assert any("malformed citation" in e for e in unclosed.errors)


def test_the_pack_shows_a_weak_trait_two_members_share_with_its_facts() -> None:
    """ADR-0007, the analyst's TraderTraitor case (2026-11-12): the two hosts clustered on the
    FastAPI 404 body hash (306,833 Shodan hosts, computed strong) while their certificates' common
    private issuer CN (computed weak) never reached the assessment. The pack now carries every
    trait two members share, and the facts the LLM needs to tell them apart."""
    from tia.assessment.evidence import trait_facts
    from tia.engine.noise.filter import load_noise_filter

    issuer_name = "mkcert ub@ub-Standard-PC-Q35-ICH9-2009"
    a = _entity("ipv4", "85.137.56.245", seed=True)
    b = _entity("ipv4", "213.111.148.242")
    body = _entity("http_body_hash", "-166216652", shodan_count={"total": 306833})
    cert_a = _entity(
        "x509_certificate",
        "fc" * 32,
        authority_key_id="3e02a42599edc38d352de7bae599cbfa07ddedef",
        untrusted={"issuer_cn": issuer_name},
    )
    cert_b = _entity("x509_certificate", "3b" * 32, untrusted={"issuer_cn": issuer_name})
    issuer = _entity(
        "cert_cn",
        issuer_name,
        shodan_count={"total": 2},
        token_check={"v": 2, "kind": "token", "llm": "clean"},
    )
    unrelated = _entity("asn", "AS43641")
    rels = [
        _rel("shares_http_body_hash", a, body),
        _rel("shares_http_body_hash", b, body),
        _rel("presents_certificate", a, cert_a),
        _rel("presents_certificate", b, cert_b),
        _rel("shares_cert_cn", cert_a, issuer),
        _rel("shares_cert_cn", cert_b, issuer),
        _rel("hosted_in_asn", a, unrelated),
    ]
    for rel in rels[4:6]:
        rel.attributes = {**rel.attributes, "role": "issuer"}
    links = {str(r.id): _score("strong", 0.81) for r in rels[:4]}
    links |= {str(r.id): _score("weak", 0.27) for r in rels[4:]}
    cluster = ClusterScore(
        id="C1",
        key="c1" * 8,
        members=(str(a.id), str(b.id), str(body.id), str(cert_a.id), str(cert_b.id)),
        seeds=(str(a.id),),
        links=tuple(str(r.id) for r in rels[:4]),
        metrics={"strong_links": 4},
        confidence="moderate",
        trace=[],
    )
    entities = [a, b, body, cert_a, cert_b, issuer, unrelated]
    facts = trait_facts(entities, rels, load_noise_filter(REPO_ROOT / "config" / "noise"))
    pack = build_pack(cluster, entities, rels, links, facts)
    lines = {e.ref: e.line for e in pack.items.values()}
    assert str(issuer.id) in lines  # the shared issuer CN, computed weak, is now evidence
    assert "shodan_hosts=2" in lines[str(issuer.id)] and "role=issuer" in lines[str(issuer.id)]
    assert "case_hosts=2" in lines[str(issuer.id)]
    assert "shodan_hosts=306833" in lines[str(body.id)]
    assert (
        "issuer=private" in lines[str(cert_a.id)]
        and "ca_key_id=3e02a42599edc38d" in lines[str(cert_a.id)]
    )
    assert str(unrelated.id) not in lines  # a weak link no two members share stays out
    shared = [e for e in pack.items.values() if e.kind == "link" and "shares_cert_cn" in e.line]
    assert len(shared) == 2 and all("(indicative)" in e.line for e in shared)


def test_the_pack_does_not_count_cdn_edges_as_case_hosts() -> None:
    """Real case 2026-11-14: the assessment read `case_hosts=5` for itcy-sysvalidatorit.shop,
    four of them Cloudflare addresses tagged `noise:cdn` (the planner digest already said 1)."""
    from tia.assessment.evidence import trait_facts

    cdn = [{"category": "cdn", "provider": "cloudflare", "reason": "in a cloudflare range"}]
    shop = _entity("domain", "itcy-sysvalidatorit.shop")
    own = _entity("ipv4", "213.111.148.242")
    edges = [_entity("ipv4", "104.21.34.87", noise=cdn), _entity("ipv6", "2606:4700::1", noise=cdn)]
    rels = [_rel("resolves_to", shop, h) for h in [own, *edges]]
    facts = trait_facts([shop, own, *edges], rels)
    assert "case_hosts=1" in facts[str(shop.id)]


def test_confidence_may_differ_from_the_computed_level_with_a_cited_reason() -> None:
    """ADR-0007 (analyst 2026-11-12): the computed level is indicative. The LLM's level stands at
    any distance from it when the justification cites evidence, and never without. Code review
    F-020 (T1.40): a jump across the whole scale needs two distinct ids, one of them decisive."""
    pack = pack_fixture()
    assert check(pack, argued="high", justification="Corroborated twice [E:4][E:5].").ok
    one_cite = check(pack, argued="high", computed="low")  # two levels, cited [E:4] only
    assert any("moves the confidence 2 levels" in e for e in one_cite.errors)
    decisive = [("E:4", "Both domains present one certificate [E:4].")]
    undecided = check(pack, argued="high", computed="low", justification="Twice over [E:5][E:6].")
    assert any("one of them listed as decisive" in e for e in undecided.errors)
    assert check(
        pack,
        argued="high",
        computed="low",
        justification="One certificate on both domains, seen twice [E:4][E:5].",
        decisive=decisive,
    ).ok
    bare = check(pack, argued="low", justification="Feels weak.")
    assert any("needs a justification citing evidence" in e for e in bare.errors)
    far = check(pack, argued="high", computed="low", justification="It feels right.")
    assert any("needs a justification citing evidence" in e for e in far.errors)


def test_decisive_and_generic_traits_must_be_evidence() -> None:
    """ADR-0007: the traits the LLM calls decisive or generic are evidence ids it was shown,
    never both, and their reasons follow the citation rules."""
    pack = pack_fixture()
    ok = check(
        pack,
        decisive=[("E:4", "Both domains present one certificate [E:4].")],
        generic=[("E:6", "192.0.2.10 is the seed's address [E:6].")],
    )
    assert ok.ok and {4, 6} <= ok.cited
    assert not check(pack).errors and any("no decisive" in w for w in check(pack).warnings)
    unknown = check(pack, decisive=[("E:99", "Made up.")])
    assert any("not an evidence id" in e for e in unknown.errors)
    malformed = check(pack, generic=[("the certificate", "No id.")])
    assert any("not an evidence id" in e for e in malformed.errors)
    both = check(pack, decisive=[("E:4", "One cert [E:4].")], generic=[("E:4", "Common [E:4].")])
    assert any("both as decisive and as generic" in e for e in both.errors)
    uncited = check(pack, decisive=[("E:4", "Also seen on 203.0.113.9.")])
    assert any("not in the evidence" in e for e in uncited.errors)


def test_house_style_warnings_do_not_reject() -> None:
    result = check(
        pack_fixture(),
        summary="The domains are probably one operator, about 70% (Moderate) [E:4].",
    )
    assert result.ok
    assert any("row 2" in w for w in result.warnings)
    assert any("percentages" in w for w in result.warnings)
    bare = check(pack_fixture(), gaps=["No WHOIS data for E:2 [E:2]."])
    assert bare.ok and any("by their evidence id" in w for w in bare.warnings)
    assert not any("by their evidence id" in w for w in check(pack_fixture()).warnings)


# -- Markdown safety and the template sandbox ------------------------------------------------


def test_markdown_filters_neutralise_structure() -> None:
    hostile = "![x](http://tracker.example/p.png) <img src=x onerror=alert(1)> | a | [l](j:x)\n# H"
    escaped = md(hostile)
    # Every structural character is backslash-escaped: none is left bare.
    assert not re.search(r"(?<!\\)[!\[\]<>|#]", escaped), escaped
    assert "\n" not in escaped
    assert defang("https://login.example.com/a") == "hxxps[:]//login.example[.]com/a"
    assert defang("192.0.2.10") == "192.0.2[.]10"
    assert defang("user@example.com") == "user@example[.]com"
    assert defang("scoring.yaml") == "scoring.yaml"

    text = prose("Likely one actor [E:4][E: 5].\n\n- ![t](http://x.example/a.png) <b>x</b>")
    first, second = text.split("\n\n")
    assert first == "Likely one actor [E:4][E:5]."
    assert second.startswith("\\-") and not re.search(r"(?<!\\)[!<]", second), second
    assert "](" not in second and "x[.]example/a.png" in second
    # A citation followed by a URL in parentheses must not become a link.
    linked = prose("Cited [E:4](https://evil.example/x)")
    assert linked == "Cited [E:4]\\(hxxps[:]//evil[.]example/x)"
    # HR-17 2026-11-16: a paragraph opening on an IP showed a stray backslash ("\85.137…").
    assert prose("85.137.56.245 [E:1] presents") == "85.137.56[.]245 [E:1] presents"
    assert prose("1. first") == "1\\. first"
    assert prose("2) second") == "2\\) second"
    assert prose("+ plus") == "\\+ plus"


def test_template_sandbox_blocks_internals(tmp_path: Path) -> None:
    (tmp_path / "infra_evil.md.j2").write_text("{{ ''.__class__.__mro__[1].__subclasses__() }}")
    (tmp_path / "infra_typo.md.j2").write_text("{{ cases.title }}")
    (tmp_path / "infra_mutate.md.j2").write_text("{% set _ = case.update({'tlp': 'CLEAR'}) %}")
    renderer = ReportRenderer(tmp_path)
    context = {"case": {"title": "t", "tlp": "RED"}}
    for template_id in ("infra_evil", "infra_typo", "infra_mutate"):
        with pytest.raises(ReportError):
            renderer.render(template_id, context)
    for bad in ("../infra_evil", "Infra", "infra_missing"):
        with pytest.raises(ReportError):
            renderer.render(bad, context)


def test_template_links_are_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside.md.j2"
    outside.write_text("secret")
    reports = tmp_path / "reports"
    reports.mkdir()
    try:
        os.symlink(outside, reports / "infra_link.md.j2")
    except OSError:
        pytest.skip("symlinks need privileges on this platform")
    renderer = ReportRenderer(reports)
    assert renderer.templates() == []
    with pytest.raises(ReportError):
        renderer.render("infra_link", {})


# -- end to end: assessment run through the API, then the Markdown export --------------------


class ScriptedWriter:
    """Fake LLM: each call gets the evidence pack and returns the next scripted answer."""

    name = "mistral"
    capabilities = ProviderCapabilities(json_schema_output=True)

    def __init__(self, script: list[Callable[[str], dict[str, Any]]]):
        self.script, self.calls, self.prompts = script, 0, []

    async def complete(self, req: LLMRequest) -> LLMResponse:
        system = str(req.messages[0]["content"])
        self.prompts.append(system)
        answer = self.script[min(self.calls, len(self.script) - 1)](system)
        self.calls += 1
        return LLMResponse(
            content=json.dumps(answer),
            parsed=answer,
            cost_usd=0.001,
            usage={"input_tokens": 1500, "output_tokens": 300},
        )


def evidence_ids(system: str, kind: str) -> list[int]:
    return [
        int(line.split(" | ", 1)[0].removeprefix("E:"))
        for line in system.splitlines()
        if line.startswith("E:") and f" | {kind} | " in line
    ]


def answer(system: str, *, extra: str = "") -> dict[str, Any]:
    link = evidence_ids(system, "link")[0]
    return {
        "summary": f"The certificates are likely tied to the seed (Low confidence) [E:{link}].",
        "narrative": f"The seed presents the certificates found in CT logs [E:1][E:{link}].{extra}",
        "likelihood": "likely",
        "confidence": "low",
        "confidence_justification": f"A single source and pivot type [E:{link}].",
        "gaps": ["No scanner data on the hosts."],
        "next_steps": [f"Look for hosts presenting the certificate [E:{link}]."],
    }


def name_searches_cluster(settings: ScoringSettings) -> ScoringSettings:
    """The shipped rules keep crt.sh name-search links out of clusters (T1.31.c) and a single
    source with a medium prior below "strong" (F-019). These fixtures build their clusters from
    such links, and test the assessment, not those rules."""
    clustering = settings.scoring.clustering.model_copy(update={"unclustered_transforms": ()})
    link = settings.scoring.link_strength
    bands = link.bands.model_copy(update={"strong_min_source_groups": None})
    link = link.model_copy(update={"bands": bands})
    scoring = settings.scoring.model_copy(update={"clustering": clustering, "link_strength": link})
    return settings.model_copy(update={"scoring": scoring})


def assess_deps(app: Any, factory: Any, writer: ScriptedWriter) -> Any:
    deps, _ = wire(app, factory, {"crtsh": FakeSource("crtsh", crtsh_result())})
    deps.scoring = name_searches_cluster(deps.scoring)
    catalog = Catalog.model_validate(
        {
            "providers": {
                "mistral": {"secret": "mistral", "models": {"m": {"input": 1, "output": 1}}}
            },
            "tasks": {"cluster_assessment": ["mistral/m"]},
        }
    )
    deps.router = LLMRouter(
        catalog,
        load_egress_policy(REPO_ROOT / "config" / "egress_policy.yaml"),
        lambda ref: writer,
    )
    deps.prompts = PromptLoader(REPO_ROOT / "prompts")
    deps.skills = FileSkillStore([REPO_ROOT / "skills"], max_tokens_per_load=2000)
    return deps


async def graph_with_cluster(client: AsyncClient, h: dict[str, str], deps: Any) -> str:
    case_id, entity_id = await seed(client, h, "example.com")
    run = await client.post(
        f"/api/v1/cases/{case_id}/runs",
        json={"entity_id": entity_id, "transform_id": "crtsh.domain_to_certs"},
        headers=h,
    )
    await execute_run(uuid.UUID(run.json()["id"]), deps)
    graph = (await client.get(f"/api/v1/cases/{case_id}/graph")).json()
    assert graph["clusters"], "the crt.sh fixture should form a cluster"
    return case_id


async def start(client: AsyncClient, h: dict[str, str], case_id: str, **body: Any) -> Any:
    return await client.post(f"/api/v1/cases/{case_id}/assessments/runs", json=body, headers=h)


async def test_assessment_run_repairs_then_accepts_and_exports(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    writer = ScriptedWriter(
        [
            lambda s: answer(s, extra=" It also used [E:99]."),  # non-existent evidence
            lambda s: answer(s),
        ]
    )
    deps = assess_deps(app, factory, writer)
    h = {"x-csrf-token": await login(client, app)}
    case_id = await graph_with_cluster(client, h, deps)

    started = await start(client, h, case_id, budget={"max_clusters": 1})
    assert started.status_code == 202, started.text
    assert started.json()["run"]["mode"] == "assessment" and started.json()["clusters"] == 1
    run_id = uuid.UUID(started.json()["run"]["id"])
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED

    # The first answer was rejected; the second, given the validator's errors, was accepted.
    assert writer.calls == 2
    assert "cites E:99, which is not in the evidence" in writer.prompts[1]
    assert "BEGIN DATA" in writer.prompts[0] and "example.com" in writer.prompts[0]
    events = parse_sse((await client.get(f"/api/v1/runs/{run_id}/stream")).text)
    written = [d for _, t, d in events if t == "assessment_written"]
    assert written and written[0]["status"] == "accepted"
    assert events[-1][1] == "run_completed" and "1 accepted" in events[-1][2]["message"]

    listed = (await client.get(f"/api/v1/cases/{case_id}/assessments")).json()
    assert listed[0]["status"] == "accepted" and listed[0]["current"] is True
    assert listed[0]["confidence_computed"] == "low" and listed[0]["confidence_llm"] == "low"
    assert listed[0]["evidence"]["1"]["kind"] == "entity"
    assert "line" not in listed[0]["evidence"]["1"]

    async with factory() as session:
        clusters = list(await session.scalars(select(Cluster)))
        assert len(clusters) == 1 and clusters[0].attributes["key"] == listed[0]["cluster_key"]
        row = await session.scalar(select(Assessment))
        assert row is not None and row.cluster_id == clusters[0].id
        assert row.attributes["attempts"] == 2
        assert (
            row.attributes["prompt"] == "cluster_assessment@v5"
        )  # ADR-0007 judgment, ADR-0008 citations
        audits = {(a.category, a.action) for a in await session.scalars(select(AuditEvent))}
        assert ("assessment", "write") in audits

    # Nothing left to assess for the same members, unless forced.
    again = await start(client, h, case_id, cluster_keys=[listed[0]["cluster_key"]])
    assert again.status_code == 422 and "already has an assessment" in again.json()["detail"]

    templates = (await client.get("/api/v1/reports/templates")).json()
    assert {"id": "infra_assessment"} in templates
    exported = await client.post(f"/api/v1/cases/{case_id}/reports", json={}, headers=h)
    assert exported.status_code == 201, exported.text
    report = exported.json()
    text = report["markdown"]
    assert text.startswith("**TLP:AMBER**") and text.rstrip().endswith("**TLP:AMBER**")
    assert "likely tied to the seed" in text and "example[.]com" in text
    assert "## Appendix: evidence" in text and "**[E:1]**" in text
    assert report["filename"].endswith("-infra-assessment-tlp-amber.md")
    async with factory() as session:
        stored = await session.scalar(select(Report))
        assert stored is not None and stored.attributes["sha256"] == report["sha256"]


def _sentences(markdown: str) -> int:
    """Sentences in the body: between the title and the footer rule, markup and citations out."""
    body = markdown.split("\n# ", 1)[1].split("\n", 1)[1].split("\n---\n", 1)[0]
    text = re.sub(r"\[E:\d+\]|\*\*", "", body)
    return len([s for s in re.split(r"(?<=[.!?])\s+", text.strip()) if s.strip()])


async def test_executive_summary_leads_with_the_key_judgment(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    deps = assess_deps(app, factory, ScriptedWriter([answer]))
    h = {"x-csrf-token": await login(client, app)}
    case_id = await graph_with_cluster(client, h, deps)
    templates = (await client.get("/api/v1/reports/templates")).json()
    assert {"id": "infra_executive_summary"} in templates
    body = {"template_id": "infra_executive_summary"}

    # Before any assessment: no judgment is invented.
    before = await client.post(f"/api/v1/cases/{case_id}/reports", json=body, headers=h)
    assert before.status_code == 201, before.text
    assert "None yet: no cluster has an accepted assessment." in before.json()["markdown"]

    started = await start(client, h, case_id, budget={"max_clusters": 1})
    assert await execute_run(uuid.UUID(started.json()["run"]["id"]), deps) is RunStatus.COMPLETED
    exported = await client.post(f"/api/v1/cases/{case_id}/reports", json=body, headers=h)
    report = exported.json()
    text = report["markdown"]
    assert text.startswith("**TLP:AMBER**") and text.rstrip().endswith("**TLP:AMBER**")
    # Key judgment first, the computed confidence, at most 5 sentences (skills/intel-writing).
    first = text.split("# Executive summary:", 1)[1].split("\n", 2)[2].lstrip()
    assert first.startswith(
        "**Key judgment** (assessment, Low confidence): The certificates are likely tied"
    )
    # HR-17 review 2026-11-28: the computed level is labelled, never read as the judgment.
    assert "Computed signals (rules, indicative): **Low**" in text
    assert "We hold this" not in text
    assert "Next step: Look for hosts presenting the certificate" in text
    assert _sentences(text) <= 5
    assert report["filename"].endswith("-infra-executive-summary-tlp-amber.md")


async def test_the_reports_name_the_urls_that_serve_a_file(
    client: AsyncClient, memory_app: Any
) -> None:
    """HR-17 review 2026-11-28 (UAT-12643): urlscan found `…:8000/files/ovl.exe`, the RAT the
    report named, but no report showed it because it joined no cluster. A URL that serves a file
    is named in both reports, defanged; a page is not."""
    app, factory = memory_app
    deps = assess_deps(app, factory, ScriptedWriter([answer]))
    h = {"x-csrf-token": await login(client, app)}
    case_id = await graph_with_cluster(client, h, deps)
    seeds = "hxxp://203.0.113[.]7:8000/files/ovl.exe\nhttps://example.org/about.html"
    await client.post(f"/api/v1/cases/{case_id}/seeds", json={"text": seeds}, headers=h)
    started = await start(client, h, case_id, budget={"max_clusters": 1})
    assert await execute_run(uuid.UUID(started.json()["run"]["id"]), deps) is RunStatus.COMPLETED

    texts = {}
    for template in ("infra_assessment", "infra_executive_summary"):
        body = {"template_id": template}
        exported = await client.post(f"/api/v1/cases/{case_id}/reports", json=body, headers=h)
        assert exported.status_code == 201, exported.text
        texts[template] = exported.json()["markdown"]
    for text in texts.values():
        assert "hxxp[:]//203.0.113[.]7:8000/files/ovl.exe" in text
        assert "about.html" not in text and "http://203.0.113.7" not in text
    assert "**URLs serving a file**" in texts["infra_assessment"]
    assert "1 URL(s) serve a file" in texts["infra_executive_summary"]
    assert _sentences(texts["infra_executive_summary"]) <= 5


def test_a_file_url_is_told_by_its_last_path_segment() -> None:
    from tia.reports.context import file_extension

    assert file_extension("http://203.0.113.7:8000/files/ovl.exe") == "exe"
    assert file_extension("https://example.org/dl/Invoice.PDF.LNK?x=1") == "lnk"
    assert file_extension("https://example.org/app.js") is None  # every site serves scripts
    assert file_extension("https://example.org/files/") is None
    assert file_extension("https://example.org/") is None
    assert file_extension("https://[::1") is None  # malformed: no crash


def test_the_pack_says_which_pivots_already_ran() -> None:
    """HR-17 review 2026-11-28: the summary's next step recommended a Shodan certificate search
    the agent had already run. The pack now lists the pivots run from each entity."""
    from tia.assessment.evidence import trait_facts

    cert = _entity("x509_certificate", "ab" * 32, untrusted={"issuer_cn": "DESKTOP-ABC1234"})
    host = _entity("ipv4", "203.0.113.9")
    done = {("shodan.cert_to_hosts", str(cert.id)), ("modat.cert_to_hosts", str(cert.id))}
    facts = trait_facts([cert, host], [_rel("presents_certificate", host, cert)], None, done)
    assert "pivots_run=modat.cert_to_hosts,shodan.cert_to_hosts" in facts[str(cert.id)]
    assert not any(f.startswith("pivots_run=") for f in facts.get(str(host.id), []))


async def test_the_report_shows_the_judgment_next_to_indicative_signals(
    client: AsyncClient, memory_app: Any
) -> None:
    """ADR-0007: the report leads with the assessment's level and its decisive and generic
    traits; the computed level is shown as an indicative signal, and a difference is flagged."""

    def judged(system: str) -> dict[str, Any]:
        link = evidence_ids(system, "link")[0]
        return {
            **answer(system),
            "confidence": "moderate",
            "decisive": [{"id": f"E:{link}", "why": f"One certificate on both [E:{link}]."}],
            "generic": [{"id": "E:1", "why": "The seed itself [E:1]."}],
        }

    app, factory = memory_app
    deps = assess_deps(app, factory, ScriptedWriter([judged]))
    h = {"x-csrf-token": await login(client, app)}
    case_id = await graph_with_cluster(client, h, deps)
    started = await start(client, h, case_id, budget={"max_clusters": 1})
    assert await execute_run(uuid.UUID(started.json()["run"]["id"]), deps) is RunStatus.COMPLETED
    body = {"template_id": "infra_assessment"}
    text = (await client.post(f"/api/v1/cases/{case_id}/reports", json=body, headers=h)).json()[
        "markdown"
    ]
    assert "Moderate confidence (assessment); computed signals Low (indicative)" in text
    assert "**What ties the cluster** (assessment):" in text and "One certificate on both" in text
    assert "**Shared but generic**" in text
    assert "(the assessment differs from the computed signals)" in text


async def test_twice_invalid_assessment_is_stored_as_rejected(
    client: AsyncClient, memory_app: Any
) -> None:
    app, factory = memory_app
    writer = ScriptedWriter([lambda s: answer(s, extra=" Also 198.51.100.7 [E:99].")])
    deps = assess_deps(app, factory, writer)
    h = {"x-csrf-token": await login(client, app)}
    case_id = await graph_with_cluster(client, h, deps)
    started = await start(client, h, case_id, budget={"max_clusters": 1})
    run_id = uuid.UUID(started.json()["run"]["id"])
    assert await execute_run(run_id, deps) is RunStatus.COMPLETED
    assert writer.calls == 2

    listed = (await client.get(f"/api/v1/cases/{case_id}/assessments")).json()
    assert listed[0]["status"] == "rejected"
    assert any("E:99" in e for e in listed[0]["errors"])
    assert any("198.51.100.7" in e for e in listed[0]["errors"])
    # A rejected narrative never reaches the report.
    text = (await client.post(f"/api/v1/cases/{case_id}/reports", json={}, headers=h)).json()[
        "markdown"
    ]
    assert "198.51.100" not in text and "Not assessed yet" in text
    # The analyst can try again: a rejected assessment does not count as done.
    retry = await start(client, h, case_id, cluster_keys=[listed[0]["cluster_key"]])
    assert retry.status_code == 202


async def test_assessment_requests_are_validated(client: AsyncClient, memory_app: Any) -> None:
    app, factory = memory_app
    deps = assess_deps(app, factory, ScriptedWriter([answer]))
    h = {"x-csrf-token": await login(client, app)}
    empty, _ = await seed(client, h, "example.org")
    no_cluster = await start(client, h, empty)
    assert no_cluster.status_code == 422 and "no cluster" in no_cluster.json()["detail"]
    bad_key = await start(client, h, empty, cluster_keys=["../../etc"])
    assert bad_key.status_code == 422
    over = await start(client, h, empty, budget={"max_llm_cost_usd": 1000})
    assert over.status_code == 422
    deps.router = None
    case_id = await graph_with_cluster(client, h, deps)
    no_llm = await start(client, h, case_id)
    assert no_llm.status_code == 422 and "no LLM provider" in no_llm.json()["detail"]
    bad_template = await client.post(
        f"/api/v1/cases/{case_id}/reports", json={"template_id": "../x"}, headers=h
    )
    assert bad_template.status_code == 422
    # Exporting before any assessment still works: computed confidence only.
    plain = await client.post(f"/api/v1/cases/{case_id}/reports", json={}, headers=h)
    assert plain.status_code == 201 and "No cluster has an accepted assessment yet" in plain.text
