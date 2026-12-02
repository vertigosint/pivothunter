"""Framework code-analysis eval (T1.34): cases, scoring, recording and the CI replay gate."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from pydantic import ValidationError

from tests.private_data import requires
from tia.config.settings import REPO_ROOT
from tia.eval.code import (
    RECORDABLE_LICENCES,
    CodeCase,
    CodeRecording,
    RecordedResponse,
    RecordingTransport,
    ReplayTransport,
    code_recording_path,
    compare_table,
    load_code_cases,
    replay_case,
    score,
)

ROOT = REPO_ROOT / "eval" / "code"
SHA = "a" * 40


def case(**overrides: Any) -> CodeCase:
    base: dict[str, Any] = {
        "id": "nightjar",
        "title": "Nightjar",
        "review_status": "approved",
        "hr": "HR-42",
        "provided_by": "test",
        "repository": {"url": "https://github.com/acme/nightjar", "commit": SHA, "licence": "MIT"},
        "expected_traits": [
            {"kind": "html_title", "value": "Nightjar Console", "analyst_value": "Nightjar",
             "match": "contains", "at": [{"path": "web/config.ts"}]},
            {"kind": "http_server_header", "value": "nginx", "generic": True},
            {"kind": "default_port", "value": "7443", "setting": "configurable_default"},
            {"kind": "default_port", "value": "8080", "setting": "operator_example"},
        ],
        "observed_only": [{"kind": "jarm", "value": "2ad2ad", "reason": "not_from_code"}],
        "analyst_rules": {
            "shodan": [
                'http.title:"Nightjar" port:7443',
                '"Server: nginx" port:8080',
                "ssl.jarm:2ad2ad",
                'http.html:"nightjar-react"',
            ],
            "modat": ['same_service(port=7443 http.title="Nightjar")'],
        },
    }  # fmt: skip
    base.update(overrides)
    return CodeCase.model_validate(base)


def rule(tool: str, query: str, *pairs: tuple[int, str], field: str = "f") -> dict[str, Any]:
    """A generated rule as `build_rules` gives it: `uses` index the traits."""
    return {
        "tool": tool,
        "query": query,
        "uses": [i for i, _ in pairs],
        "clauses": [{"field": field, "value": v} for _, v in pairs],
    }


# --- cases -------------------------------------------------------------------------------------


@requires("eval/code/gate.yaml", "eval/code/recordings")
def test_every_shipped_case_loads_strictly() -> None:
    cases = load_code_cases(ROOT / "cases")
    approved = {c.id for c in cases if c.review_status == "approved"}
    assert approved >= {"artex", "mythic", "octopus"}  # HR-42, analyst 2026-11-15
    # Drafts (T1.32.i: pentagi, strix) wait for the analyst; only approved cases reach the gate
    # (`test_the_gate_lists_approved_recorded_cases_only`) and the triage examples.
    for c in cases:
        assert c.recordable and c.repository.licence in RECORDABLE_LICENCES


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"surprise": 1}, "extra"),
        ({"repository": {"url": "https://github.com/a/b", "commit": "main", "licence": "MIT"}},
         "40-character"),
        ({"expected_traits": [{"kind": "jarm", "value": "x"}]}, "unknown trait kind"),
        ({"id": "Bad Id"}, "lowercase"),
        ({"expected_traits": []}, "at least 1"),
    ],
)  # fmt: skip
def test_a_bad_case_is_refused(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        case(**overrides)


def test_a_case_id_must_match_its_file(tmp_path: Path) -> None:
    raw = case().model_dump(mode="json")
    (tmp_path / "other.yaml").write_text(yaml.safe_dump(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="must match the file name"):
        load_code_cases(tmp_path)


# --- scoring ----------------------------------------------------------------------------------


def test_scores() -> None:
    traits = [
        {"kind": "html_title", "value": "Nightjar Console"},
        {"kind": "http_server_header", "value": "nginx"},
        {"kind": "html_title", "value": "Other"},
        {"kind": "tls_subject_o", "value": "7443"},  # same value, another family
    ]
    rules = [
        rule(
            "shodan",
            'http.title:"Nightjar Console" ssl:"7443"',
            (0, "Nightjar Console"),
            (3, "7443"),
        ),
        rule("shodan", '"Server: nginx" http.title:"Other"', (1, "Server: nginx"), (2, "Other")),
    ]
    out = score(case(), traits, rules)
    assert out["trait_recall"] == 0.5  # title and Server found; 7443 and 8080 not
    by_rule = {r["rule"]: r for r in out["rules"]}
    title = by_rule['http.title:"Nightjar" port:7443']
    # The certificate's "7443" does not stand for the port: same value, another family.
    assert title["status"] == "partial" and title["needed"] == ["port:7443", "title:Nightjar"]
    assert title["best"] == 'http.title:"Nightjar Console" ssl:"7443"'
    # The operator's example port is never required: the Server header alone is enough.
    assert by_rule['"Server: nginx" port:8080']["status"] == "full"
    assert by_rule["ssl.jarm:2ad2ad"]["status"] == "unreachable"
    # `Nightjar` is not a token of `nightjar-react`: nothing reachable is needed.
    assert by_rule['http.html:"nightjar-react"']["status"] == "unreachable"
    assert by_rule['same_service(port=7443 http.title="Nightjar")']["status"] == "reference"
    assert (out["rules_full"], out["rules_scored"]) == (1, 2)
    assert out["extra_values"] == ["Other"]


def test_a_subject_does_not_cover_an_issuer_rule() -> None:
    issuer = case(
        expected_traits=[{"kind": "tls_issuer_cn", "value": "Nightjar CA"}],
        observed_only=[],
        analyst_rules={"shodan": ['ssl.cert.issuer.cn:"Nightjar CA"']},
    )
    as_subject = [{"kind": "tls_subject_cn", "value": "Nightjar CA"}]
    as_issuer = [{"kind": "tls_issuer_cn", "value": "Nightjar CA"}]
    wrong = rule("shodan", 'ssl.cert.subject.cn:"Nightjar CA"', (0, "Nightjar CA"),
                 field="ssl.cert.subject.cn")  # fmt: skip
    right = rule("shodan", 'ssl.cert.issuer.cn:"Nightjar CA"', (0, "Nightjar CA"),
                 field="ssl.cert.issuer.cn")  # fmt: skip
    text = rule("censys", '"Nightjar CA"', (0, "Nightjar CA"), field="text")
    assert score(issuer, as_subject, [wrong])["rules"][0]["status"] == "none"
    assert score(issuer, as_issuer, [right])["rules"][0]["status"] == "full"
    # Full text names no role: it finds the value in either.
    either = issuer.model_copy(update={"analyst_rules": {"censys": ['"Nightjar CA" tls']}})
    assert score(either, as_subject, [text])["rules"][0]["status"] == "full"


def test_no_generated_rule_scores_none() -> None:
    out = score(case(), [], [])
    assert out["trait_recall"] == 0.0
    assert {r["status"] for r in out["rules"]} == {"none", "unreachable", "reference"}


def test_compare_table_reads_result_files() -> None:
    doc = {"results": [{"case_id": "x", "trait_recall": 0.5, "rules_full": 1, "rules_scored": 2,
                        "llm_cost_usd": 0.01}]}  # fmt: skip
    assert "x" in compare_table([doc, doc]) and "50%" in compare_table([doc])


# --- recording ---------------------------------------------------------------------------------


def _upstream(request: httpx.Request) -> httpx.Response:
    body = json.dumps({"path": request.url.path}).encode()
    if request.url.path.endswith("/gz"):
        return httpx.Response(
            200,
            headers={"content-encoding": "gzip", "content-type": "application/json"},
            content=gzip.compress(body),
        )
    return httpx.Response(
        200,
        headers={"content-type": "application/json", "x-ratelimit-remaining": "59",
                 "set-cookie": "s=1", "x-github-request-id": "abc"},
        content=body,
    )  # fmt: skip


@requires("eval/code/gate.yaml", "eval/code/recordings")
async def test_the_recording_keeps_no_request_header_and_obeys_the_licence() -> None:
    blob = f"https://api.github.com/repos/a/b/git/blobs/{SHA}"
    for keep in (True, False):
        transport = RecordingTransport(httpx.MockTransport(_upstream), keep_blobs=keep)
        async with httpx.AsyncClient(transport=transport) as http:
            headers = {"Authorization": "Bearer ghp_secret0000000000000000000000000000"}
            await http.get("https://api.github.com/repos/a/b", headers=headers)
            gz = await http.get("https://api.github.com/repos/a/b/gz")
            await http.get(blob, headers=headers)
        assert gz.json() == {"path": "/repos/a/b/gz"}  # decoded once, not twice
        text = json.dumps([r.model_dump() for r in transport.responses])
        assert "ghp_" not in text and "Bearer" not in text and "set-cookie" not in text
        assert transport.responses[0].headers == {
            "content-type": "application/json",
            "x-ratelimit-remaining": "59",
        }
        assert any(r.url == blob for r in transport.responses) is keep
        assert transport.blobs_dropped == (0 if keep else 1) and transport.requests == 3


async def test_replay_serves_recorded_answers_and_refuses_the_rest() -> None:
    recorded = RecordedResponse(
        method="GET", url="https://api.github.com/repos/a/b", status=200, body_b64="e30="
    )
    transport = ReplayTransport([recorded])
    async with httpx.AsyncClient(transport=transport) as http:
        assert (await http.get("https://api.github.com/repos/a/b")).json() == {}
        missing = await http.get("https://api.github.com/repos/a/c")
    assert missing.status_code == 404 and transport.missing == ["/repos/a/c"]


@requires("eval/code/gate.yaml", "eval/code/recordings")
def test_recordings_hold_no_secret() -> None:
    for path in sorted((ROOT / "recordings").glob("*.json.gz")):
        text = gzip.decompress(path.read_bytes()).decode("utf-8")
        assert "Bearer" not in text and "ghp_" not in text and "github_pat_" not in text
        recording = CodeRecording.model_validate_json(text)
        assert all(set(r.headers) <= {"content-type", "x-ratelimit-limit",
                                      "x-ratelimit-remaining", "x-ratelimit-reset"}
                   for r in recording.github)  # fmt: skip


# --- the CI gate ---------------------------------------------------------------------------------


def _gate() -> dict[str, float]:
    if not (ROOT / "gate.yaml").exists():  # the public tree (tests/private_data.py)
        return {}
    raw = yaml.safe_load((ROOT / "gate.yaml").read_text(encoding="utf-8"))
    return {str(k): float(v) for k, v in raw["min_trait_recall"].items()}


@requires("eval/code/gate.yaml", "eval/code/recordings")
def test_the_gate_lists_approved_recorded_cases_only() -> None:
    cases = {c.id: c for c in load_code_cases(ROOT / "cases")}
    for case_id in _gate():
        assert cases[case_id].review_status == "approved"
        recording = CodeRecording.load(code_recording_path(ROOT, case_id))
        assert recording.replayable and recording.commit == cases[case_id].repository.commit


@requires("eval/code/gate.yaml", "eval/code/recordings")
@pytest.mark.parametrize("case_id", sorted(_gate()))
async def test_replayed_trait_recall_holds_its_floor(case_id: str) -> None:
    cases = {c.id: c for c in load_code_cases(ROOT / "cases")}
    recording = CodeRecording.load(code_recording_path(ROOT, case_id))
    result = await replay_case(cases[case_id], recording, repo_root=REPO_ROOT)
    assert result.status == "completed", result.flags
    assert result.replay_missing == []  # every GitHub request was recorded
    assert result.scores["trait_recall"] >= _gate()[case_id], result.scores["traits"]
    # T2.25.d (ADR-0016 E2): the Athar path in shadow covers the analyst's rules at least as
    # well as today's per-engine mappers, and every Athar rule it builds passes `verify`.
    athar = result.scores["athar"]
    assert "error" not in athar, athar
    assert athar["rules_scored"] == result.scores["rules_scored"]
    assert athar["rules_full"] >= result.scores["rules_full"], athar["rules"]
    assert athar["verified"] == athar["athar_rules"] > 0
