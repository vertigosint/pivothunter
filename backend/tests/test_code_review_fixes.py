"""T1.32.i: the analyst's review of two real runs (PentAGI, Strix; 2026-11-16).

The file excerpts below are verbatim lines of the analysed commits (vxcontrol/pentagi@cffed94,
MIT; usestrix/strix@4719329, Apache-2.0), cited per constant.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tests.test_code_extraction import run, selected, trait
from tia.codeanalysis.extraction import Trait
from tia.codeanalysis.icons import declared_icons, icon_hrefs, resolve
from tia.codeanalysis.rules import build_rules, default_generic, framework_ports, tool_rules
from tia.codeanalysis.scorer import classify
from tia.config.settings import REPO_ROOT
from tia.gateway.sources.github.client import TreeEntry, git_blob_sha

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "github"

# frontend/scripts/generate-ssl.ts, lines 50-62 (PentAGI)
PENTAGI_SSL = """    // Generate CA
    execSync(`openssl genrsa -out ${caKeyPath} 4096`);
    execSync(`openssl req -new -x509 -days 3650 -key ${caKeyPath} -out ${caCertPath} \\
    -subj "/C=US/ST=NY/L=NY/O=PentAGI/OU=Project/CN=PentAGI CA" \\
`);
    // Generate server key and CSR
    execSync(`openssl genrsa -out ${serverKeyPath} 2048`);
    execSync(`openssl req -new -key ${serverKeyPath} -out ${serverCsrPath} \\
    -subj "/C=US/ST=NY/L=NY/O=PentAGI/OU=Project/CN=localhost" \\
`);
"""
# strix/config/codex.py, lines 44-46
STRIX_CODEX = """CALLBACK_HOST = "localhost"
CALLBACK_PORT = 1455
CALLBACK_PATH = "/auth/callback"
"""
# strix/interface/cloud/http.py, line 1
STRIX_CLIENT = '"""HTTP client for the managed Strix platform API (app.strix.ai)."""\n'
# strix/interface/viewer/server.py, line 149
STRIX_VIEWER = '        server_version = "StrixViewer/1.0"\n'
# strix/config/models.py, lines 887-890
STRIX_ATTRIBUTION = """APP_ATTRIBUTION_HEADERS = {
    "HTTP-Referer": "https://strix.ai",
    "X-Title": "Strix",
}
"""
# frontend/vite.config.ts, line 16 (PentAGI)
PENTAGI_VITE = (
    "    const vitePort = viteEnv.VITE_PORT ? Number.parseInt(viteEnv.VITE_PORT, 10) : 8000;\n"
)
# strix/interface/viewer/static/index.html, lines 1-8
STRIX_INDEX = """<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <link rel="icon" type="image/png" href="./logo.png" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="color-scheme" content="dark" />
    <title>Strix Results</title>
"""


def kinds(out: Any) -> list[tuple[str, str]]:
    return [(t.kind, t.value) for t in out.traits]


# --- 1. a generated CA is the served certificate's issuer ------------------------------------


async def test_a_generated_ca_becomes_the_issuer_and_the_signed_cert_stays_the_subject() -> None:
    f = selected("frontend/scripts/generate-ssl.ts", PENTAGI_SSL.encode())
    answer = {
        "traits": [
            trait("tls_subject_cn", "PentAGI CA", 4),
            trait("tls_subject_o", "PentAGI", 4),
            trait("tls_subject_ou", "Project", 4),
            trait("tls_subject_cn", "localhost", 9),
            trait("tls_subject_o", "PentAGI", 9),
        ]
    }
    out, _ = await run([(f, PENTAGI_SSL.encode())], [answer])
    assert kinds(out) == [
        ("tls_issuer_cn", "PentAGI CA"),
        ("tls_issuer_o", "PentAGI"),
        ("tls_subject_ou", "Project"),
        ("tls_subject_cn", "localhost"),
        ("tls_subject_o", "PentAGI"),
    ]
    assert out.relabelled == {"ca_issuer": 2}
    shodan = next(r for r in build_rules(out.traits, framework="vxcontrol/pentagi")["rules"]
                  if r["tool"] == "shodan")  # fmt: skip
    # The GitGuardian article's query (240 hosts on 2026-11-07).
    assert shodan["query"].startswith('ssl.cert.issuer.cn:"PentAGI CA"')


def test_a_host_name_under_ca_is_not_an_authority() -> None:
    from tia.codeanalysis.extraction import _CA_NAME_RE

    assert not _CA_NAME_RE.search("console.example.ca")
    assert _CA_NAME_RE.search("Testing Root CA") and _CA_NAME_RE.search(
        "Acme Certificate Authority"
    )


# --- 2. an icon a page declares is read by code ----------------------------------------------


def entry(path: str, data: bytes = b"\x89PNG....") -> TreeEntry:
    return TreeEntry(path=path, mode="100644", sha=git_blob_sha(data), size=len(data))


def test_icon_links_are_parsed_and_resolved_inside_the_repository() -> None:
    assert icon_hrefs(STRIX_INDEX) == ["./logo.png"]
    multiline = '<link\n  rel="shortcut icon"\n  href="/favicon/favicon.ico"\n/>'
    assert icon_hrefs(multiline) == ["/favicon/favicon.ico"]
    assert icon_hrefs('<link rel="apple-touch-icon" href="a.png">') == []
    page = "strix/interface/viewer/static/index.html"
    assert resolve(page, "./logo.png") == ["strix/interface/viewer/static/logo.png"]
    assert resolve("frontend/index.html", "/favicon.svg?v=2") == [
        "frontend/favicon.svg",
        "frontend/public/favicon.svg",
        "favicon.svg",
    ]
    hostiles = ("https://evil.example/x.png", "//evil.example/x.png", "data:image/png;base64,AA",
                "{{ icon }}", "logo.png\nX", "ícone.png")  # fmt: skip
    for hostile in hostiles:
        assert resolve(page, hostile) == [], hostile
    # A path is only looked up in the repository's own tree: `..` may move within it, never
    # above its root.
    assert resolve("web/index.html", "../../x.png") == []
    assert resolve("web/static/index.html", "../icons/x.png") == ["web/icons/x.png"]


def test_declared_icons_come_from_read_pages_only_capped_and_never_twice() -> None:
    page = selected("strix/interface/viewer/static/index.html", STRIX_INDEX.encode())
    tree = [
        entry("strix/interface/viewer/static/logo.png"),
        entry("strix/interface/viewer/static/index.html", STRIX_INDEX.encode()),
    ]
    found = declared_icons([(page, STRIX_INDEX.encode())], tree, already=set())
    assert [(f.entry.path, f.read_by, f.selected_by) for f in found] == [
        ("strix/interface/viewer/static/logo.png", "favicon", "code")
    ]
    assert declared_icons([(page, STRIX_INDEX.encode())], tree, {found[0].entry.path}) == []
    assert declared_icons([(page, STRIX_INDEX.encode())], tree[1:], set()) == []  # not in tree
    many = "".join(f'<link rel="icon" href="i{n}.png">' for n in range(5))
    page2 = selected("web/index.html", many.encode())
    tree2 = [entry(f"web/i{n}.png") for n in range(5)]
    assert len(declared_icons([(page2, many.encode())], tree2, set())) == 2
    not_a_page = selected("web/app.js", many.encode())
    assert declared_icons([(not_a_page, many.encode())], tree2, set()) == []


async def test_strix_declared_logo_gives_the_articles_favicon_hash() -> None:
    """The icon Strix's viewer declares, read by code, gives the GitGuardian article's
    `http.favicon.hash:-566184040`. The fixture is the verbatim blob
    (usestrix/strix@4719329, `strix/interface/viewer/static/logo.png`, Apache-2.0, git blob
    SHA 699eb837…, checked below)."""
    data = (FIXTURES / "strix_viewer_logo.png").read_bytes()
    assert git_blob_sha(data) == "699eb83737137673585c5d23f4b1d5865a7344aa"
    icon = selected("strix/interface/viewer/static/logo.png", data, read_by="favicon")
    out, fake = await run([(icon, data)], [])
    assert ("favicon_mmh3", "-566184040") in kinds(out) and fake.requests == []


# --- 3. tests, migrations and prompt templates are never candidates -------------------------


def test_test_data_migrations_and_prompt_templates_are_left_out() -> None:
    def scored(path: str) -> Any:
        return classify(TreeEntry(path=path, mode="100644", sha="a" * 40, size=100))

    for path in (
        "backend/pkg/tools/searchers/testdata/ddg_result_golang_http_client.html",
        "backend/pkg/server/response/http_test.go",
        "backend/migrations/sql/20260717_120000_tool_call_id_template_default.sql",
        "tests/test_server.py",
        "web/src/app.test.tsx",
        "web/src/__tests__/page.html",
        "docs/images/favicon-48.ico",
    ):
        assert scored(path) is None, path
    prompt = scored("backend/pkg/templates/prompts/adviser.tmpl")
    page = scored("backend/pkg/templates/pages/login.tmpl")
    assert prompt is not None and page is not None and prompt.score < page.score
    assert scored("backend/pkg/server/router.go") is not None


# --- 4. Server values must be named; client headers are request headers ----------------------


async def test_server_must_be_named_and_attribution_headers_are_dropped() -> None:
    client = selected("strix/interface/cloud/http.py", STRIX_CLIENT.encode())
    viewer = selected("strix/interface/viewer/server.py", STRIX_VIEWER.encode())
    headers = selected("strix/config/models.py", STRIX_ATTRIBUTION.encode())
    out, _ = await run(
        [
            (client, STRIX_CLIENT.encode()),
            (viewer, STRIX_VIEWER.encode()),
            (headers, STRIX_ATTRIBUTION.encode()),
        ],
        [
            {"traits": [trait("http_server_header", "Strix", 1)]},
            {"traits": [trait("http_server_header", "StrixViewer/1.0", 1)]},
            {
                "traits": [
                    trait("http_header", "Strix", 3, name="X-Title"),
                    trait("http_header", "https://strix.ai", 2, name="HTTP-Referer"),
                ]
            },
        ],  # fmt: skip
    )
    assert kinds(out) == [("http_server_header", "StrixViewer/1.0")]
    assert out.dropped["server_not_named"] == 1 and out.dropped["shape:request_header"] == 2


# --- 5. generic headers stay building blocks (analyst 2026-11-16) -----------------------------


def test_generic_headers_narrow_once_per_name_and_the_core_rule_stays() -> None:
    """Analyst 2026-11-16: a generic value is never excluded, it may narrow a wider rule. Free
    Shodan counts that day: the banner alone 12, with `Content-Type: text/html` 12, with
    `application/json` 0, with both JSON and octet-stream 0."""

    def t(kind: str, value: str, **extra: Any) -> Trait:
        return Trait(kind=kind, value=value, path="server.py", blob_sha="a" * 40, source="llm",
                     **extra)  # fmt: skip

    traits = [
        t("http_server_header", "StrixViewer/1.0"),
        t("http_header", "application/json", name="Content-Type"),
        t("http_header", "application/octet-stream", name="Content-Type"),
        t("http_body_string", "404 Not Found"),
    ]
    out = build_rules(traits, framework="usestrix/strix")
    shodan = [(r["query"], r.get("variant")) for r in out["rules"] if r["tool"] == "shodan"]
    # One Content-Type only (two cannot both be true of one response); the generic body string
    # still narrows; the core rule without generic values comes too.
    assert shodan == [
        ('"Server: StrixViewer/1.0" "Content-Type: application/json" http.html:"404 Not Found"',
         None),
        ('"Server: StrixViewer/1.0"', "core"),
    ]  # fmt: skip
    assert all(label["tools"] for label in out["labels"])  # no value is excluded


# --- 6. ports ----------------------------------------------------------------------------------


async def test_callback_and_dev_server_ports_are_dropped() -> None:
    codex = selected("strix/config/codex.py", STRIX_CODEX.encode())
    vite = selected("frontend/vite.config.ts", PENTAGI_VITE.encode())
    out, _ = await run(
        [(codex, STRIX_CODEX.encode()), (vite, PENTAGI_VITE.encode())],
        [
            {"traits": [trait("default_port", "1455", 2)]},
            {"traits": [trait("default_port", "8000", 1, setting="configurable_default")]},
        ],
    )
    assert out.traits == []
    assert out.dropped == {"callback_port": 1, "dev_server_port": 1}


def test_published_ports_win_over_code_defaults() -> None:
    def port(value: str, path: str) -> Trait:
        return Trait(kind="default_port", value=value, path=path, blob_sha="a" * 40,
                     source="llm", setting="configurable_default")  # fmt: skip

    title = Trait(kind="html_title", value="PentAGI", path="frontend/index.html",
                  blob_sha="a" * 40, source="llm")  # fmt: skip
    traits = [
        title,
        port("8080", "backend/pkg/config/config.go"),
        port("8443", "docker-compose.yml"),
    ]
    generic = default_generic()
    assert [traits[i].value for i in framework_ports(traits, generic)] == ["8443"]
    variants = [
        r for r in tool_rules("shodan", traits, generic, "vxcontrol/pentagi") if r["variant"]
    ]
    assert [r["query"] for r in variants] == ['http.title:"PentAGI" port:8443']
    # The main Compose file wins over an add-on stack's.
    addon = [*traits, port("4000", "docker-compose-langfuse.yml")]
    assert [addon[i].value for i in framework_ports(addon, generic)] == ["8443"]
    only_addon = [title, port("4000", "docker-compose-langfuse.yml")]
    assert [only_addon[i].value for i in framework_ports(only_addon, generic)] == ["4000"]
    # No deploy file: the code defaults still count (Mythic's CLI defaults, T1.32.h).
    no_deploy = [title, port("7443", "Mythic_CLI/src/cmd/config/env.go")]
    assert [no_deploy[i].value for i in framework_ports(no_deploy, generic)] == ["7443"]


# --- 7. the image ships the triage examples -----------------------------------------------------


def test_the_api_image_ships_the_approved_eval_cases() -> None:
    dockerfile = (REPO_ROOT / "docker" / "Dockerfile.api").read_text(encoding="utf-8")
    ignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "COPY eval/code/cases /app/eval/code/cases" in dockerfile
    assert "!eval/code/cases/" in ignore
    # Only the cases reach the image: recordings and results stay out of the build context.
    assert not any(line.startswith("!eval/") and "cases" not in line for line in ignore)


def test_a_page_title_ranks_before_titles_found_in_code() -> None:
    def title(value: str, path: str) -> Trait:
        return Trait(kind="html_title", value=value, path=path, blob_sha="a" * 40, source="llm")

    traits = [
        title("STRIX", "strix/interface/cli.py"),
        title("Strix Security Report", "strix/interface/viewer/report_pdf.py"),
        title("Strix Results", "strix/interface/viewer/static/index.html"),
    ]
    shodan = [r["query"] for r in tool_rules("shodan", traits, default_generic(), "usestrix/strix")]
    assert shodan[0] == 'http.title:"Strix Results"'


async def test_an_api_spec_title_is_not_a_page_title() -> None:
    spec = b"info:\n  description: Swagger API for PentAGI\n  title: PentAGI Swagger API\n"
    f = selected("backend/pkg/server/docs/swagger.yaml", spec)
    answer = {"traits": [trait("http_body_string", "Swagger API for PentAGI", 2),
                         trait("html_title", "PentAGI Swagger API", 3)]}  # fmt: skip
    out, _ = await run([(f, spec)], [answer])
    assert out.traits == [] and out.dropped == {"api_spec_title": 2}


# core/weblistener.py, lines 189-193 (Octopus, mhaskar/Octopus, GPL-3.0)
OCTOPUS_INDEX = (
    '@app.route("/")\n'
    "def index():\n"
    '    resp = make_response("<title>Under development</title><center><h1>Under development '
    'server</h1></center>")\n'
    '    resp.headers["Server"] = server_response_header\n'
    "    return resp\n"
)  # the verbatim lines, split only to fit the line length


async def test_a_page_literal_around_a_kept_title_gives_its_body_hash() -> None:
    import hashlib

    f = selected("core/weblistener.py", OCTOPUS_INDEX.encode())
    out, _ = await run([(f, OCTOPUS_INDEX.encode())],
                       [{"traits": [trait("html_title", "Under development", 3, 5)]}])  # fmt: skip
    body = "<title>Under development</title><center><h1>Under development server</h1></center>"
    # The analyst's Censys hash of this page (a private code-eval case), recomputed by code.
    assert hashlib.sha256(body.encode()).hexdigest().startswith("26f76fcf")
    assert ("http_body_sha256", hashlib.sha256(body.encode()).hexdigest()) in kinds(out)
    assert out.derived == {"body_from_title": 1}


async def test_no_body_hash_from_an_assembled_or_partial_literal() -> None:
    for line in (
        'page = "<title>Nightjar</title><p>" + name + "</p>"',
        'page = "<title>Nightjar</title><p>static</p>"',  # an assignment, not served as is
        'page = "<title>Nightjar</title><p>%s</p>" % name',
        'page = "<title>Nightjar</title>".format(x)',
        'page = f"<title>Nightjar</title>{x}"',
    ):
        data = (line + "\n").encode()
        out, _ = await run([(selected("web.py", data), data)],
                           [{"traits": [trait("html_title", "Nightjar", 1)]}])  # fmt: skip
        assert [k for k, _ in kinds(out)] == ["html_title"], line
