"""T2.25.j: the fixes measure 2 of T2.25.i called for in code analysis (header attribution,
documentation sources, protocol messages, triage of server-rendered views and framework-named
files). Each case is the real one the measure found, rebuilt from a few lines."""

from __future__ import annotations

from typing import Any

from tia.codeanalysis import scorer
from tia.codeanalysis.extraction import (
    Extraction,
    Trait,
    _Raw,
    check,
    documentation,
    protocol_message,
)
from tia.codeanalysis.icons import declared_icons
from tia.codeanalysis.triage import SelectedFile
from tia.gateway.sources.github.client import TreeEntry


def entry(path: str, size: int = 1000) -> TreeEntry:
    return TreeEntry(path=path, mode="100644", sha="a" * 40, size=size)


def selected(path: str) -> SelectedFile:
    return SelectedFile(entry(path), "llm", "http_server", "llm")


def raw(kind: str, value: str, line: int = 1, **extra: Any) -> _Raw:
    return _Raw(
        kind=kind, value=value, line_start=line, line_end=line, setting="hardcoded", **extra
    )


def kept(path: str, lines: list[str], item: _Raw) -> tuple[Trait | None, dict[str, int]]:
    out = Extraction()
    return check(item, 1, lines, selected(path), out), out.dropped


# --- fix 4a: the cited line must name the Server header ----------------------------------------


def test_a_server_name_constant_is_not_the_server_header() -> None:
    # Gophish config/config.go:46, sent as `X-Server` by controllers/phish.go:212.
    trait, dropped = kept(
        "config/config.go", ['const ServerName = "gophish"'], raw("http_server_header", "gophish")
    )
    assert trait is None and dropped == {"server_not_named": 1}
    for line in ('w.Header().Set("X-Server", "gophish")', 'server_name "gophish";'):
        trait, _ = kept("a.go", [line], raw("http_server_header", "gophish"))
        assert trait is None, line


def test_a_server_header_still_reads_from_its_usual_spellings() -> None:
    for line in (
        'w.Header().Set("Server", "nightjar")',
        'server_response_header = "nightjar"',  # Octopus's profile
        'self.server_version = "nightjar"',  # http.server
        'SERVER_HEADER = "nightjar"',
        'const ServerHeader = "nightjar"',
    ):
        trait, dropped = kept("a.py", [line], raw("http_server_header", "nightjar"))
        assert trait is not None and trait.value == "nightjar", (line, dropped)


# --- fix 4b: documentation is never a header or favicon source -------------------------------


def test_documentation_paths() -> None:
    for path in ("README.md", "docs/server/configuration.md", "docs/site/public/x.html",
                 "doc/index.rst", "Readme.txt", "documentation/api.adoc"):  # fmt: skip
        assert documentation(path), path
    for path in ("templates/base.html", "src/docsearch.go", "config.json", "notes.txt"):
        assert not documentation(path), path


def test_an_example_response_in_the_readme_is_not_a_header() -> None:
    # interactsh README.md:214, an example HTTP response of oast.pro
    trait, dropped = kept("README.md", ["Server: oast.pro"], raw("http_server_header", "oast.pro"))
    assert trait is None and dropped == {"example_in_docs": 1}
    named = raw("http_header", "1.2.0", name="X-Nightjar")
    trait, dropped = kept("docs/usage.md", ["X-Nightjar: 1.2.0"], named)
    assert trait is None and dropped == {"example_in_docs": 1}
    # interactsh README.md:216, the example response's body; a documentation site's title
    trait, dropped = kept(
        "README.md",
        ["nyyyyyy9pmefcguvhvpvod800"],
        raw("http_body_string", "nyyyyyy9pmefcguvhvpvod800"),
    )
    assert trait is None and dropped == {"example_in_docs": 1}
    trait, _ = kept("docs/index.html", ["<title>Nightjar</title>"], raw("html_title", "Nightjar"))
    assert trait is None
    # a certificate the documentation describes stays (reverse_ssh's generated certificate)
    line = "| Organization | `Cloudflare Inc` |"
    trait, _ = kept("docs/server/configuration.md", [line], raw("tls_subject_o", "Cloudflare Inc"))
    assert trait is not None


def test_a_documentation_sites_favicon_is_not_read() -> None:
    # Sliver docs/sliver-docs/public/favicon.ico: the documentation website's icon
    assert scorer.classify(entry("docs/sliver-docs/public/favicon.ico")) is None
    assert scorer.classify(entry("doc/favicon.png")) is None
    found = scorer.classify(entry("web/public/favicon.ico"))
    assert found is not None and found.read_by == "favicon"


def test_a_documentation_page_declares_no_icon() -> None:
    page = b'<link rel="icon" href="logo.png">'
    pages = [
        (SelectedFile(entry("docs/site/index.html"), "llm", "web_assets", "llm"), page),
        (SelectedFile(entry("web/index.html"), "llm", "web_assets", "llm"), page),
    ]
    tree = [entry("docs/site/logo.png"), entry("web/logo.png")]
    assert [f.entry.path for f in declared_icons(pages, tree, set())] == ["web/logo.png"]


# --- fix 4c: an SSH message is not an HTTP body --------------------------------------------------

SSH_HANDLER = [
    "package handlers",
    'import "golang.org/x/crypto/ssh"',
    "func Forward(req *ssh.Request) {",
    '    req.Reply(false, []byte("Unable to open remote forward"))',
    "}",
]


def test_a_message_in_a_file_that_speaks_ssh_only_is_not_a_body() -> None:
    # reverse_ssh internal/server/handlers/remotedynamicforward.go:32
    item = raw("http_body_string", "Unable to open remote forward", line=4)
    trait, dropped = kept("handlers/forward.go", SSH_HANDLER, item)
    assert trait is None and dropped == {"protocol_message": 1}
    assert protocol_message("\n".join(SSH_HANDLER))


def test_an_ssh_identification_string_is_not_a_server_header() -> None:
    # reverse_ssh internal/server/sshd.go:365
    line = 'ServerVersion: "SSH-2.0-OpenSSH_8.0",'
    trait, dropped = kept("sshd.go", [line], raw("http_server_header", "SSH-2.0-OpenSSH_8.0"))
    assert trait is None and dropped == {"protocol_message": 1}


def test_texts_of_files_that_speak_http_or_no_protocol_are_kept() -> None:
    both = [*SSH_HANDLER[:3], '    http.Error(w, "Unable to open remote forward", 500)', "}"]
    item = raw("http_body_string", "Unable to open remote forward", line=4)
    trait, _ = kept("handlers/forward.go", both, item)
    assert trait is not None
    # ARTEX web/src/config/app-config.ts: a UI config module names no protocol
    config = ["export const APP_CONFIG = {", '  description: "LLM console for pentests",', "};"]
    trait, _ = kept(
        "web/app-config.ts", config, raw("http_body_string", "LLM console for pentests", 2)
    )
    assert trait is not None
    # a template is never checked (markup, not code)
    trait, _ = kept(
        "ssh/banner.html", ["<p>ssh gateway</p>"], raw("http_body_string", "ssh gateway")
    )
    assert trait is not None


# --- fix 7: triage of server-rendered views and framework-named files -------------------------


def test_razor_views_score_like_templates() -> None:
    # Covenant Pages/_Host.cshtml (its title) was ranked 118th as an unknown extension.
    view = scorer.classify(entry("Covenant/Pages/_Host.cshtml"))
    page = scorer.classify(entry("Covenant/Pages/_Host.tmpl"))
    assert view is not None and page is not None and view.score == page.score


def test_a_code_file_named_after_the_framework_scores_up() -> None:
    # Covenant/Covenant.cs holds `"CN=Covenant"` (its certificate), ranked 152nd.
    plain = scorer.classify(entry("Covenant/Covenant.cs"))
    named = scorer.classify(entry("Covenant/Covenant.cs"), "covenant")
    assert plain is not None and named is not None
    assert named.score == plain.score + scorer.FRAMEWORK_NAME_SCORE
    # an image or a documentation page named after it is not code
    for path in ("static/covenant.svg", "covenant.md"):
        a, b = scorer.classify(entry(path)), scorer.classify(entry(path), "covenant")
        assert a is not None and b is not None and a.score == b.score, path
    ranked = [
        c.entry.path for c in scorer.rank([entry("a/util.cs"), entry("Covenant.cs")], "covenant")
    ]
    assert ranked[0] == "Covenant.cs"


def test_a_one_attribute_dn_string_gives_the_fields_value() -> None:
    # Covenant/Covenant.cs:202 `CreateSelfSignedCertificate(address, "CN=Covenant")`: the
    # public rule's CN is `Covenant`, not `CN=Covenant` (T2.25.j re-measure).
    line = 'var c = Utilities.CreateSelfSignedCertificate(address, "CN=Covenant");'
    trait, _ = kept("Covenant/Covenant.cs", [line], raw("tls_subject_cn", "CN=Covenant"))
    assert trait is not None and trait.value == "Covenant"
    trait, _ = kept("gen.py", ['subject = "O = Nightjar"'], raw("tls_subject_o", "O = Nightjar"))
    assert trait is not None and trait.value == "Nightjar"
    # another attribute, or a full DN, is left as written (and checked as usual)
    trait, _ = kept("gen.py", ['cn = "O=Nightjar"'], raw("tls_subject_cn", "O=Nightjar"))
    assert trait is not None and trait.value == "O=Nightjar"
    trait, _ = kept("gen.py", ['dn = "CN=a,O=b"'], raw("tls_subject_cn", "CN=a,O=b"))
    assert trait is None or trait.value == "CN=a,O=b"


def test_a_heading_reported_as_the_title_is_body_text() -> None:
    # interactsh pkg/server/http_server.go:255 `const banner = `<h1> Interactsh Server </h1>`
    line = "const banner = `<h1> Interactsh Server </h1>`"
    out = Extraction()
    trait = check(raw("html_title", "Interactsh Server"), 1, [line], selected("srv.go"), out)
    assert trait is not None and trait.kind == "http_body_string"
    assert out.relabelled == {"heading_title": 1}
    # a real title on the same lines stays a title; a short heading is dropped
    page = ["<title>Nightjar</title><h1>Nightjar</h1>"]
    trait, _ = kept("index.html", page, raw("html_title", "Nightjar"))
    assert trait is not None and trait.kind == "html_title"
    trait, dropped = kept("index.html", ["<h2>Home</h2>"], raw("html_title", "Home"))
    assert trait is None and dropped == {"heading_not_title": 1}
