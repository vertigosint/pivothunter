"""Generate the ``athar-rules`` expertise pack (T2.25.f, ADR-0016 §6).

What an agent may read about Athar, generated from what TIA itself pins and enforces, so the
pack can never drift from the code: the release and its caps (`tia.athar.profile`), the field
taxonomy (`tia.athar.fields`), each engine's field and fidelity (`tia.athar.convert`), and TIA's
conventions (`tia.athar.produce`). Examples are rules **built by code** from neutral demo values
and written by `tia.athar.writer`; `tests/test_athar_pack.py` checks that each one passes
`verify` and that the committed pack equals what this module builds.

Two things are deliberately left out:

- The spec's own text: its licence is not settled upstream (council, 2026-11-29). The pack
  links the pinned spec instead of copying it.
- The public rules (`eval/athar/rules/upstream-*`): they were written from the same public
  repositories as some eval cases, so they are never fed to a pack or a prompt
  (`eval/athar/README.md`, *Contamination*). The pack links them for the analyst.

No network: ``tia skills sync athar`` only rebuilds ``skills/athar-rules/``. Its hash then no
longer matches ``skills.lock.json`` until the analyst reviews the diff and approves it (HR-10).
"""

from __future__ import annotations

from pathlib import Path

from tia.athar import fields as f
from tia.athar import profile as p
from tia.athar.convert import (
    APPROXIMATE,
    ENGINE_FIELDS,
    ENGINES,
    EXACT,
    PARTIAL,
    RUNNABLE,
    SUPERSET,
    UNSUPPORTED,
)
from tia.athar.loader import AtharRule, Target, Test
from tia.athar.writer import dump, stable_id

PACK_NAME = "athar-rules"
SOURCE_NAME = "athar"  # `tia skills sync athar`
REPO_URL = "https://github.com/Athar-HQ/Athar"
RULES_URL = f"{REPO_URL}/tree/{p.ATHAR_VERSION}/rules"
DEMO_DATE = "2026-11-30"  # fixed: the pack is rebuilt byte for byte
DEFAULT_CATEGORY = "offensive-tool"

# Operator and flag semantics TIA implements (`tia.athar.evaluate`), in TIA's words.
OPERATOR_TEXT: dict[str, str] = {
    "contains": "the value appears anywhere in the field",
    "startswith": "the field starts with the value",
    "endswith": "the field ends with the value",
    "re": "RE2 regular expression (linear time; no backreferences or lookaround)",
    "exists": "`true`: the field is present; `false`: it is absent",
    "gt": "number greater than the value",
    "gte": "number greater than or equal to the value",
    "lt": "number lower than the value",
    "lte": "number lower than or equal to the value",
    "cidr": "an address inside the network",
}
FLAG_TEXT: dict[str, str] = {
    "all": "every value of the list must match (without it, any one is enough)",
    "cased": "match the case exactly (matching ignores case by default)",
    "hex": "the value is written in hexadecimal bytes",
}
FIDELITY_TEXT: dict[str, str] = {
    EXACT: "the engine returns the same hosts as the rule on its data",
    APPROXIMATE: "same intent, looser operator (tokenised text, a prefix searched as a "
    "substring): it may return a few more hosts",
    SUPERSET: "a condition the engine cannot express was dropped: it can only return more hosts",
    PARTIAL: "an alternative of the rule is not covered on this engine (named in the notes): "
    "the query misses what only that alternative finds",
    UNSUPPORTED: "nothing of the rule converts to this engine",
}


def _md_table(header: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def _front_matter(title: str) -> str:
    return f"---\ntitle: {title}\n---\n\n"


# --- references -------------------------------------------------------------------------------


def _syntax() -> str:
    required = ", ".join(f"`{k}`" for k in p.TOP_LEVEL_KEYS if k in p.REQUIRED_KEYS)
    optional = ", ".join(f"`{k}`" for k in p.TOP_LEVEL_KEYS if k not in p.REQUIRED_KEYS)
    operators = _md_table(
        ["Modifier", "Meaning"], [[f"`|{k}`", v] for k, v in sorted(OPERATOR_TEXT.items())]
    )
    flags = _md_table(["Flag", "Meaning"], [[f"`|{k}`", v] for k, v in sorted(FLAG_TEXT.items())])
    return (
        _front_matter("Athar rule syntax (TIA profile)")
        + f"# Athar rule syntax, release {p.ATHAR_VERSION}\n\n"
        f"Pinned spec: [{p.SPEC_URL}]({p.SPEC_URL}) (commit `{p.ATHAR_COMMIT[:12]}`). "
        "This page is TIA's summary of what its parser accepts; the spec is the reference.\n\n"
        "## One rule\n\n"
        "An Athar rule is a YAML document that describes **one service** of a product (one port, "
        "one response). A product with several surfaces (an operator UI, a listener) gets one "
        "alternative per surface, or one rule each.\n\n"
        f"- Required keys: {required}.\n"
        f"- Optional keys: {optional}.\n"
        f"- `status`: {', '.join(sorted(p.STATUSES))}. `confidence`: "
        f"{', '.join(p.CONFIDENCES)}.\n"
        f"- `identifies.category`: {', '.join(sorted(p.CATEGORIES))}.\n"
        f"- `related[].type`: {', '.join(sorted(p.RELATED_TYPES))}.\n"
        f"- `target`: {', '.join(p.TARGET_KEYS)}; `tls` is {', '.join(sorted(p.TLS_MODES))}.\n\n"
        "## Detection\n\n"
        "`detection` holds named **selections** and one `condition`.\n\n"
        "- A selection that is a map ANDs its fields: `{http.title|contains: Panel, "
        "service.port: 8443}` holds when both hold.\n"
        "- A selection that is a list of maps ORs them.\n"
        "- A list of values ORs them (`service.port: [8443, 9443]`), unless the key ends in "
        "`|all`.\n"
        "- A field without a modifier is an exact match of the whole value; matching ignores "
        "case unless `|cased`.\n"
        "- `condition` combines selection names with `and`, `or`, `not` and parentheses; "
        "`1 of sel_*` / `all of sel_*` match names by prefix; `them` means every selection.\n"
        "- A header is `http.headers.<name>` with the name in lower case.\n\n"
        "### Modifiers (one operator per key)\n\n"
        + operators
        + "\n### Flags (combine with an operator)\n\n"
        + flags
        + "\n## TIA's resource caps (against hostile input, not language limits)\n\n"
        + _md_table(
            ["Cap", "Value"],
            [
                ["rule size", f"{p.MAX_RULE_BYTES // 1024} KiB"],
                ["selections", str(p.MAX_SELECTIONS)],
                ["values per field", str(p.MAX_VALUES_PER_FIELD)],
                ["tests", str(p.MAX_TESTS)],
                ["regex pattern", f"{p.MAX_PATTERN_BYTES} bytes"],
                ["condition depth", str(p.MAX_CONDITION_DEPTH)],
                ["Shodan queries per rule", f"{p.MAX_BRANCHES} (above: the analyst picks)"],
            ],
        )
        + "\nProbes are kept in a rule but **never sent**: TIA does not scan.\n"
    )


def _fields() -> str:
    rows = []
    for name, kind in f.TAXONOMY.items():
        cells = [f"`{name}`", kind.value]
        for engine in ENGINES:
            target = ENGINE_FIELDS[engine].get(name)
            if target is None and name.startswith(f.HEADER_PREFIX):
                target = ENGINE_FIELDS[engine].get("http.headers.*")
            if target is None:
                cells.append("-")
                continue
            exact = target.exact[1] if target.exact else "-"
            contains = target.contains[1] if target.contains else "-"
            cells.append(f"`{target.field}` (whole: {exact}; contains: {contains})")
        rows.append(cells)
    header_rows = [["`http.headers.<name>`", "string"]]
    for engine in ENGINES:
        target = ENGINE_FIELDS[engine].get("http.headers.*")
        header_rows[0].append(f"`{target.field}`" if target else "-")
    return (
        _front_matter("Athar fields and how each engine renders them") + "# Fields and engines\n\n"
        "Generated from TIA's converter (`tia/athar/convert.py`, `ENGINE_FIELDS`): the only "
        "engine field map TIA has. Each cell: the engine's field, then the fidelity of a whole "
        "value (no modifier) and of `|contains`. `-`: the engine has no field for it, so a "
        "condition on it is dropped there (`superset`).\n\n"
        + _md_table(["Athar field", "type", *ENGINES], rows + header_rows)
        + "\nEngine-specific fields are written `x-<engine>.<field>` (for example "
        "`x-shodan.hash`, Shodan's banner hash): they render on that engine only.\n\n"
        f"Runnable from TIA: {', '.join(sorted(RUNNABLE))}. FOFA is render-only (copy the "
        "query).\n"
    )


def _fidelity() -> str:
    return (
        _front_matter("Fidelity of a conversion") + "# Fidelity\n\n"
        "Every engine render of a rule says how faithful it is:\n\n"
        + _md_table(["Fidelity", "Meaning"], [[f"`{k}`", v] for k, v in FIDELITY_TEXT.items()])
        + "\n## TIA's rules\n\n"
        "- **Superset rule:** a render may find more hosts than the rule, never fewer. A "
        "condition an engine cannot express is dropped and named, never guessed.\n"
        "- **Shodan** cannot OR across filters: a rule becomes one Shodan query per "
        "alternative, each counted for free.\n"
        "- **ZoomEye** `==` is case-sensitive and Athar ignores case, so a whole value is "
        "searched with `=` (`approximate`).\n"
        "- **Censys / Modat** index hosts: conditions of one service render inside "
        "`host.services: ( ... )` / `same_service( ... )`.\n"
        "- **The hunt agent never runs a `superset` or `partial` render**: code picks the engine "
        "where the signature converts whole (`hunt_agent@v3`).\n"
        "- An engine rule takes only the conditions it can take whole; the next trait fills "
        "the slot of one it cannot express.\n"
    )


def _conventions() -> str:
    from tia.athar.produce import AUTHOR, DEFAULT_CLUSTER_CATEGORY, DEFAULT_FRAMEWORK_CATEGORY

    return (
        _front_matter("How TIA writes and uses Athar rules") + "# TIA conventions\n\n"
        "- **Code writes every rule**; no model writes YAML or a query. A model proposes typed "
        "choices (which fingerprint, which facet value), code builds the rule, checks it and "
        "converts it.\n"
        f"- `author: {AUTHOR}`; the case's TLP as a `tlp.<level>` tag; `identifies.category` "
        f"`{DEFAULT_FRAMEWORK_CATEGORY}` for a framework, `{DEFAULT_CLUSTER_CATEGORY}` for a "
        "cluster, unless the analyst sets it.\n"
        "- **Framework rules** (code analysis): one family rule, one alternative per file "
        "(`1 of sel_*`), plus `core` and port variants.\n"
        "- **Run outcome rules**: one rule per service of a scored cluster, from the ports the "
        "sources recorded.\n"
        "- **Tests** are built by code: a `match` sample from the values, a `no_match` near miss "
        "per value, checked against the whole rule.\n"
        "- **Hunt signatures** (`hunt_agent@v3`): each condition names a fingerprint of the brief "
        "(by reference, `@E12`) or a typed facet value; code derives the Athar condition, picks "
        "the engine (Shodan first for its free count; ZoomEye when Shodan cannot take the "
        "signature whole, has no credit left, already searched it, or holds the fingerprint on "
        "the cluster's hosts only) and runs it as a query step.\n"
        f"- Public rules of the pinned release, for the analyst to read: {RULES_URL} (DRL 1.1: "
        "keep the author, the link and the licence). They are never given to an agent.\n"
    )


def demo_rules() -> list[AtharRule]:
    """Example rules built by code from neutral demo values (no real indicator)."""
    family = AtharRule(
        title="Example Panel - family (2 alternatives)",
        id=stable_id("athar-pack", "family"),
        status="experimental",
        target=Target(protocol="http", tls="auto"),
        detection={
            "sel_1": {"http.title|contains": "Example Panel", "service.port": "8443"},
            "sel_2": {"http.headers.server|contains": "ExampleHTTP"},
            "condition": "1 of sel_*",
        },
        identifies={"family": "example-panel", "category": DEFAULT_CATEGORY},
        confidence="medium",
        description="Demo: one alternative per surface (the console, the listener).",
        author="autohunter",
        date=DEMO_DATE,
        tags=("tlp.clear",),
        tests=(
            Test("sel_1: values", "match", {"http.title": "Welcome - Example Panel -",
                                            "service.port": "8443"}),
            Test("sel_2: values", "match", {"http.headers.server": "ExampleHTTP/1.0"}),
            Test("near miss", "no_match", {"http.title": "Welcome - Sample Board -",
                                           "service.port": "8443"}),
        ),
    )  # fmt: skip
    certificate = AtharRule(
        title="Example CA - one service",
        id=stable_id("athar-pack", "certificate"),
        status="experimental",
        target=Target(protocol="http", tls="required"),
        detection={
            "selection": {"tls.cert.issuer.cn": "example-ca", "tls.cert.subject.o": "Example"},
            "filter": {"tls.cert.subject.cn": "localhost"},
            "condition": "selection and not filter",
        },
        identifies={"family": "example-ca", "category": "c2"},
        confidence="medium",
        description="Demo: a private CA's issuer, without the default localhost certificate.",
        author="autohunter",
        date=DEMO_DATE,
        tags=("tlp.clear",),
        tests=(
            Test("values", "match", {"tls.cert.issuer.cn": "example-ca",
                                     "tls.cert.subject.o": "Example",
                                     "tls.cert.subject.cn": "panel"}),
            Test("excluded", "no_match", {"tls.cert.issuer.cn": "example-ca",
                                          "tls.cert.subject.o": "Example",
                                          "tls.cert.subject.cn": "localhost"}),
        ),
    )  # fmt: skip
    return [family, certificate]


def _examples() -> str:
    from tia.athar.convert import convert

    parts = [
        _front_matter("Example rules (built by code, demo values)"),
        "# Examples\n\n",
        "Built by TIA's code from **demo values**, not real indicators; each one passes "
        "`verify`. Below each rule, its render per engine.\n\n",
    ]
    for rule in demo_rules():
        parts.append(f"## {rule.title}\n\n```yaml\n{dump(rule)}```\n\n")
        conversion = convert(rule)
        rows = [
            [engine, c.fidelity, "<br>".join(f"`{q}`" for q in c.queries) or "-"]
            for engine, c in conversion.engines.items()
        ]
        parts.append(_md_table(["Engine", "Fidelity", "Query"], rows) + "\n")
    return "".join(parts)


REFERENCES: dict[str, tuple[str, object]] = {
    "syntax": ("Rule structure, detection grammar, modifiers, TIA's caps", _syntax),
    "fields": ("Field taxonomy and each engine's field and fidelity", _fields),
    "fidelity": ("exact / approximate / superset / partial / unsupported, TIA's rules", _fidelity),
    "tia-conventions": ("How TIA's code writes rules and how the hunt uses them", _conventions),
    "examples": ("Demo rules built by code, with their renders", _examples),
}


def build_pack() -> dict[str, str]:
    """Pack-relative path -> content, deterministic (no clock, no network)."""
    files: dict[str, str] = {}
    listing = []
    for name, (summary, make) in REFERENCES.items():
        files[f"references/{name}.md"] = make()  # type: ignore[operator]
        listing.append(f"| `{name}` | {summary} |")
    files["SKILL.md"] = (
        "---\n"
        f"name: {PACK_NAME}\n"
        "description: Athar hunting-rule format as TIA pins and enforces it - rule syntax, "
        "fields and their render on each engine, fidelity, TIA's conventions, examples.\n"
        f"review_status: draft  # generated by `tia skills sync {SOURCE_NAME}`; analyst approves\n"
        "hr: HR-10\n"
        "data_class: public_osint\n"
        f'sources: ["{p.SPEC_URL}", "{REPO_URL}"]\n'
        f"upstream_tag: {p.ATHAR_VERSION}\n"
        f"upstream_commit: {p.ATHAR_COMMIT}\n"
        "---\n\n"
        "# Athar rules\n\n"
        f"[Athar]({REPO_URL}) describes a service fingerprint once, in YAML, and TIA renders "
        f"it for each engine (ADR-0016). TIA pins release `{p.ATHAR_VERSION}`. Generated from "
        f"TIA's code: do not edit by hand, re-run `tia skills sync {SOURCE_NAME}`.\n\n"
        "## When to use\n\n"
        "- Reading an Athar rule the analyst saved or imported, or a rule card's fidelity.\n"
        "- Choosing the fingerprints of a hunt signature: which Athar field each one fills and "
        "which engines take it whole.\n"
        "- Explaining why a render is `approximate`, `superset` or `partial`.\n\n"
        "The syntax is enforced by code: a hunt answer can only name fingerprints and facet "
        "values, and code writes the rule.\n\n"
        "## References\n\n"
        "| Reference | Content |\n|---|---|\n" + "\n".join(listing) + "\n"
    )
    return files


def sync(root: Path) -> list[str]:
    """Rebuild ``root/athar-rules``; the relative paths that changed (empty: up to date)."""
    from tia.skills.importers.pivot_atlas import write_pack

    return write_pack(root, build_pack(), name=PACK_NAME)
