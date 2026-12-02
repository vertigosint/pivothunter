"""Athar rules built by code from TIA's own producers (T2.25.d, ADR-0016 §4). No LLM writes any
part of a rule: every key comes from typed traits, templates or case facts.

Two producers (T2.25.d; since T2.25.e, HR-44 decision 2, the per-engine rules are their
choices converted: `tia.codeanalysis.rules` and `tia.engine.outcome`):

- **Framework rules** (`framework_rules`): the engine-neutral pseudo-tool `athar` of
  `tia.codeanalysis.rules` makes the same trait choices as every engine (one rule per file, its
  combinations, its `core` and port variants). The file rules become the alternatives of one
  **family rule** (`1 of sel_*`: each alternative holds on one service); each variant is its own
  rule, `variant-of` the family when it narrows one of its alternatives, `similar` otherwise.
- **Run outcome rules** (`cluster_rules`): a cluster's shared traits grouped **by service**,
  from the ports the source recorded on each host -> trait edge (`attributes.ports`); a
  certificate token takes its certificate's ports. One rule per service; traits seen on no
  known port form one rule of their own.

Tests are code-built: one `match` response from the values, one `no_match` near miss per value
(`tia.athar.writer.near_miss`, never only a change of case). The case's TLP is a tag; the
author is `autohunter` (HR-44 1c). `identifies.category` comes from the caller, or the
(ANALYST TUNING) defaults below: TIA does not know a framework's category by itself.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Final

from tia.athar import fields
from tia.athar.loader import AtharRule, Related, Target, Test
from tia.athar.writer import near_miss, stable_id

AUTHOR: Final = "autohunter"  # HR-44 1c, analyst 2026-11-29
# (ANALYST TUNING) HUMAN-REVIEW(HR-44): the spec's category when the caller gives none.
DEFAULT_FRAMEWORK_CATEGORY: Final = "offensive-tool"
DEFAULT_CLUSTER_CATEGORY: Final = "c2"
TLS_FIELDS: Final = ("tls.",)

# T2.25.h (review of the public rules, docs/research/athar-public-rules-2026-12-01.md): every
# public rule carries ATT&CK tags, a `category.<name>` tag and false positives. Code tables,
# never a model's text.
# (ANALYST TUNING) ATT&CK tags per category (https://attack.mitre.org/techniques/T1588/002/:
# Obtain Capabilities, Tool; the public rules' choice for offensive tools and C2 frameworks).
CATEGORY_TAGS: Final[dict[str, tuple[str, ...]]] = {
    "offensive-tool": ("attack.resource_development", "attack.t1588.002"),
    "c2": ("attack.command_and_control", "attack.t1588.002"),
    "malware-panel": ("attack.command_and_control",),
    "phishing-kit": ("attack.resource_development", "attack.t1588.002"),
}
DUAL_USE: Final = "Authorised red-team or research deployments (the tooling is dual-use)"
# (ANALYST TUNING) one line per Athar field family a rule uses, first match wins per field.
FIELD_FALSE_POSITIVES: Final[tuple[tuple[str, str], ...]] = (
    ("tls.jarm", "Other servers with the same TLS stack (a JARM identifies a configuration)"),
    ("http.favicon.", "Other sites that reuse the same icon"),
    ("tls.cert.issuer.", "Other certificates from the same issuing authority"),
    ("tls.cert.subject.", "Other certificates with the same subject names"),
    ("http.headers.", "Other software sending the same header"),
    ("http.title", "Pages that show the same title (forks, mirrors, documentation)"),
    ("http.body", "Pages that hold the same text (forks, mirrors, documentation)"),
)
CLUSTER_FALSE_POSITIVE: Final = (
    "Hosts that share these traits without belonging to the cluster (shared hosting, a reused "
    "default); the cluster and its confidence are computed, indicative"
)
MAX_FALSE_POSITIVES: Final = 3
MAX_DESCRIPTION: Final = 3500  # under the profile's 4096 per text field


def _tags(tlp: str, category: str) -> tuple[str, ...]:
    return (f"tlp.{tlp}", *CATEGORY_TAGS.get(category, ()), f"category.{category}")


def _false_positives(
    selections: Mapping[str, Mapping[str, Any]], first: str | None
) -> tuple[str, ...]:
    """`first` (the dual-use line, or the cluster's), then one line per field family used."""
    names = [_key_parts(k)[0] for sel in selections.values() for k in sel]
    out = [first] if first else []
    for prefix, line in FIELD_FALSE_POSITIVES:
        if any(n.startswith(prefix) for n in names) and line not in out:
            out.append(line)
    return tuple(out[:MAX_FALSE_POSITIVES])


def _modifier_text(key: str) -> str:
    name, mod = _key_parts(key)
    words = {
        "contains": "contains",
        "startswith": "starts with",
        "endswith": "ends with",
        "exists": "is present",
    }
    return f"{name} {words.get(mod, 'equals')}"


@dataclass(frozen=True)
class Produced:
    """One Athar rule and, per selection, the producer's input index of each condition (a
    trait index for frameworks, an entity id for clusters): `(field, value) -> source`."""

    rule: AtharRule
    sources: dict[str, dict[tuple[str, str], Any]] = field(default_factory=dict)
    kind: str = "family"  # family | variant | service


def _key_parts(key: str) -> tuple[str, str]:
    name, _, mod = key.partition("|")
    return name, mod


def _sample(key: str, value: Any) -> Any:
    """A response value that the condition `key: value` matches."""
    _, mod = _key_parts(key)
    first = value[0] if isinstance(value, list) else value
    if mod == "exists":
        return "1"  # any value: the condition tests presence
    if mod == "startswith":
        return f"{first}1.0"
    if mod == "endswith":
        return f"Welcome - {first}"
    return f"Welcome - {first} -" if mod == "contains" else str(first)


def _miss(key: str, value: Any) -> str:
    name, _ = _key_parts(key)
    first = value[0] if isinstance(value, list) else value
    if name == "service.port":
        return "9" if str(first) != "9" else "10"
    return near_miss(name, str(first))


def _tests(selections: Mapping[str, Mapping[str, Any]]) -> tuple[Test, ...]:
    out: list[Test] = []
    for name, selection in selections.items():
        response = {_key_parts(k)[0]: _sample(k, v) for k, v in selection.items()}
        out.append(Test(name=f"{name}: values from the source", expect="match", response=response))
        for key, value in selection.items():
            field_name, mod = _key_parts(key)
            if mod == "exists":
                # presence: the near miss is the same response without that header
                bad = {k: v for k, v in response.items() if k != field_name} or {
                    "http.title": "Welcome"
                }
                out.append(
                    Test(name=f"{name}: without {field_name}", expect="no_match", response=bad)
                )
                continue
            bad = dict(response) | {field_name: _miss(key, value)}
            out.append(
                Test(name=f"{name}: near miss of {field_name}", expect="no_match", response=bad)
            )
    return tuple(out)


def _tls(selections: Mapping[str, Mapping[str, Any]]) -> str:
    keys = [_key_parts(k)[0] for sel in selections.values() for k in sel]
    tls = [k for k in keys if k.startswith(TLS_FIELDS)]
    # a port only narrows: a JARM on its port still needs TLS (T2.25.h)
    return "required" if tls and all(k in tls or k == PORT_KEY for k in keys) else "auto"


def _rule(
    *,
    title: str,
    rule_id: str,
    description: str,
    selections: dict[str, dict[str, Any]],
    family: str,
    category: str,
    tlp: str,
    date: str,
    references: Sequence[str] = (),
    related: Sequence[Related] = (),
    confidence: str = "medium",
    product: str | None = None,
    false_positive: str | None = None,
) -> AtharRule:
    detection: dict[str, Any] = dict(selections)
    if len(description) > MAX_DESCRIPTION:
        description = description[: MAX_DESCRIPTION - 1] + "…"
    identifies = {"family": family, "category": category}
    if product:
        identifies = {"product": product} | identifies
    detection["condition"] = next(iter(selections)) if len(selections) == 1 else "1 of sel_*"
    return _checked(
        AtharRule(
            title=title,
            id=rule_id,
            status="experimental",
            target=Target(protocol="http", tls=_tls(selections)),
            detection=detection,
            identifies=identifies,
            confidence=confidence,
            related=tuple(related),
            description=description,
            references=tuple(references),
            author=AUTHOR,
            date=date,
            tags=_tags(tlp, category),
            falsepositives=_false_positives(selections, false_positive),
            tests=_tests(selections),
        )
    )


def _checked(rule: AtharRule) -> AtharRule:
    """Every `no_match` test must miss the **whole** rule: an alternative can contain another's
    value (Mythic: the documentation title holds "Mythic", the console's title), so a near miss
    of one may still match another. Such a response gets the other alternatives' values broken
    too; a test still matching is dropped (never shipped wrong)."""
    from dataclasses import replace

    from tia.athar.evaluate import compile_rule

    compiled = compile_rule(rule)
    texts = [
        str(v)
        for name, sel in rule.selections.items()
        for k, values in sel.items()
        if _key_parts(k)[1] == "contains"
        for v in (values if isinstance(values, list) else [values])
    ]
    kept: list[Test] = []
    for test in rule.tests:
        if test.expect != "no_match" or not compiled.evaluate({"default": test.response}).match:
            kept.append(test)
            continue
        response = dict(test.response)
        for key, value in response.items():
            text = str(value)
            for other in sorted(texts, key=len, reverse=True):
                text = _replace_ci(text, other, near_miss(key, other))
            response[key] = text
        if not compiled.evaluate({"default": response}).match:
            kept.append(replace(test, response=response))
    return replace(rule, tests=tuple(kept))


def _replace_ci(text: str, needle: str, by: str) -> str:
    if not needle:
        return text
    out: list[str] = []
    low, low_needle, i = text.lower(), needle.lower(), 0
    while True:
        j = low.find(low_needle, i)
        if j < 0:
            return "".join(out) + text[i:]
        out.append(text[i:j] + by)
        i = j + len(needle)


def _evidence(rule: Mapping[str, Any], traits: Sequence[Any]) -> str:
    """Each condition of a code-analysis rule and where code read it (T2.25.h): the field, how
    it matches, the file and lines. Never the value (it is in the detection)."""
    parts = []
    for index, clause in zip(rule["uses"], rule["clauses"], strict=True):
        trait = traits[index]
        lines = ""
        if trait.line_start is not None:
            end = trait.line_end if trait.line_end is not None else trait.line_start
            lines = f" L{trait.line_start}" + (f"-L{end}" if end != trait.line_start else "")
        parts.append(f"{_modifier_text(clause['field'])} ({trait.path}{lines})")
    return "; ".join(parts)


def _family_token(framework: str) -> str:
    token = "".join(c if c.isalnum() else "-" for c in framework.split("/")[-1].lower()).strip("-")
    return token or "framework"


# --- framework rules (code analysis) ---------------------------------------------------------


def framework_rules(
    traits: Sequence[Any],
    *,
    framework: str,
    repository: str,
    commit: str,
    tlp: str,
    date: str,
    generic: Any = None,
    category: str | None = None,
) -> list[Produced]:
    """The family rule and its variants from code-analysis traits (`Trait` objects)."""
    from tia.codeanalysis.rules import ATHAR_TOOL, default_generic, tool_rules

    generic = generic or default_generic()
    rules = [r for r in tool_rules(ATHAR_TOOL, traits, generic, framework) if r.get("query")]
    family = _family_token(framework)
    category = category or DEFAULT_FRAMEWORK_CATEGORY
    base = [r for r in rules if r.get("variant") is None]
    variants = [r for r in rules if r.get("variant") is not None]
    if not base:
        return []

    def selection(rule: dict[str, Any]) -> tuple[dict[str, Any], dict[tuple[str, str], Any]]:
        sel: dict[str, Any] = {}
        src: dict[tuple[str, str], Any] = {}
        for index, clause in zip(rule["uses"], rule["clauses"], strict=True):
            value = clause["values"] if clause.get("values") is not None else clause["value"]
            sel[clause["field"]] = (
                [str(v) for v in value] if isinstance(value, list) else str(value)
            )
            for v in value if isinstance(value, list) else [value]:
                src[(_key_parts(clause["field"])[0], str(v))] = index
        return sel, src

    selections: dict[str, dict[str, Any]] = {}
    sources: dict[str, dict[tuple[str, str], Any]] = {}
    for n, rule in enumerate(base, start=1):
        selections[f"sel_{n}"], sources[f"sel_{n}"] = selection(rule)
    files = sorted({str(r.get("file")) for r in base if r.get("file")})
    where = f"{repository} at {commit[:12]}"
    product = framework.rsplit("/", 1)[-1] or None
    evidence = " ".join(
        f"{name}: {_evidence(rule, traits)}." for name, rule in zip(selections, base, strict=True)
    )
    family_id = stable_id(
        "framework", repository, family, repr(sorted(map(repr, selections.values())))
    )
    out = [
        Produced(
            _rule(
                title=f"{framework} - family ({len(selections)} alternatives)",
                rule_id=family_id,
                description=(
                    f"Built by PivotHunter from the code of {where}: one alternative per file "
                    f"({', '.join(files)}). {evidence} Values are verbatim at their cited lines; "
                    "the tests are samples built from them, not captured responses."
                ),
                selections=selections,
                family=family,
                category=category,
                tlp=tlp,
                date=date,
                references=(repository,),
                product=product,
                false_positive=DUAL_USE,
            ),
            sources,
            "family",
        )
    ]
    for rule in variants:
        sel, src = selection(rule)
        narrows = rule["variant"] == "port"
        out.append(
            Produced(
                _rule(
                    title=(
                        f"{framework} - {rule['variant']} variant of {rule.get('file') or 'a file'}"
                    ),
                    rule_id=stable_id(
                        "framework-variant", repository, family, repr(sorted(sel.items()))
                    ),
                    description=(
                        f"Built by PivotHunter from the code of {where}: "
                        + (
                            "an alternative narrowed by the framework's ports or Server header."
                            if narrows
                            else "an alternative kept to its distinctive values."
                        )
                        + f" {_evidence(rule, traits)}."
                    ),
                    selections={"sel_1": sel},
                    family=family,
                    category=category,
                    tlp=tlp,
                    date=date,
                    references=(repository,),
                    product=product,
                    false_positive=DUAL_USE,
                    related=(Related(family_id, "variant-of" if narrows else "similar"),),
                ),
                {"sel_1": src},
                "variant",
            )
        )
    return out


# --- run outcome rules (pivot cases) --------------------------------------------------------


def _entity_condition(entity: Any, roles: frozenset[str] | None) -> tuple[str, str] | None:
    """Entity -> (Athar field key, value); None for a type with no Athar field."""
    t, v = entity.type, entity.value
    attrs = entity.attributes or {}
    issuer = bool(roles) and roles == frozenset({"issuer"})
    if t == "jarm":
        return "tls.jarm", v
    if t == "favicon_mmh3":
        return "http.favicon.mmh3", v
    if t == "http_body_hash":
        sha = attrs.get("sha256") if isinstance(attrs.get("sha256"), str) else None
        if sha or v.startswith("sha256:"):
            return "http.body.sha256", (sha or v.removeprefix("sha256:"))
        return ("http.body.mmh3", v) if attrs.get("algorithm") == "shodan_mmh3" else None
    if t == "http_headers_fp":
        return "x-shodan.http.headers_hash", v
    if t == "banner_hash":
        return "x-shodan.hash", v
    if t == "cert_cn":
        return ("tls.cert.issuer.cn" if issuer else "tls.cert.subject.cn"), v
    if t == "cert_org":
        return ("tls.cert.issuer.o" if issuer else "tls.cert.subject.o"), v
    if t == "cert_ou":
        return "tls.cert.subject.dn|contains", f"OU={v}"
    if t == "x509_certificate":
        return "tls.cert.sha256", v  # its SHA-1, when known, is added by `_conditions`
    if t == "http_header":
        name, sep, value = v.partition(":")
        name = name.strip().lower()
        if not sep or not value.strip() or not fields.known(fields.HEADER_PREFIX + name):
            return None
        return f"{fields.HEADER_PREFIX}{name}|contains", value.strip()
    return None


def trait_ports(
    host_ids: set[str],
    trait_ids: Sequence[str],
    relationships: Sequence[Any],
    types: Mapping[str, str],
) -> dict[str, set[int]]:
    """Trait id -> the ports any cluster host shows it on (a certificate token: its
    certificate's ports). Empty when no source recorded a port."""
    edge: dict[tuple[str, str], set[int]] = {}
    cert_of: dict[str, set[str]] = {}
    for rel in relationships:
        src, dst = str(rel.src_entity_id), str(rel.dst_entity_id)
        if types.get(src) == "x509_certificate" and types.get(dst) in (
            "cert_cn",
            "cert_org",
            "cert_ou",
        ):
            cert_of.setdefault(dst, set()).add(src)
        raw = (rel.attributes or {}).get("ports")
        values = {int(p) for p in raw if isinstance(p, int)} if isinstance(raw, list) else set()
        for a, b in ((src, dst), (dst, src)):
            if a in host_ids:
                edge.setdefault((a, b), set()).update(values)
    out: dict[str, set[int]] = {}
    for trait in trait_ids:
        seen: set[int] = set()
        for host in host_ids:
            seen |= edge.get((host, trait), set())
            for cert in cert_of.get(trait, ()):
                seen |= edge.get((host, cert), set())
        out[trait] = seen
    return out


def trait_conditions(entity: Any, roles: frozenset[str] | None) -> list[tuple[str, str]]:
    """An outcome trait's Athar conditions: one, or two for a certificate whose SHA-1 is known
    (Shodan and ZoomEye search a certificate by its SHA-1, Censys and Modat by its SHA-256:
    both hold on the same certificate)."""
    found = _entity_condition(entity, roles)
    if found is None:
        return []
    out = [found]
    sha1 = (entity.attributes or {}).get("sha1")
    if entity.type == "x509_certificate" and isinstance(sha1, str) and sha1:
        out.append(("tls.cert.sha1", sha1))
    return out


Condition = tuple[str, str, str]  # (trait id, Athar key, value)


def service_groups(
    cluster: Any,
    traits: Sequence[Any],
    entities: Mapping[str, Any],
    relationships: Sequence[Any],
    roles: Mapping[uuid.UUID, frozenset[str]],
    max_traits: int = 3,
    keep: Callable[[Condition], bool] | None = None,
) -> list[tuple[frozenset[int] | None, list[Condition]]]:
    """A scored cluster's shared traits (`outcome.Trait`, most durable first, as
    `outcome.shared_traits` orders them) grouped by the service they are seen on: per port,
    then the traits no source recorded a port for. Each group keeps at most `max_traits`
    traits, one condition per field; a private CA's issuer CN stands alone. Groups with the
    same conditions are kept once. `keep` filters the conditions first (one engine's view: what
    it can express and the analyst did not call a wrong field), so the next trait fills in."""
    hosts = {m for m in cluster.members if m in entities and entities[m].type in ("ipv4", "ipv6")}
    from tia.engine.outcome import distinctive

    conditions: list[Condition] = []
    alone: set[str] = set()  # a private CA's issuer CN is the rule on its own (outcome.py)
    for trait in traits:
        tid = str(trait.entity.id)
        for key, value in trait_conditions(trait.entity, roles.get(trait.entity.id)):
            if keep is None or keep((tid, key, value)):
                conditions.append((tid, key, value))
        if distinctive(trait.entity, roles.get(trait.entity.id)):
            alone.add(tid)
    if not conditions:
        return []
    types = {k: e.type for k, e in entities.items()}
    ports = trait_ports(hosts, [c[0] for c in conditions], relationships, types)
    groups: dict[frozenset[int] | None, list[Condition]] = {}
    known = sorted({p for c in conditions for p in ports.get(c[0], set())})
    for port in known:
        groups[frozenset({port})] = [c for c in conditions if port in ports.get(c[0], set())]
    unported = [c for c in conditions if not ports.get(c[0])]
    if unported:
        groups[None] = unported
    out: list[tuple[frozenset[int] | None, list[Condition]]] = []
    seen: set[tuple[tuple[str, str], ...]] = set()
    for port_set, group in groups.items():
        chosen: list[Condition] = []
        first = group[0][0] if group else None
        for c in group:
            if first in alone and c[0] != first:
                continue  # ANDing more to a private CA's issuer would only lose hosts
            ids = {tid for tid, _, _ in chosen}
            if c[0] not in ids and len(ids) >= max_traits:
                continue
            if c[1] not in {k for _, k, _ in chosen}:
                chosen.append(c)
        same = tuple(sorted((k, v) for _, k, v in chosen))
        if not chosen or same in seen:
            continue
        seen.add(same)
        out.append((port_set, _with_port(chosen, port_set, keep)))
    return out


JARM_KEY: Final = "tls.jarm"
PORT_KEY: Final = "service.port"


def jarm_only(chosen: Sequence[Condition]) -> bool:
    return bool(chosen) and all(k == JARM_KEY for _, k, _ in chosen)


def _with_port(
    chosen: list[Condition],
    port_set: frozenset[int] | None,
    keep: Callable[[Condition], bool] | None,
) -> list[Condition]:
    """A JARM never makes a rule alone (T2.25.h): it identifies a TLS configuration, which many
    unrelated servers share, and no public Athar rule uses one. A service whose only shared
    trait is a JARM gets the port the sources saw it on, cited by the JARM's own trait (the
    analyst's JARM-and-port pivots, `pikabot-jarm-ports`). With no known port it stays alone,
    and `cluster_rules` lowers its confidence."""
    if not jarm_only(chosen) or port_set is None or len(port_set) != 1:
        return chosen
    port = (chosen[0][0], PORT_KEY, str(next(iter(port_set))))
    if keep is not None and not keep(port):
        return chosen
    return [*chosen, port]


def main_service(
    groups: Sequence[tuple[frozenset[int] | None, list[Condition]]], traits: Sequence[Any]
) -> list[Condition] | None:
    """The group holding the most durable trait that has a condition (the outcome's rule per
    engine, the one feedback rates; analyst 2026-11-29). The other groups stay Athar rules."""
    for trait in traits:
        tid = str(trait.entity.id)
        for _, chosen in groups:
            if any(c[0] == tid for c in chosen):
                return chosen
    return groups[0][1] if groups else None


def cluster_rules(
    cluster: Any,
    traits: Sequence[Any],
    entities: Mapping[str, Any],
    relationships: Sequence[Any],
    roles: Mapping[uuid.UUID, frozenset[str]],
    *,
    case_id: str,
    tlp: str,
    date: str,
    max_traits: int = 3,
    category: str | None = None,
) -> list[Produced]:
    """One Athar rule per service of a scored cluster (`service_groups`)."""
    hosts = {m for m in cluster.members if m in entities and entities[m].type in ("ipv4", "ipv6")}
    out: list[Produced] = []
    family = f"tia-cluster-{str(cluster.key)[:12]}"
    groups = service_groups(cluster, traits, entities, relationships, roles, max_traits)
    for port_set, chosen in groups:
        # the rule id stays the traits' (a port added to a lone JARM is not a new trait)
        key = tuple(sorted((k, v) for _, k, v in chosen if k != PORT_KEY))
        selection = {k: v for _, k, v in chosen}
        where = f"port {next(iter(port_set))}" if port_set else "a port no source recorded"
        alone = jarm_only(chosen)
        conditions = "; ".join(_modifier_text(k) for _, k, _ in chosen)
        out.append(
            Produced(
                _rule(
                    title=f"PivotHunter cluster {str(cluster.key)[:12]} - service on {where}",
                    rule_id=stable_id("cluster", case_id, str(cluster.key), repr(key)),
                    description=(
                        f"Built by PivotHunter from the traits a scored cluster's hosts share on "
                        f"{where} ({len(hosts)} host(s), confidence {cluster.confidence}, "
                        "indicative): "
                        f"{conditions}."
                        + (
                            " A JARM alone identifies a TLS configuration, not a service: "
                            "count it before hunting with it."
                            if alone
                            else ""
                        )
                        + " The tests are samples built from the values."
                    ),
                    selections={"sel_1": selection},
                    family=family,
                    category=category or DEFAULT_CLUSTER_CATEGORY,
                    tlp=tlp,
                    date=date,
                    confidence=(
                        "low" if alone else "high" if cluster.confidence == "high" else "medium"
                    ),
                    false_positive=CLUSTER_FALSE_POSITIVE,
                ),
                {"sel_1": {(_key_parts(k)[0], v): tid for tid, k, v in chosen}},
                "service",
            )
        )
    return out


# Athar title/body/certificate fields -> the code-analysis trait kind whose generic list applies.
_GENERIC_KIND: Final[dict[str, str]] = {
    "http.title": "html_title",
    "http.body": "http_body_string",
    "tls.cert.subject.cn": "tls_subject_cn",
    "tls.cert.subject.o": "tls_subject_o",
    "tls.cert.subject.ou": "tls_subject_ou",
    "tls.cert.issuer.cn": "tls_issuer_cn",
    "tls.cert.issuer.o": "tls_issuer_o",
}


def weak_condition(field: str, op: str, value: str) -> bool:
    """A condition that names nothing alone (T2.25.j): a value of the analyst's generic list
    (`config/code_analysis.yaml`, the same test as a code-analysis trait), an IP address, a
    common web or back-end port, or the presence of a common header. Hashes and other exact
    fingerprints are never weak; neither is a field the list does not speak for."""
    from tia.codeanalysis.extraction import Trait
    from tia.codeanalysis.rules import COMMON_PORTS, default_generic

    generic = default_generic()
    if field == PORT_KEY:
        return value in COMMON_PORTS or (value.isdigit() and int(value) in generic.backend_ports)
    name: str | None = None
    kind = _GENERIC_KIND.get(field)
    if field.startswith(fields.HEADER_PREFIX):
        header = field[len(fields.HEADER_PREFIX) :]
        if header == "server":
            kind = "http_server_header"
        elif op == "exists":
            kind, value = "http_header_name", header
        else:
            kind, name = "http_header", header
    if kind is None:
        return False
    trait = Trait(kind=kind, value=value, name=name, path="", blob_sha="", source="code")
    return bool(generic.is_generic(trait))


def convert_own(rule: AtharRule, engines: Sequence[str] | None = None) -> Any:
    """A rule TIA wrote, converted: a branch that loses a condition and keeps only generic
    ones is not covered (`weak_condition`, T2.25.j)."""
    from tia.athar.convert import ENGINES, convert

    return convert(rule, list(engines or ENGINES), weak=weak_condition)


def engine_rules(
    produced: Sequence[Produced], engines: Sequence[str] | None = None
) -> list[dict[str, Any]]:
    """The produced rules converted for each engine, in the shape of today's per-engine rules
    (`tool`, `query`, `clauses`, `uses`), so the same scorer reads both paths (E2). `uses` gives,
    per clause, the producer's source of the Athar condition it renders."""
    out: list[dict[str, Any]] = []
    for item in produced:
        lookup: dict[tuple[str, str], Any] = {}
        for src in item.sources.values():
            lookup.update(src)
        conversion = convert_own(item.rule, engines)
        for engine, conv in conversion.engines.items():
            out.extend(
                branch | {"athar_rule": item.rule.id, "kind": item.kind}
                for branch in branch_rules(engine, conv, lookup)
            )
    return out


# A placeholder id for a rule that only exists to be converted (never shown, never stored).
_SELECTION_ID: Final = "00000000-0000-4000-8000-000000000000"


def selection_conversion(selection: Mapping[str, Any], engine: str) -> Any:
    """One selection (a conjunction of Athar conditions) converted for one engine: what each
    engine's rule is since T2.25.e. Raises `ConvertError` like `convert`."""
    rule = AtharRule(
        title="selection",
        id=_SELECTION_ID,
        status="experimental",
        target=Target(protocol="http", tls=_tls({"sel_1": selection})),
        detection={"sel_1": dict(selection), "condition": "sel_1"},
        identifies={},
        confidence="medium",
    )
    return convert_own(rule, [engine]).engines[engine]


@lru_cache(maxsize=8192)
def condition_fields(engine: str, key: str, value: str) -> frozenset[str]:
    """The engine fields one Athar condition converts to, or none when the engine cannot take
    it **whole**: no field, a value its validator refuses, or only a `superset` render (a value
    searched by its parts between quotes). A per-engine rule never forces such a value in; the
    Athar rule keeps it, and its conversion says what was dropped."""
    from tia.athar.convert import SUPERSET, ConvertError

    try:
        conversion = selection_conversion({key: value}, engine)
    except ConvertError:
        return frozenset()
    if not conversion.branches or any(b.fidelity == SUPERSET for b in conversion.branches):
        return frozenset()
    return frozenset(c[0] for b in conversion.branches for c in b.clauses)


def branch_rules(
    engine: str, conversion: Any, lookup: Mapping[tuple[str, str], Any]
) -> list[dict[str, Any]]:
    """A conversion's branches as per-engine rules (`tool`, `query`, `clauses`, `uses`,
    `fidelity`, `same_service`): `uses` gives, per clause, the producer's source of the Athar
    condition it renders (`lookup`: `(field, value) -> source`; -1 when unknown)."""
    out = []
    for branch in conversion.branches:
        clauses = [
            {"field": f, "op": op, "values": list(v)}
            if isinstance(v, list)
            else {"field": f, "op": op, "value": v}
            for f, v, op in branch.clauses
        ]
        out.append(
            {
                "tool": engine,
                "query": branch.text,
                "clauses": clauses,
                "uses": [lookup.get((a.field, a.values[0]), -1) for a in branch.atoms],
                "fidelity": branch.fidelity,
                # a Censys / Modat one-service group: a saved signature must keep it
                "same_service": bool(branch.query is not None and branch.query.same_service),
            }
        )
    return out


def shadow_json(produced: Sequence[Produced]) -> list[dict[str, Any]]:
    """What the API shows (T2.25.d; first, before the per-engine rules, since T2.25.e; the
    name is historical): each rule's canonical YAML,
    whether it passes `verify`, and its queries per engine with fidelity and notes."""
    from tia.athar.convert import engine_view
    from tia.athar.evaluate import verify
    from tia.athar.summary import summarise
    from tia.athar.writer import dump

    out = []
    for item in produced:
        conversion = convert_own(item.rule)
        out.append(
            {
                "id": item.rule.id,
                "kind": item.kind,
                "title": item.rule.title,
                "yaml": dump(item.rule),
                "verified": verify(item.rule).ok,
                "summary": summarise(item.rule),  # T2.32: what the rule matches, typed
                "engines": {engine: engine_view(c) for engine, c in conversion.engines.items()},
            }
        )
    return out


def tlp_tag(tlp: str) -> str:
    """A case TLP (`CLEAR`, `AMBER+STRICT`) as the level of an Athar `tlp.<level>` tag."""
    return "".join(c if c.isalnum() or c in "+-" else "-" for c in tlp.strip().lower()) or "clear"


def attach_to_outcome(
    outcome: dict[str, Any],
    entities: Sequence[Any],
    relationships: Sequence[Any],
    clusters: Sequence[Any],
    roles: Mapping[uuid.UUID, frozenset[str]],
    corrections: Any,
    *,
    case_id: str,
    tlp: str,
    date: str,
    prevalent_above: int | None = None,
) -> None:
    """T2.25.d: each outcome cluster gets `athar`, its Athar rules per service (the
    same traits `outcome.shared_traits` gives today's per-engine rules, without the ones
    counted on more than `prevalent_above` hosts, T2.25.j)."""
    from tia.engine.outcome import MAX_TRAITS, shared_traits

    by_id = {str(e.id): e for e in entities}
    scored = {c.id: c for c in clusters}
    for item in outcome.get("clusters", []):
        cluster = scored.get(item["cluster_id"])
        if cluster is None:
            continue
        traits = shared_traits(cluster, by_id, relationships, roles, corrections, prevalent_above)
        produced = cluster_rules(
            cluster,
            traits,
            by_id,
            relationships,
            roles,
            case_id=case_id,
            tlp=tlp,
            date=date,
            max_traits=MAX_TRAITS,
        )
        item["athar"] = shadow_json(produced)


def from_signature(
    *,
    name: str,
    source: str,
    triples: Sequence[tuple[str, Any, str]],
    signature_id: str,
    tlp: str,
    date: str,
    category: str,
) -> AtharRule:
    """T2.25.e "Convert to Athar": a saved per-engine signature (its resolved clauses) -> one
    Athar rule, built by code (`convert.detection_from_triples`), with code-built tests.
    Raises `ConvertError` for a query that has no positive clause."""
    from tia.athar.convert import detection_from_triples

    detection = detection_from_triples(source, list(triples))
    maps = {k: v for k, v in detection.items() if isinstance(v, dict)}
    words = [w for k, v in detection.items() if k == "keywords" for w in v]
    positive = {"selection": maps["selection"]} if "selection" in maps else {}
    tests = list(_tests(positive))
    if words:
        body = " ".join(f"Welcome - {w} -" for w in words)
        match = {**(tests[0].response if tests else {}), "http.body": body}
        tests = [Test("values from the signature", "match", match)] + [
            t for t in tests if t.expect == "no_match"
        ]
        tests.append(
            Test(
                "near miss of the full-text words",
                "no_match",
                {"http.body": " ".join(near_miss("http.body", w) for w in words)},
            )
        )
    rule = AtharRule(
        title=f"{name} (from {source})",
        id=stable_id("signature", signature_id),
        status="experimental",
        target=Target(protocol="http", tls="auto"),
        detection=detection,
        identifies={"family": _family_token(name), "category": category},
        confidence="medium",
        description=f"Converted by PivotHunter from the {source} signature {name!r}.",
        author=AUTHOR,
        date=date,
        tags=(f"tlp.{tlp}",),
        tests=tuple(tests),
    )
    return _checked(rule)
