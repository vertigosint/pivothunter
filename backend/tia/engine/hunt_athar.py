"""Hunt signatures as Athar detections (T2.25.f, ADR-0016 §4, `hunt_agent@v3`).

The model never writes a field, an operator or a query. Each condition of a signature is either
a fingerprint of the brief (by reference `@E12`, or its exact value) or a typed facet value that
passes its validator (`tia.engine.hunt._FACET_VALUES`). Code then:

1. derives each fingerprint's Athar conditions (`tia.athar.produce.trait_conditions`, the same
   mapping as the run outcome) and builds the rule (`match_*` selections, `exclude_*` under
   `not`), which goes through the writer and the parser (`dump`, `load`, `check`);
2. picks the engine, in the brief's source order (Shodan first: its count is free), keeping
   per engine only the conditions it takes whole (`produce.condition_fields`). An engine is
   skipped when a condition has no field there, when its render is not `exact` or
   `approximate` or needs more than one query (a `superset` or `partial` render is never run),
   and, for a search, when Shodan has no credit left, already searched the same signature, or
   holds a required fingerprint on the cluster's hosts only (T2.24). A signature Shodan counted
   on no host this run goes on too, count or search, and so does any narrower one (its clauses
   a superset). ZoomEye, the second scanner, then gets it (T2.23.c);
3. writes the chosen engine's native signature, a fingerprint by **reference** where the engine
   field takes it (so a withheld token never shows as text, `_public_query`), and hands it to
   `validate_hunt` like a v2 answer: the same parser, gates and budgets. A `check_host` adds
   a recall check, the same query on one cluster host as a count, before the signature itself,
   which runs as asked.
4. prepares, for a Shodan search, the same signature on ZoomEye (`Built.fallback`). The graph's
   `execute` runs it in the same wave when the Shodan search adds no new host: the second
   scanner is code's move, the model never has to propose the signature again (live runs r8,
   r10).

Nothing here calls a source or an LLM.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Annotated, Any, Final, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

from tia.athar.convert import APPROXIMATE, EXACT, ConvertError, convert
from tia.athar.loader import AtharError, AtharRule, Target, check, load
from tia.athar.produce import AUTHOR, condition_fields, trait_conditions
from tia.athar.writer import dump, stable_id
from tia.db.models import Entity
from tia.engine.digest import TOKEN_VALUE_TYPES, WITHHELD, Digest, public_value
from tia.engine.hunt import (
    _FACET_VALUES,
    HOST_TYPES,
    ClauseKeys,
    HuntBrief,
    HuntPlan,
    Signature,
    _cluster_only_in,
    clause_keys,
    signature_key,
)
from tia.engine.planner import PLAN_SCHEMA, Evaluation, Text
from tia.engine.query import CompositeQuery, QueryError, entity_fields, render
from tia.engine.query_native import NativeQueryError, parse_native

# A facet the model may AND (or exclude), its Athar field. Shodan's own hashes and ASN are
# engine-specific (`x-shodan.*`): a signature using one runs on Shodan only.
FACET_FIELDS: Final[dict[str, str]] = {
    "port": "service.port",
    "ssl.jarm": "tls.jarm",
    "http.html_hash": "http.body.mmh3",
    "http.headers_hash": "x-shodan.http.headers_hash",
    "asn": "x-shodan.asn",
}
# The field each engine checks a cluster host with (recall check, never part of the rule).
HOST_FIELDS: Final[dict[str, str]] = {"shodan": "net", "zoomeye": "ip"}
RUN_FIDELITY: Final = frozenset({EXACT, APPROXIMATE})
# (ANALYST TUNING) Recall checks (`check_host`) run per wave, on top of `max_steps_per_wave`.
MAX_CHECKS = 1
MAX_CONDITIONS = 6

_CONDITION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "use": {"type": "string"},
        "facet": {"type": "string", "enum": ["", *FACET_FIELDS]},
        "negate": {"type": "boolean"},
    },
    "required": ["use", "facet", "negate"],
    "additionalProperties": False,
}
HUNT_SCHEMA_V3: dict[str, Any] = {
    "type": "object",
    "properties": {
        **{k: v for k, v in PLAN_SCHEMA["properties"].items() if k != "steps"},
        "signatures": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "conditions": {"type": "array", "items": _CONDITION_SCHEMA},
                    "check_host": {"type": "string"},
                    "search": {"type": "boolean"},
                    "rationale": {"type": "string"},
                    "expected_value": {"type": "string", "enum": ["low", "medium", "high"]},
                },
                "required": ["conditions", "check_host", "search", "rationale", "expected_value"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["evaluation", "hypothesis", "confidence", "stop", "stop_reason", "signatures"],
    "additionalProperties": False,
}

_Short = Annotated[str, BeforeValidator(lambda v: v[:200] if isinstance(v, str) else v)]


class Condition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    use: _Short
    facet: Literal["", "port", "ssl.jarm", "http.html_hash", "http.headers_hash", "asn"] = ""
    negate: bool = False


class AtharSignature(BaseModel):
    model_config = ConfigDict(extra="forbid")

    conditions: list[Condition] = Field(min_length=1, max_length=MAX_CONDITIONS)
    check_host: _Short = ""
    search: bool
    rationale: Text = ""
    expected_value: Literal["low", "medium", "high"] = "medium"


class AtharHuntPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evaluation: list[Evaluation] = Field(default_factory=list, max_length=20)
    hypothesis: Text
    confidence: Literal["low", "moderate", "high"]
    stop: bool
    stop_reason: Text = ""
    signatures: list[AtharSignature] = Field(default_factory=list, max_length=10)


class BuildError(ValueError):
    """A signature code cannot build; the message goes back to the model (one repair)."""


@dataclass(frozen=True)
class _Item:
    """One condition of a signature: its Athar conditions and, for a fingerprint, its entity."""

    conditions: tuple[tuple[str, str], ...]
    entity: Entity | None
    negate: bool
    label: str  # `@E12` or the facet name, for reasons (never a value)


@dataclass
class Built:
    """What code made of one signature: the engine, its fidelity, the rule, and why the other
    engines were passed over (catalog text only)."""

    index: int  # 1-based, the model's signature number
    signature: Signature | None = None
    check: Signature | None = None  # its recall check on a cluster host (`check_host`), a count
    # A Shodan search's second scanner: the same signature on ZoomEye, parsed, run by code when
    # the search adds no new host. None when ZoomEye is absent, cannot take it whole, or searched
    # it already.
    fallback: CompositeQuery | None = None
    engine: str | None = None
    fidelity: str | None = None
    rule: AtharRule | None = None
    passed_over: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class BuiltPlan:
    plan: HuntPlan
    built: list[Built]
    rejected: list[tuple[str, str]]
    parse_errors: list[str]
    kept: list[str]  # model signature number of each signature in `plan` (`2`, or `2c` for
    # its recall check), in order
    checks: int = 0  # recall checks in `plan`: at most one, outside the wave's step limit


def _ref(use: str) -> str | None:
    text = use.strip()
    text = text[1:] if text.startswith("@") else text
    return text if text[:1] == "E" and text[1:].isdigit() else None


def _fingerprint(use: str, digest: Digest, brief: HuntBrief) -> tuple[Entity, str]:
    ref = _ref(use)
    entity_id: uuid.UUID | None = digest.entity_id(ref) if ref else brief.values.get(use.strip())
    if entity_id is None or entity_id not in brief.fingerprints or entity_id not in brief.entities:
        raise BuildError("a condition must name a fingerprint of the brief (`@E12`) or a facet")
    refs = {v: k for k, v in digest.refs.items()}
    return brief.entities[entity_id], f"@{refs.get(entity_id, '?')}"


def _items(signature: AtharSignature, digest: Digest, brief: HuntBrief) -> list[_Item]:
    items = []
    for condition in signature.conditions:
        if condition.facet:
            value = condition.use.strip()
            if not _FACET_VALUES[condition.facet].fullmatch(value):
                raise BuildError(f"not a {condition.facet} value: use one from the facets")
            value = value.upper() if condition.facet == "asn" else value
            key = FACET_FIELDS[condition.facet]
            items.append(_Item(((key, value),), None, condition.negate, condition.facet))
            continue
        entity, label = _fingerprint(condition.use, digest, brief)
        found = tuple(trait_conditions(entity, brief.roles.get(entity.id)))
        if not found:
            raise BuildError(f"{label} ({entity.type}) has no Athar field")
        items.append(_Item(found, entity, condition.negate, label))
    if not any(i.entity is not None and not i.negate for i in items):
        raise BuildError("a signature needs a fingerprint of the brief that is not excluded")
    return items


def _host(signature: AtharSignature, digest: Digest) -> str | None:
    if not signature.check_host.strip():
        return None
    ref = _ref(signature.check_host)
    entity_id = digest.entity_id(ref) if ref else None
    if ref is None or entity_id is None or digest.types.get(ref) not in HOST_TYPES:
        raise BuildError(
            "check_host must be one of the cluster's host references the brief lists under "
            "`hosts (check_host)`, or empty"
        )
    return ref


def _rule(selections: Mapping[str, dict[str, str]], negated: Sequence[str]) -> AtharRule:
    positive = [name for name in selections if name not in negated]
    condition = " and ".join(positive) + "".join(f" and not {n}" for n in negated)
    detection: dict[str, Any] = {**selections, "condition": condition}
    rule = AtharRule(
        title="PivotHunter hunt signature",
        id=stable_id("hunt", repr(sorted((k, sorted(v.items())) for k, v in selections.items()))),
        status="experimental",
        target=Target(protocol="http", tls="auto"),
        detection=detection,
        identifies={"family": "tia-hunt", "category": "c2"},
        confidence="medium",
        author=AUTHOR,
    )
    # what code wrote goes through the writer and the parser, like an imported rule
    parsed = load(dump(rule))
    errors = [p.message for p in check(parsed) if p.severity == "error"]
    if errors:
        raise BuildError(f"the rule does not check: {errors[0]}"[:300])
    return parsed


def _engine_rule(items: Sequence[_Item], engine: str) -> AtharRule:
    """The rule with, per item, only the conditions this engine takes whole."""
    selections: dict[str, dict[str, str]] = {}
    negated: list[str] = []
    for n, item in enumerate(items, start=1):
        usable = {k: v for k, v in item.conditions if condition_fields(engine, k, v)}
        if not usable:
            raise BuildError(f"{item.label} has no {engine} field")
        name = f"exclude_{n}" if item.negate else f"match_{n}"
        selections[name] = usable
        if item.negate:
            negated.append(name)
    return _rule(selections, negated)


def _native(engine: str, rule: AtharRule, items: Sequence[_Item]) -> str:
    """The chosen engine's native signature: fingerprints by reference where the engine field
    takes the entity, literals otherwise (a withheld token never as a literal)."""
    conversion = convert(rule, [engine]).engines[engine]
    if conversion.fidelity not in RUN_FIDELITY or len(conversion.branches) != 1:
        raise BuildError(f"{engine} renders it {conversion.fidelity}")
    branch = conversion.branches[0]
    owner: dict[tuple[str, str], _Item] = {}
    for item in items:
        for key, value in item.conditions:
            owner[(key.partition("|")[0], value)] = item
    parts: list[str] = []
    for (fname, value, op), atom in zip(branch.clauses, branch.atoms, strict=True):
        found = owner.get((atom.field, atom.values[0]))
        entity = found.entity if found is not None else None
        label = found.label if found is not None else "it"
        if (
            entity is not None
            and op in ("eq", "exact", "neq")
            and fname in entity_fields(entity.type, engine)
        ):
            parts.append(_ref_clause(engine, fname, op, label))
            continue
        if (
            entity is not None
            and entity.type in TOKEN_VALUE_TYPES
            and public_value(entity) == WITHHELD
        ):
            raise BuildError(f"{engine} cannot take {label} by reference")
        parts.append(_literal_clause(engine, fname, value, op))
    return (" && " if engine == "zoomeye" else " ").join(parts)


def _with_host(engine: str, native: str, host: str) -> str:
    """The recall check of a signature: the same query on one cluster host."""
    clause = _ref_clause(engine, HOST_FIELDS[engine], "eq", f"@{host}")
    return f"{native}{' && ' if engine == 'zoomeye' else ' '}{clause}"


def _literal_clause(engine: str, fname: str, value: Any, op: str) -> str:
    """One clause through the engine's renderer (its validators). An exclusion renders from its
    positive form (a query of exclusions alone is refused) plus the engine's negation; the
    parser checks the whole signature again."""
    if op != "neq":
        return render([(fname, value, op)], engine)
    positive = render([(fname, value, "eq")], engine)
    if engine == "zoomeye":
        if not positive.startswith(f"{fname}=") or positive.startswith(f"{fname}=="):
            raise BuildError(f"{engine} cannot exclude {fname}")
        return f"{fname}!={positive[len(fname) + 1 :]}"
    return f"-{positive}"


def _ref_clause(engine: str, fname: str, op: str, label: str) -> str:
    if engine == "zoomeye":
        sign = {"eq": "=", "exact": "==", "neq": "!="}[op]
        return f"{fname}{sign}{label}"
    return f"{'-' if op == 'neq' else ''}{fname}:{label}"


def _choose(
    index: int,
    signature: AtharSignature,
    digest: Digest,
    brief: HuntBrief,
    *,
    sources: Sequence[str],
    credits_left: int,
    searched: Sequence[str],
    shodan_empty: Collection[ClauseKeys] = (),
) -> Built:
    built = Built(index)
    items = _items(signature, digest, brief)
    host = _host(signature, digest)
    for engine in sources:
        try:
            if host is not None and engine not in HOST_FIELDS:
                raise BuildError(f"{engine} cannot check a host")
            rule = _engine_rule(items, engine)
            native = _native(engine, rule, items)
            parsed = parse_native(native, source=engine, origin="planner", refs=digest.refs).query
            check = _with_host(engine, native, host) if host is not None else None
            if check is not None:
                parse_native(check, source=engine, origin="planner", refs=digest.refs)
        except BuildError as exc:  # code's own text: refs, types and engine names only
            built.passed_over.append((engine, str(exc)[:200]))
            continue
        except (ConvertError, AtharError, QueryError, NativeQueryError):
            # their messages may quote a value: a generic reason only
            built.passed_over.append((engine, f"{engine} cannot render it"))
            continue
        last = engine == sources[-1]
        keys = clause_keys(parsed)
        if engine == "shodan" and not last and any(empty <= keys for empty in shodan_empty):
            # Shodan counted it, or a broader signature, on no host: it does not see these
            # servers, the second scanner may (T2.23.c)
            built.passed_over.append((engine, "Shodan counted it, or a broader one, on no host"))
            continue
        if signature.search:
            if engine == "shodan" and credits_left <= 0:
                built.passed_over.append((engine, "no Shodan credit left"))
                continue
            if signature_key(parsed) in searched:
                built.passed_over.append((engine, f"already searched on {engine}"))
                continue
            only = _cluster_only_in(parsed, brief) if engine == "shodan" else None
            if only is not None and not last:
                built.passed_over.append((engine, f"{only} is cluster-only on Shodan"))
                continue
        conversion = convert(rule, [engine]).engines[engine]
        built.engine, built.fidelity, built.rule = engine, conversion.fidelity, rule
        note = f"[code: Athar -> {engine}, {conversion.fidelity}" + "".join(
            f"; {e}: {r}" for e, r in built.passed_over
        )
        built.signature = Signature(
            source=engine,
            query=native,
            search=signature.search,
            rationale=f"{signature.rationale} {note}]".strip()[:1000],
            expected_value=signature.expected_value,
        )
        if engine == "shodan" and signature.search:
            built.fallback = _fallback(items, digest, sources, searched)
        if check is not None:
            # `check_host` asks for a recall check too, never instead of the hunt (live run r4:
            # the model set it on every signature, so each query could find only that host)
            built.check = Signature(
                source=engine,
                query=check,
                search=False,
                rationale=f"[code: recall check of signature {index} on a cluster host]",
                expected_value="low",
            )
        return built
    return built


def _fallback(
    items: Sequence[_Item], digest: Digest, sources: Sequence[str], searched: Sequence[str]
) -> CompositeQuery | None:
    """The signature on ZoomEye, when it takes it whole and has not searched it."""
    if "zoomeye" not in sources:
        return None
    try:
        native = _native("zoomeye", _engine_rule(items, "zoomeye"), items)
        query = parse_native(native, source="zoomeye", origin="planner", refs=digest.refs).query
    except (BuildError, ConvertError, AtharError, QueryError, NativeQueryError):
        return None
    return None if signature_key(query) in searched else query


def fallback_step(step: Any) -> Any:
    """The ZoomEye search a Shodan hunt search falls back to (`ValidStep`), or None."""
    from tia.engine.planner import ValidStep

    if step.fallback is None or step.hunt_mode != "search":
        return None
    return ValidStep(
        f"{step.step_id}z",
        "query",
        f"[code: Shodan found no new host; the same signature on ZoomEye] {step.rationale}"[:1000],
        step.expected_value,
        entity_id=step.entity_id,
        query=step.fallback,
        hunt_mode="search",
    )


def build_hunt(
    plan: AtharHuntPlan,
    digest: Digest,
    brief: HuntBrief,
    *,
    wave: int,
    sources: Sequence[str],
    credits_left: int,
    searched: Sequence[str],
    shodan_empty: Collection[ClauseKeys] = (),
) -> BuiltPlan:
    """The v3 answer as a v2 `HuntPlan` for `validate_hunt`, plus what code decided."""
    signatures: list[Signature] = []
    built_all: list[Built] = []
    rejected: list[tuple[str, str]] = []
    errors: list[str] = []
    kept: list[str] = []
    checks = 0
    for index, signature in enumerate(plan.signatures, start=1):
        try:
            built = _choose(
                index,
                signature,
                digest,
                brief,
                sources=sources,
                credits_left=credits_left,
                searched=searched,
                shodan_empty=shodan_empty,
            )
        except BuildError as exc:
            reason = str(exc)[:300]
            rejected.append((f"W{wave}S{index}", reason))
            errors.append(reason)
            continue
        built_all.append(built)
        if built.signature is None:
            why = "; ".join(f"{e}: {r}" for e, r in built.passed_over)[:300]
            reason = f"no engine runs it whole ({why})"
            rejected.append((f"W{wave}S{index}", reason))
            errors.append(reason)
            continue
        if built.check is not None and checks < MAX_CHECKS:
            # one recall check per wave, on top of the step limit (live run r7: two checks took
            # the slots of two signatures)
            signatures.append(built.check)
            kept.append(f"{index}c")
            checks += 1
        elif built.check is not None:
            built.signature.rationale = (
                f"{built.signature.rationale} [code: one recall check per wave]"[:1000]
            )
        signatures.append(built.signature)
        kept.append(str(index))
    hunt = HuntPlan(
        evaluation=plan.evaluation,
        hypothesis=plan.hypothesis,
        confidence=plan.confidence,
        stop=plan.stop,
        stop_reason=plan.stop_reason,
        signatures=signatures,
    )
    return BuiltPlan(hunt, built_all, rejected, errors, kept, checks)


def renumber(step_id: str, kept: Sequence[str]) -> str:
    """`W3S2` of the built plan -> the model's own signature number (`W3S4`, or `W3S4c` for
    its recall check)."""
    head, _, number = step_id.rpartition("S")
    if not number.isdigit() or not 0 < int(number) <= len(kept):
        return step_id
    return f"{head}S{kept[int(number) - 1]}"


def brief_line_conditions(entity: Entity, roles: frozenset[str] | None) -> str:
    """The fingerprint's Athar conditions as the brief shows them (values through the gate)."""
    shown = public_value(entity)
    out = []
    for key, value in trait_conditions(entity, roles):
        text = shown if value == entity.value else value
        if entity.type in TOKEN_VALUE_TYPES and shown == WITHHELD:
            text = WITHHELD
        out.append(f"{key}: {text}")
    return "; ".join(out) or "-"


def brief_line_engines(entity: Entity, roles: frozenset[str] | None, sources: Sequence[str]) -> str:
    """The hunt engines that take at least one of the fingerprint's conditions whole."""
    conditions = trait_conditions(entity, roles)
    ok = [e for e in sources if any(condition_fields(e, k, v) for k, v in conditions)]
    return ", ".join(ok) or "none"
