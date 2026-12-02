"""Canonical Athar YAML out (ADR-0016 §3-§4): what TIA writes must pass `athar verify -strict`
of the pinned release and read back to the same typed rule.

- Keys in the spec's order (`profile.TOP_LEVEL_KEYS`); selections in their order, `condition`
  last; only keys the spec knows.
- Text is single-quoted (a block scalar when it spans lines), so no YAML reader turns `0100`,
  `yes` or `2026-11-29` into something else. A value stays bare only where the spec types it
  and the text is already canonical: an integer of an `int` field, `true`/`false` of a `bool`
  field or of `exists`, the ports, the read limits.
- `stable_id` gives a rule a UUIDv4-layout id derived from what it is (the CLI refuses any
  other layout); `near_miss` gives the code-built `no_match` tests a value that differs from
  the matched one by more than case (matching is case-insensitive).
"""

from __future__ import annotations

import hashlib
import re
import uuid
from typing import Any, Final

import yaml

from tia.athar import fields
from tia.athar import profile as p
from tia.athar.loader import AtharRule, Probe, Test

_DECIMAL: Final = re.compile(r"^-?(0|[1-9][0-9]*)$")


class _Text(str):
    """A text scalar: single-quoted, or a literal block when it holds a line break."""


class _Key(str):
    """A mapping key: plain when YAML allows it."""


class _Bare(str):
    """A scalar the spec types (an integer, a boolean): written as is."""


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def _represent_text(dumper: yaml.SafeDumper, value: _Text) -> yaml.ScalarNode:
    style = "|" if "\n" in value else "'"
    return dumper.represent_scalar("tag:yaml.org,2002:str", str(value), style=style)


def _represent_key(dumper: yaml.SafeDumper, value: _Key) -> yaml.ScalarNode:
    return dumper.represent_scalar("tag:yaml.org,2002:str", str(value))


def _represent_bare(dumper: yaml.SafeDumper, value: _Bare) -> yaml.ScalarNode:
    tag = "tag:yaml.org,2002:bool" if value in ("true", "false") else "tag:yaml.org,2002:int"
    return dumper.represent_scalar(tag, str(value))


_Dumper.add_representer(_Text, _represent_text)
_Dumper.add_representer(_Key, _represent_key)
_Dumper.add_representer(_Bare, _represent_bare)


def _typed(field_name: str, value: str, *, exists: bool = False) -> str:
    kind = fields.field_type(field_name)
    if exists and value.lower() in ("true", "false"):
        return _Bare(value.lower())
    if kind is fields.FieldType.INT and _DECIMAL.match(value):
        return _Bare(value)
    if kind is fields.FieldType.BOOL and value in ("true", "false"):
        return _Bare(value)
    return _Text(value)


def _values(field_name: str, value: Any, *, exists: bool = False) -> Any:
    if value is None:
        return None
    if isinstance(value, list):
        return [_values(field_name, v, exists=exists) for v in value]
    if isinstance(value, dict):
        return {_Key(k): _values(k.split("|", 1)[0], v) for k, v in value.items()}
    return _typed(field_name, str(value), exists=exists)


def _selection(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, v in value.items():
            name, *mods = key.split("|")
            if key == "probe":
                out[_Key(key)] = _Text(v)
            else:
                out[_Key(key)] = _values(name, v, exists="exists" in mods)
        return out
    if isinstance(value, list):
        return [_selection(v) if isinstance(v, dict) else _Text(str(v)) for v in value]
    return _Text(str(value))


def _response(value: dict[str, Any]) -> dict[str, Any]:
    return {_Key(k): _values(k, v) for k, v in value.items()}


def _probe(probe: Probe) -> dict[str, Any]:
    out: dict[str, Any] = {_Key("protocol"): _Text(probe.protocol)}
    if probe.has_request:
        request: dict[str, Any] = {}
        if probe.method is not None:
            request[_Key("method")] = _Text(probe.method)
        if probe.path is not None:
            request[_Key("path")] = _Text(probe.path)
        if probe.headers:
            request[_Key("headers")] = {_Key(k): _Text(v) for k, v in probe.headers}
        out[_Key("request")] = request
    if probe.send is not None:
        out[_Key("send")] = _Text(probe.send)
    read: dict[str, Any] = {}
    if probe.read_max_bytes is not None:
        read[_Key("max_bytes")] = _Bare(str(probe.read_max_bytes))
    if probe.read_timeout_ms is not None:
        read[_Key("timeout_ms")] = _Bare(str(probe.read_timeout_ms))
    if read:
        out[_Key("read")] = read
    return out


def _test(test: Test) -> dict[str, Any]:
    out: dict[str, Any] = {_Key("name"): _Text(test.name), _Key("expect"): _Text(test.expect)}
    if test.response:
        out[_Key("response")] = _response(test.response)
    if test.probes:
        out[_Key("probes")] = {_Key(k): _response(v) for k, v in test.probes.items()}
    if test.extracted:
        out[_Key("extracted")] = {_Key(k): _Text(v) for k, v in test.extracted.items()}
    return out


def to_document(rule: AtharRule) -> dict[str, Any]:
    """The rule as an ordered mapping ready for YAML."""
    if rule.unknown_keys:
        raise ValueError("a rule with unknown top-level keys is never written")
    doc: dict[str, Any] = {}
    target: dict[str, Any] = {_Key("protocol"): _Text(rule.target.protocol)}
    if rule.target.transport is not None:
        target[_Key("transport")] = _Text(rule.target.transport)
    if rule.target.tls is not None:
        target[_Key("tls")] = _Text(rule.target.tls)
    if rule.target.ports:
        target[_Key("ports")] = [_Bare(str(port)) for port in rule.target.ports]
    detection: dict[str, Any] = {
        _Key(name): _selection(value) for name, value in rule.selections.items()
    }
    if rule.condition is not None:
        detection[_Key("condition")] = _Text(str(rule.condition))
    parts: dict[str, Any] = {
        "title": _Text(rule.title),
        "id": _Text(rule.id),
        "related": [{_Key("id"): _Text(r.id), _Key("type"): _Text(r.type)} for r in rule.related],
        "status": _Text(rule.status),
        "description": None if rule.description is None else _Text(rule.description),
        "references": [_Text(r) for r in rule.references],
        "author": None if rule.author is None else _Text(rule.author),
        "date": None if rule.date is None else _Text(rule.date),
        "modified": None if rule.modified is None else _Text(rule.modified),
        "tags": [_Text(t) for t in rule.tags],
        "target": target,
        "probes": {_Key(k): _probe(v) for k, v in rule.probes.items()},
        "detection": detection,
        "identifies": {
            _Key(k): _Text(rule.identifies[k]) for k in p.IDENTIFIES_KEYS if k in rule.identifies
        },
        "extract": {
            _Key(name): {
                _Key(k): _Text(v)
                for k, v in (("field", x.field), ("regex", x.regex), ("jsonpath", x.jsonpath))
                if v is not None
            }
            for name, x in rule.extract.items()
        },
        "confidence": _Text(rule.confidence),
        "falsepositives": [_Text(f) for f in rule.falsepositives],
        "tests": [_test(t) for t in rule.tests],
        "native": {_Key(k): _Text(v) for k, v in rule.native.items()},
    }
    for key in p.TOP_LEVEL_KEYS:
        value = parts[key]
        if (value is None or value == [] or value == {}) and key not in p.REQUIRED_KEYS:
            continue
        doc[_Key(key)] = value
    return doc


def dump(rule: AtharRule) -> str:
    text = yaml.dump(
        to_document(rule),
        Dumper=_Dumper,
        sort_keys=False,
        allow_unicode=True,
        width=4096,
        default_flow_style=False,
    )
    if len(text.encode("utf-8")) > p.MAX_RULE_BYTES:
        raise ValueError(f"the rule would be larger than {p.MAX_RULE_BYTES} bytes")
    return text


def stable_id(*parts: str) -> str:
    """A UUIDv4-layout id derived from `parts` (same parts, same id)."""
    digest = hashlib.sha256("\x1f".join(parts).encode("utf-8")).digest()
    return str(uuid.UUID(bytes=digest[:16], version=4))


def near_miss(field_name: str, value: str) -> str:
    """A value close to `value` that a whole-value or contains match of it rejects."""
    kind = fields.field_type(field_name)
    if kind is fields.FieldType.INT and _DECIMAL.match(value):
        return str(int(value) ^ 1)
    if kind is fields.FieldType.HEX and value:
        last = value[-1].lower()
        return value[:-1] + ("0" if last != "0" else "1")
    if not value:
        return "#"
    return value[:-1] + ("#" if value[-1] != "#" else "_")
