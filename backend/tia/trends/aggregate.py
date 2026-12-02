"""Dashboard figures of a trend snapshot (T1.38, ADR-0013 decision 5): pure functions of its rows.

Computed on read from typed rows (counts, IPs, typed metadata), never by an LLM. These are
indicative signals (ADR-0007): the UI labels them so. A framework is a framework case; its rules'
facet counts are added up per value.

Two populations, kept apart:

- **Counted hosts**: every host Shodan counts for a rule (free facets, top values only).
  - `frameworks`: how many framework cases show the value in their top values. It ranks the
    values: a hoster that comes back across frameworks matters more than one framework with many
    hosts.
  - `share`: the value's hosts / all hosts counted by those rules; `per_framework` gives the
    same share inside each framework.
  - `lift`: share / baseline share. None when the baseline does not list the value.
- **Listed IPs**: the hosts a snapshot could list (one-page searches, case observations), with
  their RIPEstat and ip-db.com metadata.

`framework=<case id>` narrows every figure to one framework case; the list of frameworks (and
their fixed order, which the UI uses for colours) stays the whole snapshot's.
"""

from __future__ import annotations

import csv
import io
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from tia.db.models import TrendHost, TrendSnapshotHeuristic

MAX_BARS = 15
MAX_COMMON = 25
CSV_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")
FACET_ORDER = ("org", "asn", "country", "port", "ssl.cert.issuer.cn")


def _lift(share: float, baseline: Mapping[str, Any] | None, value: str) -> float | None:
    if not baseline:
        return None
    total = baseline.get("total")
    count = (baseline.get("values") or {}).get(value)
    if not isinstance(total, int) or total <= 0 or not isinstance(count, int) or count <= 0:
        return None
    return round(share / (count / total), 2)


def _counted(heuristics: Sequence[TrendSnapshotHeuristic]) -> list[TrendSnapshotHeuristic]:
    return [h for h in heuristics if isinstance(h.total, int) and h.total > 0]


def frameworks(
    heuristics: Sequence[TrendSnapshotHeuristic], hosts: Sequence[TrendHost]
) -> list[dict[str, Any]]:
    """The snapshot's framework cases in a fixed order (title, then id): rules, counted hosts,
    listed IPs."""
    per: dict[str, dict[str, Any]] = {}
    for h in heuristics:
        entry = per.setdefault(
            str(h.case_id),
            {
                "case_id": str(h.case_id),
                "title": h.case_title,
                "tlp": h.case_tlp,
                "rules": 0,
                "hosts": 0,
                "listed_ips": 0,
            },
        )
        entry["rules"] += 1
        entry["hosts"] += h.total if isinstance(h.total, int) and h.total > 0 else 0
    by_rule = {str(h.id): str(h.case_id) for h in heuristics}
    for host in hosts:
        for cid in {by_rule[i] for i in host.heuristic_ids or [] if i in by_rule}:
            per[cid]["listed_ips"] += 1
    return sorted(per.values(), key=lambda f: (f["title"].casefold(), f["case_id"]))


def facet_bars(
    heuristics: Sequence[TrendSnapshotHeuristic], baseline: Mapping[str, Any]
) -> dict[str, list[dict[str, Any]]]:
    counted = _counted(heuristics)
    out: dict[str, list[dict[str, Any]]] = {}
    names = sorted({name for h in counted for name in (h.facets or {})})
    for name in names:
        hosts: Counter[str] = Counter()
        per_case: dict[str, Counter[str]] = defaultdict(Counter)
        case_total: Counter[str] = Counter()
        flagged: set[str] = set()
        total = 0
        for h in counted:
            rows = (h.facets or {}).get(name) or []
            if not rows:
                continue
            cid = str(h.case_id)
            total += int(h.total or 0)
            case_total[cid] += int(h.total or 0)
            for row in rows:
                value = str(row.get("value") or "")
                count = int(row.get("count") or 0)
                hosts[value] += count
                per_case[cid][value] += count
                if row.get("flagged"):
                    flagged.add(value)
        bars: list[dict[str, Any]] = []
        for value, count in hosts.items():
            share = count / total if total else 0.0
            split = [
                {
                    "case_id": cid,
                    "hosts": per_case[cid][value],
                    "share": round(per_case[cid][value] / case_total[cid], 4),
                }
                for cid in sorted(per_case)
                if per_case[cid][value] and case_total[cid]
            ]
            bars.append(
                {
                    "value": value,
                    "frameworks": len(split),
                    "hosts": count,
                    "share": round(share, 4),
                    "lift": _lift(share, baseline.get(name), value),
                    "flagged": value in flagged,
                    "per_framework": split,
                }
            )
        bars.sort(key=lambda b: (-b["frameworks"], -b["share"], b["value"]))
        out[name] = bars[:MAX_BARS]
    return out


def common_values(facets: Mapping[str, Sequence[Mapping[str, Any]]]) -> list[dict[str, Any]]:
    """What several frameworks share: every top value seen in two or more of them, across facets.
    Ranked by frameworks, then by the smallest share inside one of them (a value every framework
    leans on beats one that a single framework uses a lot), then by lift."""
    rows: list[dict[str, Any]] = []
    for name in FACET_ORDER:
        for bar in facets.get(name, []):
            if bar["frameworks"] >= 2:
                rows.append({"facet": name, **bar})
    rows.sort(
        key=lambda r: (
            -r["frameworks"],
            -min(p["share"] for p in r["per_framework"]),
            -(r["lift"] or 0.0),
            r["facet"],
            r["value"],
        )
    )
    return rows[:MAX_COMMON]


def host_rows(
    hosts: Iterable[TrendHost],
    heuristics: Sequence[TrendSnapshotHeuristic],
    metadata: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    by_id = {str(h.id): h for h in heuristics}
    rows: list[dict[str, Any]] = []
    for host in hosts:
        matched = [by_id[i] for i in host.heuristic_ids or [] if i in by_id]
        if not matched:
            continue  # a rule left out by the framework filter
        cases = sorted({(str(h.case_id), h.case_title) for h in matched}, key=lambda c: c[1])
        meta = metadata.get(host.ip) or {}
        rows.append(
            {
                "ip": host.ip,
                "frameworks": [{"case_id": cid, "title": title} for cid, title in cases],
                "heuristics": sorted({h.name for h in matched}),
                "origins": list(host.origins or []),
                **{
                    k: meta.get(k)
                    for k in (
                        "asn",
                        "holder",
                        "prefix",
                        "country",
                        "network_type",
                        "asn_name",
                        "score_label",
                    )
                },
                "flagged": bool(meta.get("holder_flagged") or meta.get("asn_name_flagged")),
                "pending": bool(meta.get("pending", True)),
                "sources": meta.get("sources") or {},
            }
        )
    rows.sort(key=lambda r: (-len(r["frameworks"]), r["ip"]))
    return rows


def _count_by(rows: Sequence[Mapping[str, Any]], key: str) -> list[dict[str, Any]]:
    hosts: Counter[str] = Counter()
    frameworks_of: dict[str, set[str]] = defaultdict(set)
    labels: dict[str, str] = {}
    for row in rows:
        value = row.get(key)
        if not value:
            continue
        hosts[str(value)] += 1
        frameworks_of[str(value)].update(f["case_id"] for f in row["frameworks"])
        if key == "asn" and row.get("holder"):
            labels.setdefault(str(value), str(row["holder"]))
    out: list[dict[str, Any]] = [
        {
            "value": v,
            "hosts": n,
            "frameworks": len(frameworks_of[v]),
            **({"label": labels[v]} if v in labels else {}),
        }
        for v, n in hosts.items()
    ]
    out.sort(key=lambda b: (-b["frameworks"], -b["hosts"], b["value"]))
    return out[:MAX_BARS]


def network_types(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Stacked bars: per framework, how many of its IPs are of each network type."""
    per: dict[str, dict[str, Any]] = {}
    for row in rows:
        kind = str(row.get("network_type") or "not read")
        for f in row["frameworks"]:
            entry = per.setdefault(f["case_id"], {"title": f["title"], "counts": Counter()})
            entry["counts"][kind] += 1
    return [
        {"case_id": cid, "title": e["title"], "counts": dict(e["counts"])}
        for cid, e in sorted(per.items(), key=lambda kv: kv[1]["title"])
    ]


def narrow(
    heuristics: Sequence[TrendSnapshotHeuristic], framework: str | None
) -> list[TrendSnapshotHeuristic]:
    return [h for h in heuristics if framework is None or str(h.case_id) == framework]


def dashboard(
    heuristics: Sequence[TrendSnapshotHeuristic],
    hosts: Sequence[TrendHost],
    metadata: Mapping[str, Mapping[str, Any]],
    baseline: Mapping[str, Any],
    framework: str | None = None,
) -> dict[str, Any]:
    scope = narrow(heuristics, framework)
    rows = host_rows(hosts, scope, metadata)
    shared = [r for r in rows if len(r["frameworks"]) >= 2]
    facets = facet_bars(scope, baseline)
    common = common_values(facets) if framework is None else []
    return {
        "indicative": True,
        "framework": framework,
        "frameworks": frameworks(heuristics, hosts),
        "kpis": {
            "frameworks": len({h.case_id for h in scope}),
            "heuristics": len(scope),
            "counted_hosts": sum(h.total or 0 for h in _counted(scope)),
            "unique_ips": len(rows),
            "shared_ips": len(shared),
            "common_values": len(common),
        },
        "outcomes": dict(Counter(h.outcome for h in scope)),
        "common": common,
        "facets": facets,
        "ip_asns": _count_by(rows, "asn"),
        "ip_countries": _count_by(rows, "country"),
        "network_types": network_types(rows),
        "shared_ips": shared[:200],
        "heuristics": [
            {
                "id": str(h.id),
                "case_id": str(h.case_id),
                "case_title": h.case_title,
                "case_tlp": h.case_tlp,
                "name": h.name,
                "query": h.query,
                "total": h.total,
                "outcome": h.outcome,
                "credits": h.credits,
                "commits": list(h.commits or [])[:3],
            }
            for h in scope
        ],
    }


def history(
    snapshots: Sequence[tuple[str, str, Sequence[TrendSnapshotHeuristic]]],
    facet: str,
    framework: str | None = None,
) -> dict[str, Any]:
    """Lines across snapshots, per top value: the number of frameworks that show it
    (`series`) and its share of the counted hosts (`shares`, the one that moves for a single
    framework)."""
    labels = []
    spread: Counter[str] = Counter()
    per_snapshot: list[dict[str, tuple[int, float]]] = []
    for snapshot_id, created, heuristics in snapshots:
        labels.append({"snapshot_id": snapshot_id, "created_at": created})
        bars = facet_bars(narrow(heuristics, framework), {}).get(facet, [])
        values = {b["value"]: (b["frameworks"], b["share"]) for b in bars}
        per_snapshot.append(values)
        for value, (count, share) in values.items():
            spread[value] += count * 1000 + int(share * 999)
    top = [v for v, _ in sorted(spread.items(), key=lambda kv: (-kv[1], kv[0]))][:8]
    return {
        "facet": facet,
        "framework": framework,
        "snapshots": labels,
        "series": {v: [s.get(v, (0, 0.0))[0] for s in per_snapshot] for v in top},
        "shares": {v: [s.get(v, (0, 0.0))[1] for s in per_snapshot] for v in top},
    }


def csv_cell(value: Any) -> str:
    """A spreadsheet never runs a cell as a formula: a leading =, +, -, @, tab or CR gets a '."""
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    if text.startswith(CSV_DANGEROUS):
        return "'" + text
    return text


CSV_COLUMNS = (
    "ip",
    "frameworks",
    "heuristics",
    "asn",
    "holder",
    "prefix",
    "country",
    "network_type",
    "asn_name",
    "score_label",
    "origins",
    "flagged",
)


def hosts_csv(rows: Sequence[Mapping[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for row in rows:
        values = {
            **row,
            "frameworks": "; ".join(f["title"] for f in row["frameworks"]),
            "heuristics": "; ".join(row["heuristics"]),
            "origins": "; ".join(row["origins"]),
        }
        writer.writerow([csv_cell(values.get(c)) for c in CSV_COLUMNS])
    return buffer.getvalue()
