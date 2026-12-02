/**
 * A trends case (T1.38, ADR-0013): framework cases compared, their snapshots, and the dashboard.
 *
 * The analyst lists the framework cases to compare (editable; a framework case above this case's
 * TLP cannot join), takes a snapshot after a free estimate and an explicit credit confirmation,
 * then reads the dashboard: what the frameworks have in common first, then one facet at a time,
 * the listed IPs, the trend across snapshots and the rules read. A filter narrows every figure
 * to one framework. Figures are computed by code from counts and labelled indicative; no LLM.
 * Third-party text (facet values, holders, ASN names) is plain text; suspect values are marked.
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Pencil, Play, RefreshCw, Trash2, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  api,
  TREND_FACETS,
  trendsApi,
  type FacetBar,
  type SnapshotFramework,
  type Tlp,
  type TrendDashboard,
  type TrendFacet,
  type TrendFramework,
  type TrendHostRow,
  type TrendSnapshotInfo,
} from "../../api/client";
import { TlpBadge } from "../../components/ui/badges";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import { Select, TextInput } from "../cases/fields";
import { ChartCard, Empty, HBars, Kpi, Lines, StackedBars, Swatch } from "./charts";
import { seriesColor } from "./colors";

const FACET_LABEL: Record<TrendFacet, string> = {
  org: "Hosters",
  asn: "ASNs",
  country: "Countries",
  port: "Ports",
  "ssl.cert.issuer.cn": "Certificate issuers",
};
const FACET_SINGULAR: Record<TrendFacet, string> = {
  org: "Hoster",
  asn: "ASN",
  country: "Country",
  port: "Port",
  "ssl.cert.issuer.cn": "Cert. issuer",
};

const OUTCOME_LABEL: Record<string, string> = {
  searched: "IPs listed (1 credit)",
  unchanged: "IPs reused (total unchanged)",
  counted: "counted",
  capped: "not listed: credit cap reached",
  too_many: "not listed: over 100 hosts",
  no_match: "no host",
  error: "failed",
};

const COMMON_ROWS = 8;
const NETWORK_TYPES = ["datacenter", "residential", "vpn", "tor", "unknown", "not read"];

function pct(share: number): string {
  if (share <= 0) return "0%";
  if (share < 0.001) return "<0.1%";
  return `${(share * 100).toFixed(share < 0.1 ? 1 : 0)}%`;
}

function lift(value: number | null): string {
  if (value === null) return "—";
  return value >= 10 ? `×${Math.round(value)}` : `×${value.toFixed(1)}`;
}

function when(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
}

type Palette = Map<string, string>;

function paletteOf(frameworks: SnapshotFramework[]): Palette {
  return new Map(frameworks.map((f, i) => [f.case_id, seriesColor(i)]));
}

// --- framework list ---------------------------------------------------------------------------

function FrameworkEditor({
  caseId,
  caseTlp,
  items,
  onDone,
  canCancel,
}: {
  caseId: string;
  caseTlp: Tlp;
  items: TrendFramework[];
  onDone: () => void;
  canCancel: boolean;
}) {
  const queryClient = useQueryClient();
  const [picked, setPicked] = useState<Set<string>>(
    () => new Set(items.filter((i) => i.selected).map((i) => i.case_id)),
  );
  const [filter, setFilter] = useState("");
  const save = useMutation({
    mutationFn: () => trendsApi.setFrameworks(caseId, [...picked]),
    onSuccess: (data) => {
      queryClient.setQueryData(["trend-frameworks", caseId], data);
      void queryClient.invalidateQueries({ queryKey: ["trend-estimate", caseId] });
      onDone();
    },
  });
  const shown = items.filter((i) => i.title.toLowerCase().includes(filter.trim().toLowerCase()));

  if (!items.length) {
    return (
      <div className="border border-dashed border-seam-strong bg-panel p-6 text-center">
        <p className="text-sm text-ink">No framework case yet.</p>
        <p className="mt-1 text-xs text-muted">
          Create a framework case, analyse a repository, and validate the rules you trust in its
          Rules tab. They will appear here.
        </p>
      </div>
    );
  }
  return (
    <section className="border border-seam bg-panel p-4" aria-labelledby="fw-editor">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="fw-editor" className="text-sm font-semibold">
          Frameworks to compare
        </h2>
        <span className="text-xs text-muted">
          {picked.size} selected · a snapshot reads the Shodan queries of their validated rules
        </span>
      </div>
      {items.length > 8 && (
        <TextInput
          className="mt-3 w-full"
          aria-label="Filter framework cases"
          placeholder="Filter by title"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
      )}
      <ul className="mt-3 grid gap-1.5 sm:grid-cols-2 xl:grid-cols-3">
        {shown.map((f) => {
          const checked = picked.has(f.case_id);
          const reason = !f.allowed
            ? `TLP:${f.tlp} is above this case's TLP:${caseTlp}`
            : f.rules === 0
              ? "No validated rule yet"
              : null;
          return (
            <li key={f.case_id}>
              <label
                className={cn(
                  "flex h-full items-start gap-2 rounded-[3px] border px-3 py-2",
                  "has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-trace",
                  !f.allowed
                    ? "cursor-not-allowed border-seam opacity-60"
                    : checked
                      ? "cursor-pointer border-trace bg-trace-soft"
                      : "cursor-pointer border-seam hover:bg-raised",
                )}
              >
                <input
                  type="checkbox"
                  className="mt-1 accent-(--trace)"
                  checked={checked}
                  disabled={!f.allowed && !checked}
                  onChange={(e) => {
                    const next = new Set(picked);
                    if (e.target.checked) next.add(f.case_id);
                    else next.delete(f.case_id);
                    setPicked(next);
                  }}
                />
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-2">
                    <span className="truncate text-sm text-ink">{f.title}</span>
                    <TlpBadge tlp={f.tlp} />
                  </span>
                  <span className="block text-xs text-muted">
                    {f.rules} Shodan rule{f.rules === 1 ? "" : "s"}
                    {reason && <span className="text-warn"> · {reason}</span>}
                  </span>
                </span>
              </label>
            </li>
          );
        })}
      </ul>
      {save.isError && (
        <p role="alert" className="mt-2 text-sm text-danger">
          {save.error.message}
        </p>
      )}
      <div className="mt-3 flex justify-end gap-2">
        {canCancel && (
          <Button size="sm" variant="quiet" onClick={onDone}>
            Cancel
          </Button>
        )}
        <Button size="sm" variant="primary" disabled={save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? "Saving…" : "Save the list"}
        </Button>
      </div>
    </section>
  );
}

function FrameworkSummary({ items, onEdit }: { items: TrendFramework[]; onEdit: () => void }) {
  const chosen = items.filter((i) => i.selected);
  return (
    <section
      className="flex flex-wrap items-center gap-x-3 gap-y-2 border border-seam bg-panel px-4 py-3"
      aria-label="Frameworks compared"
    >
      <span className="text-xs font-semibold tracking-[0.08em] text-muted uppercase">
        Comparing
      </span>
      <ul className="flex min-w-0 flex-1 flex-wrap gap-1.5">
        {chosen.map((f) => (
          <li
            key={f.case_id}
            className="flex max-w-full items-center gap-1.5 rounded-[3px] border border-seam px-2 py-0.5 text-[0.8125rem]"
            title={`${f.rules} saved Shodan rule(s), TLP:${f.tlp}`}
          >
            <span className="min-w-0 truncate text-ink">{f.title}</span>
            <span
              className={cn(
                "shrink-0 font-mono text-xs whitespace-nowrap",
                f.rules ? "text-muted" : "text-warn",
              )}
            >
              {f.rules ? `${f.rules} rule${f.rules > 1 ? "s" : ""}` : "no rule"}
            </span>
          </li>
        ))}
      </ul>
      <Button size="sm" variant="outline" onClick={onEdit}>
        <Pencil size={13} aria-hidden /> Edit list
      </Button>
    </section>
  );
}

// --- new snapshot -----------------------------------------------------------------------------

function NewSnapshot({
  caseId,
  onStarted,
  onCancel,
}: {
  caseId: string;
  onStarted: (id: string) => void;
  onCancel?: () => void;
}) {
  const queryClient = useQueryClient();
  const [confirm, setConfirm] = useState(false);
  const estimate = useQuery({
    queryKey: ["trend-estimate", caseId],
    queryFn: () => trendsApi.estimate(caseId),
  });
  const start = useMutation({
    mutationFn: () => trendsApi.start(caseId, confirm),
    onSuccess: (row) => {
      void queryClient.invalidateQueries({ queryKey: ["trend-snapshots", caseId] });
      onStarted(row.id);
    },
  });
  const e = estimate.data;
  const credits = e?.max_shodan_credits ?? 0;
  return (
    <section className="border border-trace/40 bg-panel p-4" aria-labelledby="new-snapshot">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h2 id="new-snapshot" className="text-sm font-semibold">
            New snapshot
          </h2>
          <p className="mt-0.5 text-xs text-muted">
            Free Shodan counts per rule, then a one-page search for each rule with at most 100 hosts
            whose total changed. IP metadata from RIPEstat (free) and ip-db.com (capped, cached 7
            days).
          </p>
        </div>
        {onCancel && (
          <Button size="sm" variant="quiet" aria-label="Close" onClick={onCancel}>
            <X size={14} aria-hidden />
          </Button>
        )}
      </div>
      <div className="mt-3 text-sm" role="status">
        {estimate.isPending ? (
          <span className="text-muted">Estimating…</span>
        ) : estimate.isError ? (
          <span className="text-danger">{estimate.error.message}</span>
        ) : e ? (
          <>
            <p className="text-ink">
              {e.heuristics} Shodan rule{e.heuristics === 1 ? "" : "s"} in {e.cases} framework case
              {e.cases === 1 ? "" : "s"} · at most{" "}
              <strong className="font-semibold">
                {credits} Shodan credit{credits === 1 ? "" : "s"}
              </strong>{" "}
              (cap {e.credit_cap})
            </p>
            {(e.cases_without_rules > 0 || e.cases_above_tlp > 0) && (
              <p className="mt-1 text-xs text-warn">
                {e.cases_without_rules > 0 &&
                  `${e.cases_without_rules} framework case(s) without a saved Shodan rule. `}
                {e.cases_above_tlp > 0 &&
                  `${e.cases_above_tlp} framework case(s) above this case's TLP are left out.`}
              </p>
            )}
          </>
        ) : null}
      </div>
      {credits > 0 && (
        <label className="mt-3 flex items-center gap-2 text-sm text-ink">
          <input
            type="checkbox"
            className="accent-(--trace)"
            checked={confirm}
            onChange={(ev) => setConfirm(ev.target.checked)}
          />
          Spend up to {credits} Shodan credit{credits > 1 ? "s" : ""}
        </label>
      )}
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button
          variant="primary"
          size="sm"
          disabled={start.isPending || !e?.heuristics || (credits > 0 && !confirm)}
          onClick={() => start.mutate()}
        >
          <Play size={13} aria-hidden /> {start.isPending ? "Starting…" : "Take the snapshot"}
        </Button>
        {start.isError && (
          <span role="alert" className="text-sm text-danger">
            {start.error.message}
          </span>
        )}
      </div>
    </section>
  );
}

// --- dashboard pieces -------------------------------------------------------------------------

function FrameworkDots({ bar, palette }: { bar: FacetBar; palette: Palette }) {
  return (
    <span className="flex items-center gap-1">
      {bar.per_framework.map((p) => (
        <Swatch key={p.case_id} color={palette.get(p.case_id) ?? seriesColor(-1)} />
      ))}
    </span>
  );
}

/** One row per shared value: who has it, how much of each framework's hosts, against the web. */
function CommonTable({
  rows,
  frameworks,
  palette,
}: {
  rows: TrendDashboard["common"];
  frameworks: SnapshotFramework[];
  palette: Palette;
}) {
  const [all, setAll] = useState(false);
  if (!rows.length) {
    return (
      <Empty>
        No hoster, ASN, country, port or certificate issuer is in the top values of two of these
        frameworks.
      </Empty>
    );
  }
  const titles = new Map(frameworks.map((f) => [f.case_id, f.title]));
  const shown = all ? rows : rows.slice(0, COMMON_ROWS);
  return (
    <div className="-mx-4 overflow-x-auto px-4">
      <table className="w-full min-w-[40rem] text-left text-[0.8125rem]">
        <caption className="sr-only">Values shared by two or more frameworks</caption>
        <thead className="text-xs text-muted">
          <tr className="border-b border-seam">
            <th scope="col" className="py-1.5 pr-3 font-normal">
              Value
            </th>
            <th scope="col" className="py-1.5 pr-3 font-normal">
              Frameworks
            </th>
            <th scope="col" className="w-[45%] py-1.5 pr-3 font-normal">
              Share of each framework's hosts
            </th>
            <th
              scope="col"
              className="py-1.5 text-right font-normal"
              title="Share across these frameworks divided by its share of the internet baseline"
            >
              vs internet
            </th>
          </tr>
        </thead>
        <tbody>
          {shown.map((r) => (
            <tr key={`${r.facet}:${r.value}`} className="border-b border-seam/60 align-top">
              <td className="py-2 pr-3">
                <span className="mr-2 inline-block w-20 text-xs text-muted">
                  {FACET_SINGULAR[r.facet]}
                </span>
                <span className="text-ink">{r.value}</span>
                {r.flagged && <span className="ml-1.5 text-xs text-warn">flagged</span>}
              </td>
              <td className="py-2 pr-3 whitespace-nowrap">
                <span className="flex items-center gap-2">
                  <FrameworkDots bar={r} palette={palette} />
                  <span className="font-mono text-muted tabular-nums">
                    {r.frameworks}/{frameworks.length}
                  </span>
                </span>
              </td>
              <td className="py-2 pr-3">
                <ul className="space-y-1">
                  {r.per_framework.map((p) => (
                    <li
                      key={p.case_id}
                      className="flex items-center gap-2"
                      title={`${titles.get(p.case_id) ?? ""}: ${p.hosts.toLocaleString()} hosts, ${pct(p.share)} of its hosts`}
                    >
                      <span className="h-1.5 flex-1 rounded-r-[4px] bg-ground" aria-hidden>
                        <span
                          className="block h-1.5 rounded-r-[4px]"
                          style={{
                            width: `${Math.max(1, p.share * 100)}%`,
                            background: palette.get(p.case_id),
                          }}
                        />
                      </span>
                      <span className="w-12 text-right font-mono text-xs text-ink tabular-nums">
                        {pct(p.share)}
                      </span>
                    </li>
                  ))}
                </ul>
              </td>
              <td className="py-2 text-right font-mono text-ink tabular-nums">{lift(r.lift)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length > COMMON_ROWS && (
        <Button
          size="sm"
          variant="quiet"
          className="mt-2"
          aria-expanded={all}
          onClick={() => setAll((v) => !v)}
        >
          {all ? "Show fewer" : `Show all ${rows.length}`}
        </Button>
      )}
    </div>
  );
}

function FacetExplorer({
  dash,
  palette,
  single,
}: {
  dash: TrendDashboard;
  palette: Palette;
  single: boolean;
}) {
  const [facet, setFacet] = useState<TrendFacet>("org");
  const bars = dash.facets[facet] ?? [];
  const total = dash.frameworks.length;
  return (
    <ChartCard
      title="Where the hosts sit"
      note={
        single
          ? "Top values of this framework's counted hosts: share of its hosts and lift against the internet baseline."
          : "Top values of the counted hosts, ranked by how many frameworks show them, then by share."
      }
    >
      <div role="tablist" aria-label="Facet" className="flex flex-wrap gap-1">
        {TREND_FACETS.map((f) => (
          <button
            key={f}
            type="button"
            role="tab"
            aria-selected={facet === f}
            onClick={() => setFacet(f)}
            className={cn(
              "rounded-[3px] border px-2.5 py-1 text-[0.8125rem] transition-colors",
              facet === f
                ? "border-trace bg-trace-soft text-ink"
                : "border-seam text-muted hover:bg-raised hover:text-ink",
            )}
          >
            {FACET_LABEL[f]}
          </button>
        ))}
      </div>
      <div className="mt-4">
        <HBars
          label={FACET_LABEL[facet]}
          max={Math.max(1e-9, ...bars.map((b) => b.share))}
          rows={bars.map((b) => ({
            key: b.value,
            label: b.value,
            value: b.share,
            valueText: pct(b.share),
            flagged: b.flagged,
            extra: (
              <span className="flex items-center gap-2">
                {!single && (
                  <span className="flex items-center gap-1.5">
                    <FrameworkDots bar={b} palette={palette} />
                    <span className="font-mono tabular-nums">
                      {b.frameworks}/{total}
                    </span>
                  </span>
                )}
                <span
                  className="w-12 text-right font-mono tabular-nums"
                  title="Lift against the internet baseline"
                >
                  {lift(b.lift)}
                </span>
              </span>
            ),
            tooltip:
              `${b.value}: ${b.hosts.toLocaleString()} hosts (${pct(b.share)})` +
              (single ? "" : `, in ${b.frameworks} of ${total} frameworks`) +
              (b.lift !== null
                ? `, ${b.lift}× its share of the internet`
                : ", not in the baseline"),
          }))}
        />
      </div>
    </ChartCard>
  );
}

function HostTable({ rows, caption }: { rows: TrendHostRow[]; caption: string }) {
  if (!rows.length) return <Empty>No IP in this table.</Empty>;
  return (
    <div className="max-h-[28rem] overflow-auto">
      <table className="w-full min-w-[44rem] text-left text-[0.8125rem]">
        <caption className="sr-only">{caption}</caption>
        <thead className="sticky top-0 bg-panel text-xs text-muted">
          <tr className="border-b border-seam">
            {["IP", "Frameworks", "ASN", "Holder", "Country", "Network", "Prefix"].map((h) => (
              <th key={h} scope="col" className="px-2 py-1.5 font-normal">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.ip} className="border-b border-seam/60 align-top">
              <td className="px-2 py-1.5 font-mono">{r.ip}</td>
              <td className="px-2 py-1.5">{r.frameworks.map((f) => f.title).join(", ")}</td>
              <td className="px-2 py-1.5 font-mono">{r.asn ?? "—"}</td>
              <td className="max-w-64 truncate px-2 py-1.5" title={r.holder ?? r.asn_name ?? ""}>
                {r.holder ?? r.asn_name ?? "—"}
                {r.flagged && <span className="ml-1.5 text-xs text-warn">flagged</span>}
              </td>
              <td className="px-2 py-1.5 font-mono">{r.country ?? "—"}</td>
              <td className="px-2 py-1.5">
                {r.pending ? <span className="text-faint">pending</span> : (r.network_type ?? "—")}
              </td>
              <td className="px-2 py-1.5 font-mono">{r.prefix ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function History({ caseId, framework }: { caseId: string; framework: string | null }) {
  const [facet, setFacet] = useState<TrendFacet>("org");
  const history = useQuery({
    queryKey: ["trend-history", caseId, facet, framework],
    queryFn: () => trendsApi.history(caseId, facet, framework),
  });
  const labels = (history.data?.snapshots ?? []).map((s) => when(s.created_at));
  const source = framework ? history.data?.shares : history.data?.series;
  const series = Object.entries(source ?? {}).map(([name, values]) => ({
    name,
    values: framework ? values.map((v) => v * 100) : values,
  }));
  return (
    <ChartCard
      title="Across snapshots"
      note={
        framework
          ? "Share of this framework's counted hosts per top value, snapshot after snapshot."
          : "How many frameworks show each top value, snapshot after snapshot."
      }
      actions={
        <Select
          aria-label="Facet over time"
          value={facet}
          onChange={(e) => setFacet(e.target.value as TrendFacet)}
        >
          {TREND_FACETS.map((f) => (
            <option key={f} value={f}>
              {FACET_LABEL[f]}
            </option>
          ))}
        </Select>
      }
    >
      {history.isPending ? (
        <p className="text-sm text-muted">Loading…</p>
      ) : (
        <Lines
          labels={labels}
          series={series}
          label={`${FACET_LABEL[facet]} across snapshots`}
          format={framework ? (v) => `${Math.round(v)}%` : (v) => String(Math.round(v))}
          unit={framework ? undefined : "frameworks"}
        />
      )}
    </ChartCard>
  );
}

function RulesTable({ dash, palette }: { dash: TrendDashboard; palette: Palette }) {
  return (
    <div className="max-h-80 overflow-auto">
      <table className="w-full min-w-[40rem] text-left text-[0.8125rem]">
        <caption className="sr-only">Rules read by this snapshot</caption>
        <thead className="sticky top-0 bg-panel text-xs text-muted">
          <tr className="border-b border-seam">
            {["Framework", "Rule", "Hosts counted", "Result"].map((h) => (
              <th key={h} scope="col" className="px-2 py-1.5 font-normal">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {dash.heuristics.map((h) => (
            <tr key={h.id} className="border-b border-seam/60 align-top">
              <td className="px-2 py-1.5">
                <span className="flex items-center gap-1.5">
                  <Swatch color={palette.get(h.case_id) ?? seriesColor(-1)} />
                  {h.case_title}
                </span>
              </td>
              <td className="px-2 py-1.5">
                {h.name}
                <code className="block font-mono text-xs break-all text-faint">{h.query}</code>
              </td>
              <td className="px-2 py-1.5 font-mono tabular-nums">
                {h.total?.toLocaleString() ?? "—"}
              </td>
              <td className={cn("px-2 py-1.5", h.outcome === "error" && "text-danger")}>
                {OUTCOME_LABEL[h.outcome] ?? h.outcome}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function FrameworkFilter({
  frameworks,
  palette,
  value,
  onChange,
}: {
  frameworks: SnapshotFramework[];
  palette: Palette;
  value: string | null;
  onChange: (v: string | null) => void;
}) {
  const option = (active: boolean) =>
    cn(
      "flex items-center gap-1.5 rounded-[3px] border px-2.5 py-1 text-[0.8125rem] transition-colors",
      active
        ? "border-trace bg-trace-soft text-ink"
        : "border-seam text-muted hover:bg-raised hover:text-ink",
    );
  return (
    <div role="radiogroup" aria-label="Show" className="flex flex-wrap gap-1.5">
      <button
        type="button"
        role="radio"
        aria-checked={value === null}
        className={option(value === null)}
        onClick={() => onChange(null)}
      >
        All frameworks
      </button>
      {frameworks.map((f) => (
        <button
          key={f.case_id}
          type="button"
          role="radio"
          aria-checked={value === f.case_id}
          className={option(value === f.case_id)}
          onClick={() => onChange(f.case_id)}
        >
          <Swatch color={palette.get(f.case_id) ?? seriesColor(-1)} />
          <span className="max-w-48 truncate">{f.title}</span>
        </button>
      ))}
    </div>
  );
}

function Dashboard({
  caseId,
  snapshot,
  dash,
  framework,
}: {
  caseId: string;
  snapshot: TrendSnapshotInfo;
  dash: TrendDashboard;
  framework: string | null;
}) {
  const [showAll, setShowAll] = useState(false);
  const hosts = useQuery({
    queryKey: ["trend-hosts", caseId, snapshot.id, framework],
    queryFn: () => trendsApi.hosts(caseId, snapshot.id, framework),
    enabled: showAll,
  });
  const palette = useMemo(() => paletteOf(dash.frameworks), [dash.frameworks]);
  const single = framework !== null;
  const k = dash.kpis;
  const listedNote =
    "IPs listed by rules with at most 100 hosts (one-page searches) or already in the framework case.";

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
        <Kpi label="Frameworks" value={k.frameworks} />
        <Kpi label="Rules read" value={k.heuristics} />
        <Kpi label="Hosts counted" value={k.counted_hosts} hint="Shodan totals" />
        <Kpi
          label="Values in common"
          value={single ? "—" : k.common_values}
          muted={single}
          hint={single ? "All frameworks only" : "Top values of 2+ frameworks"}
        />
        <Kpi label="IPs listed" value={k.unique_ips} hint="With metadata" />
        <Kpi
          label="IPs shared"
          value={single ? "—" : k.shared_ips}
          muted={single}
          hint={single ? "All frameworks only" : "In 2+ frameworks"}
        />
      </div>

      {!single && (
        <ChartCard
          title="What these frameworks have in common"
          note="Hosters, ASNs, countries, ports and certificate issuers in the top values of two or more frameworks. Each bar is that value's share of one framework's counted hosts."
        >
          <CommonTable rows={dash.common} frameworks={dash.frameworks} palette={palette} />
        </ChartCard>
      )}

      <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
        <FacetExplorer dash={dash} palette={palette} single={single} />
        <ChartCard
          title="Network type of listed IPs"
          note="ip-db.com classification, per framework."
        >
          <StackedBars
            rows={dash.network_types.map((r) => ({
              key: r.case_id,
              label: r.title,
              counts: r.counts,
              color: palette.get(r.case_id),
            }))}
            categories={NETWORK_TYPES}
            label="Network type per framework"
          />
        </ChartCard>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <ChartCard title="ASNs of listed IPs" note="RIPEstat origin ASN and holder.">
          <HBars
            label="ASNs of listed IPs"
            rows={dash.ip_asns.map((b) => ({
              key: b.value,
              label: b.value,
              sublabel: b.label,
              value: b.hosts,
              valueText: `${b.hosts} IP${b.hosts > 1 ? "s" : ""}`,
              extra: single ? undefined : `${b.frameworks}/${dash.frameworks.length}`,
              tooltip: `${b.value}: ${b.hosts} IPs, ${b.frameworks} frameworks`,
            }))}
          />
        </ChartCard>
        <ChartCard title="Countries of listed IPs" note="ip-db.com country.">
          <HBars
            label="Countries of listed IPs"
            rows={dash.ip_countries.map((b) => ({
              key: b.value,
              label: b.value,
              value: b.hosts,
              valueText: `${b.hosts} IP${b.hosts > 1 ? "s" : ""}`,
              extra: single ? undefined : `${b.frameworks}/${dash.frameworks.length}`,
              tooltip: `${b.value}: ${b.hosts} IPs, ${b.frameworks} frameworks`,
            }))}
          />
        </ChartCard>
      </div>

      {!single && (
        <ChartCard title="IPs shared by two or more frameworks" note={listedNote}>
          <HostTable rows={dash.shared_ips} caption="IPs shared across frameworks" />
        </ChartCard>
      )}

      <ChartCard
        title="Listed IPs"
        note={listedNote}
        actions={
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() => setShowAll((v) => !v)}
              aria-expanded={showAll}
            >
              {showAll ? "Hide the table" : `Show the ${k.unique_ips} IPs`}
            </Button>
            <a
              className="inline-flex h-7 items-center gap-1.5 rounded-[3px] border border-seam-strong px-2 text-[0.8125rem] text-ink hover:bg-raised"
              href={trendsApi.csvUrl(caseId, snapshot.id, framework)}
              download
            >
              <Download size={13} aria-hidden /> CSV
            </a>
          </div>
        }
      >
        {showAll ? (
          hosts.isPending ? (
            <p className="text-sm text-muted">Loading…</p>
          ) : hosts.isError ? (
            <p role="alert" className="text-sm text-danger">
              {hosts.error.message}
            </p>
          ) : (
            <HostTable rows={hosts.data?.items ?? []} caption="IPs listed by this snapshot" />
          )
        ) : (
          <p className="text-sm text-muted">
            {k.unique_ips
              ? `${k.unique_ips} IP${k.unique_ips > 1 ? "s" : ""} with their ASN, holder, country and network type.`
              : "No IP listed: every rule matched more than 100 hosts, or none."}
          </p>
        )}
      </ChartCard>

      <History caseId={caseId} framework={framework} />

      <ChartCard
        title="Rules read"
        note="One line per Shodan query of the frameworks' validated rules."
      >
        <RulesTable dash={dash} palette={palette} />
      </ChartCard>
    </div>
  );
}

// --- snapshot ---------------------------------------------------------------------------------

function SnapshotView({ caseId, id, isAdmin }: { caseId: string; id: string; isAdmin: boolean }) {
  const queryClient = useQueryClient();
  const [framework, setFramework] = useState<string | null>(null);
  const snapshot = useQuery({
    queryKey: ["trend-snapshot", caseId, id, framework],
    queryFn: () => trendsApi.get(caseId, id, framework),
    placeholderData: (previous) => previous,
    refetchInterval: (q) =>
      q.state.data && ["queued", "running"].includes(q.state.data.status) ? 3000 : false,
  });
  const [confirmDelete, setConfirmDelete] = useState(false);
  const remove = useMutation({
    mutationFn: () => trendsApi.remove(caseId, id),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["trend-snapshots", caseId] }),
  });
  const status = snapshot.data?.status;
  useEffect(() => {
    if (status === "completed" || status === "failed") {
      void queryClient.invalidateQueries({ queryKey: ["trend-snapshots", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["trend-history", caseId] });
    }
  }, [status, caseId, queryClient]);

  if (snapshot.isPending)
    return (
      <p className="text-sm text-muted" aria-busy="true">
        Loading snapshot…
      </p>
    );
  if (snapshot.isError)
    return (
      <p role="alert" className="text-sm text-danger">
        {snapshot.error.message}
      </p>
    );
  const s = snapshot.data;
  const p = s.progress;
  const dash = s.dashboard;
  const running = s.status === "queued" || s.status === "running";
  const done = p.heuristics ? (p.heuristics_done ?? 0) / p.heuristics : 0;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        {dash && dash.frameworks.length > 1 ? (
          <FrameworkFilter
            frameworks={dash.frameworks}
            palette={paletteOf(dash.frameworks)}
            value={framework}
            onChange={setFramework}
          />
        ) : null}
        {isAdmin && !running && (
          <span className="ml-auto flex items-center gap-1">
            {confirmDelete ? (
              <>
                <span className="text-sm text-muted">Delete this snapshot?</span>
                <Button
                  size="sm"
                  variant="danger"
                  disabled={remove.isPending}
                  onClick={() => remove.mutate()}
                >
                  Delete
                </Button>
                <Button size="sm" variant="quiet" onClick={() => setConfirmDelete(false)}>
                  Keep
                </Button>
              </>
            ) : (
              <Button
                size="sm"
                variant="quiet"
                aria-label="Delete this snapshot"
                onClick={() => setConfirmDelete(true)}
              >
                <Trash2 size={13} aria-hidden />
              </Button>
            )}
          </span>
        )}
      </div>
      {remove.isError && (
        <p role="alert" className="text-sm text-danger">
          {remove.error.message}
        </p>
      )}
      {running ? (
        <section className="border border-seam bg-panel p-4" aria-busy="true">
          <p className="text-sm text-ink" role="status">
            {p.message ?? "Queued"}
          </p>
          <div className="mt-2 h-1.5 w-full rounded-[4px] bg-ground" aria-hidden>
            <div
              className="h-1.5 rounded-[4px] bg-trace transition-[width]"
              style={{ width: `${Math.max(4, done * 100)}%` }}
            />
          </div>
          <p className="mt-2 text-xs text-muted">The figures appear when the snapshot completes.</p>
        </section>
      ) : s.status === "failed" ? (
        <p role="alert" className="border border-danger/40 bg-panel p-4 text-sm text-danger">
          {p.message ?? "The snapshot failed."} What it gathered before failing is shown below when
          there is any.
        </p>
      ) : null}
      {!running && (
        <p className="text-xs text-muted">
          Indicative signals from Shodan counts and passive IP metadata: where these frameworks'
          hosts sit, not a verdict. Taken {when(s.created_at)} · TLP:{s.tlp} · {s.credits_used}{" "}
          Shodan credit{s.credits_used === 1 ? "" : "s"} · {s.ipdb_requests} ip-db.com lookup
          {s.ipdb_requests === 1 ? "" : "s"}
          {(p.metadata_pending ?? 0) > 0 &&
            ` · ${p.metadata_pending} IP(s) still without ip-db.com data (the next snapshot fills them)`}
          .
        </p>
      )}
      {dash && dash.heuristics.length > 0 && (
        <Dashboard caseId={caseId} snapshot={s} dash={dash} framework={framework} />
      )}
    </div>
  );
}

// --- panel ------------------------------------------------------------------------------------

export function TrendsPanel({ caseId, caseTlp }: { caseId: string; caseTlp: Tlp }) {
  const session = useQuery({ queryKey: ["session"], queryFn: api.session, retry: false });
  const isAdmin = session.data?.role === "admin";
  const frameworks = useQuery({
    queryKey: ["trend-frameworks", caseId],
    queryFn: () => trendsApi.frameworks(caseId),
  });
  const snapshots = useQuery({
    queryKey: ["trend-snapshots", caseId],
    queryFn: () => trendsApi.list(caseId),
    refetchInterval: (q) =>
      q.state.data?.items.some((s) => s.status === "queued" || s.status === "running")
        ? 3000
        : false,
  });
  const [editing, setEditing] = useState(false);
  const [starting, setStarting] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);

  if (frameworks.isPending || snapshots.isPending) {
    return (
      <p className="p-4 text-sm text-muted" aria-busy="true">
        Loading trends…
      </p>
    );
  }
  if (frameworks.isError || snapshots.isError) {
    return (
      <p role="alert" className="p-4 text-sm text-danger">
        {(frameworks.error ?? snapshots.error)?.message}
      </p>
    );
  }
  const items = frameworks.data.items;
  const chosen = items.filter((i) => i.selected);
  const list = snapshots.data.items;
  const current =
    selected && list.some((s) => s.id === selected) ? selected : (list[0]?.id ?? null);
  const busy = list.some((s) => s.status === "queued" || s.status === "running");
  const showEditor = editing || chosen.length === 0;

  return (
    <div className="md:min-h-0 md:flex-1 md:overflow-y-auto">
      <div className="mx-auto max-w-[96rem] space-y-4 p-4">
        {showEditor ? (
          <FrameworkEditor
            key={chosen.map((c) => c.case_id).join()}
            caseId={caseId}
            caseTlp={caseTlp}
            items={items}
            canCancel={chosen.length > 0}
            onDone={() => setEditing(false)}
          />
        ) : (
          <FrameworkSummary items={items} onEdit={() => setEditing(true)} />
        )}

        {chosen.length > 0 && !showEditor && (
          <>
            {list.length > 0 && (
              <div className="flex flex-wrap items-center gap-2">
                <label className="flex items-center gap-2 text-sm text-muted">
                  Snapshot
                  <Select
                    aria-label="Snapshot"
                    value={current ?? ""}
                    onChange={(e) => setSelected(e.target.value)}
                  >
                    {list.map((s) => (
                      <option key={s.id} value={s.id}>
                        {when(s.created_at)}
                        {s.status === "completed" ? "" : ` (${s.status})`}
                      </option>
                    ))}
                  </Select>
                </label>
                <Button
                  size="sm"
                  variant="quiet"
                  aria-label="Refresh snapshots"
                  onClick={() => void snapshots.refetch()}
                >
                  <RefreshCw size={13} aria-hidden />
                </Button>
                {!starting && (
                  <Button
                    size="sm"
                    variant="outline"
                    className="ml-auto"
                    disabled={busy}
                    title={busy ? "A snapshot is already running" : undefined}
                    onClick={() => setStarting(true)}
                  >
                    <Play size={13} aria-hidden /> New snapshot
                  </Button>
                )}
              </div>
            )}
            {(starting || list.length === 0) && (
              <NewSnapshot
                caseId={caseId}
                onCancel={list.length ? () => setStarting(false) : undefined}
                onStarted={(id) => {
                  setStarting(false);
                  setSelected(id);
                }}
              />
            )}
            {current && (
              <SnapshotView key={current} caseId={caseId} id={current} isAdmin={isAdmin} />
            )}
          </>
        )}
      </div>
    </div>
  );
}
