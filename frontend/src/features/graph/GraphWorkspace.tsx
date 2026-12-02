import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { Core } from "cytoscape";
import {
  Bot,
  Download,
  FileJson,
  FileSpreadsheet,
  FileText,
  ListChecks,
  Maximize,
  Maximize2,
  Minimize2,
  PanelLeft,
  PanelRight,
  Pin,
  PinOff,
  ScanSearch,
  Shuffle,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  assessmentApi,
  exportApi,
  graphApi,
  streamRun,
  type Assessment,
  type ClusterInfo,
  type GraphEntity,
  type ReportExport,
  type RunInfo,
  type TransformInfo,
} from "../../api/client";
import { Button } from "../../components/ui/button";
import { entityMeta, typeColor } from "../../lib/entities";
import { cn, cssVar } from "../../lib/utils";
import { Select } from "../cases/fields";
import { AgentPanel } from "./AgentPanel";
import { AssessmentCard } from "./AssessmentCard";
import { ClustersPanel } from "./ClustersPanel";
import { HuntVerdict } from "./HuntVerdict";
import { ContextMenu } from "./ContextMenu";
import { download, graphToSvg } from "./exportSvg";
import {
  GraphCanvas,
  type EdgeHover,
  type LayoutName,
  type Strength,
  type TimeWindow,
} from "./GraphCanvas";
import { Inspector } from "./Inspector";
import { PlaybookPanel } from "./PlaybookPanel";
import { QueryPanel } from "./QueryPanel";
import { ReportPreview } from "./ReportPreview";
import { RunsPanel, type FeedItem } from "./RunsPanel";
import { useFullWindow, type Side } from "./useFullWindow";
import { useRunsWide } from "./useRunsWide";

const FEED_LIMIT = 200;

/** `canPivot` is false in a framework case (T1.37): the server refuses its transforms, playbooks
 * and agent runs, so their controls are not offered. Queries stay. */
export function GraphWorkspace({
  caseId,
  canPivot = true,
}: {
  caseId: string;
  canPivot?: boolean;
}) {
  const queryClient = useQueryClient();
  const graph = useQuery({ queryKey: ["graph", caseId], queryFn: () => graphApi.graph(caseId) });
  const [selected, setSelected] = useState<string | null>(null);
  const [menu, setMenu] = useState<{ id: string; x: number; y: number } | null>(null);
  const [hover, setHover] = useState<EdgeHover>(null);
  const [hiddenTypes, setHiddenTypes] = useState<Set<string>>(new Set());
  const [hiddenSources, setHiddenSources] = useState<Set<string>>(new Set());
  const [hideNoise, setHideNoise] = useState(false);
  // Public CA names are ignored by default; the analyst can show them (decision 2026-11-05).
  const [showHidden, setShowHidden] = useState(false);
  const [minStrength, setMinStrength] = useState<Strength>("low");
  const [window_, setWindow] = useState<TimeWindow>({ from: "", to: "" });
  const [emphasis, setEmphasis] = useState<string[]>([]);
  const [pivotInputs, setPivotInputs] = useState<string[]>([]);
  // Ring every indicator a pivot started from (on by default; one toggle in Filters).
  const [markPivots, setMarkPivots] = useState(true);
  const pivots = useQuery({ queryKey: ["pivots", caseId], queryFn: () => graphApi.pivots(caseId) });
  const [panel, setPanel] = useState<"query" | "agent" | "playbook" | null>(null);
  // Below the `xl` breakpoint the inspector and run feed do not fit beside the graph: they open
  // as a drawer over it, from the toolbar's Runs button or when a run starts.
  const [narrowRight, setNarrowRight] = useState(false);
  const [path, setPath] = useState<string[]>([]);
  const [layout, setLayout] = useState<{ name: LayoutName; nonce: number }>({
    name: "fcose",
    nonce: 0,
  });
  const [feed, setFeed] = useState<FeedItem[]>([]);
  const fw = useFullWindow();
  // Same query as the runs panel (shared cache): the agent run the inspector can steer.
  const runs = useQuery({ queryKey: ["runs", caseId], queryFn: () => graphApi.runs(caseId) });
  // Live follow covers agent and playbook runs; steering controls (budget/hint) are agentic-only.
  const agentRun = (runs.data ?? []).find(
    (r) =>
      (r.mode === "agentic" || r.mode === "playbook") &&
      ["queued", "running", "paused"].includes(r.status),
  );
  const steerRun = (runs.data ?? []).find(
    (r) => r.mode === "agentic" && ["queued", "running", "paused"].includes(r.status),
  );
  const assessRun = (runs.data ?? []).find(
    (r) => r.mode === "assessment" && ["queued", "running"].includes(r.status),
  );
  const assessments = useQuery({
    queryKey: ["assessments", caseId],
    queryFn: () => assessmentApi.list(caseId),
  });
  // Newest first from the API: the first one seen per key is the latest.
  const latestByKey = useMemo(() => {
    const map = new Map<string, Assessment>();
    for (const a of assessments.data ?? []) {
      if (a.cluster_key && !map.has(a.cluster_key)) map.set(a.cluster_key, a);
    }
    return map;
  }, [assessments.data]);
  const [openCluster, setOpenCluster] = useState<string | null>(null);
  const following = useRef(new Set<string>());
  const [active, setActive] = useState(0);
  const runsView = useRunsWide();
  const cyRef = useRef<Core | null>(null);
  const closers = useRef<Set<() => void>>(new Set());

  useEffect(() => {
    const open = closers.current;
    return () => open.forEach((close) => close());
  }, []);

  const data = graph.data;
  const hiddenCount = useMemo(
    () => (data ? data.entities.filter((e) => e.hidden === true).length : 0),
    [data],
  );
  const byId = useMemo(() => new Map((data?.entities ?? []).map((e) => [e.id, e])), [data]);
  // Entity id -> pivots that ran on it and returned (skipped ones started nothing).
  const pivotCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const p of pivots.data ?? []) {
      if (p.outcome === "result") map.set(p.entity_id, (map.get(p.entity_id) ?? 0) + 1);
    }
    return map;
  }, [pivots.data]);
  const noMarks = useMemo(() => new Map<string, number>(), []);
  const counts = useMemo(() => {
    const map = new Map<string, number>();
    for (const e of data?.entities ?? []) map.set(e.type, (map.get(e.type) ?? 0) + 1);
    return [...map.entries()].sort((a, b) => b[1] - a[1]);
  }, [data]);
  const sources = useMemo(
    () =>
      [...new Set((data?.relationships ?? []).flatMap((r) => r.provenance.sources ?? []))].sort(),
    [data],
  );

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: ["graph", caseId] });
    void queryClient.invalidateQueries({ queryKey: ["entities", caseId] });
    void queryClient.invalidateQueries({ queryKey: ["provenance", caseId] });
    void queryClient.invalidateQueries({ queryKey: ["entity-transforms", caseId] });
    void queryClient.invalidateQueries({ queryKey: ["assessments", caseId] });
    void queryClient.invalidateQueries({ queryKey: ["pivots", caseId] });
    // The run list too: its statuses drive the Stop buttons, the agent controls and the
    // assessment card. Polling stops with the last live run, so the end of a run must refetch
    // it, or the panel keeps "running" and a Stop button (HR-17 review 2026-11-28).
    void queryClient.invalidateQueries({ queryKey: ["runs", caseId] });
  }, [queryClient, caseId]);

  // Follow any run (pivot or query) live: feed + graph refresh on results.
  // `after`: when a paused agent run is resumed, keep following it from its last event.
  const followRun = (run: RunInfo, after = 0) => {
    following.current.add(run.id);
    setMenu(null);
    setActive((n) => n + 1);
    let closer: (() => void) | null = null;
    closer = streamRun(
      run.id,
      (event) => {
        setFeed((items) =>
          [{ ...event, runId: run.id, receivedAt: Date.now() }, ...items].slice(0, FEED_LIMIT),
        );
        if (event.event_type === "pivot_result") refresh();
      },
      () => {
        following.current.delete(run.id);
        setActive((n) => Math.max(0, n - 1));
        if (closer) closers.current.delete(closer);
        refresh();
      },
      after,
    );
    closers.current.add(closer);
  };

  // Opening (or reloading) the case while an agent runs: follow it live from the start.
  const live = agentRun && agentRun.status !== "paused" ? agentRun : null;
  useEffect(() => {
    if (live && !following.current.has(live.id)) followRun(live);
    // followRun is recreated every render; the run id and status are what matter here.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live?.id, live?.status]);

  const start = useMutation({
    mutationFn: ({ entity, transform }: { entity: GraphEntity; transform: TransformInfo }) =>
      graphApi.startRun(caseId, entity.id, transform.id, transform.credits),
    onSuccess: (run) => followRun(run),
  });

  const assess = useMutation({
    mutationFn: (body: { cluster_keys?: string[]; force?: boolean }) =>
      assessmentApi.start(caseId, body),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["runs", caseId] });
      followRun(res.run);
    },
  });

  // Report templates (HR-15): the full assessment by default; any other `infra_*` template the
  // analyst added under templates/reports/ shows up in the picker.
  const [reportTemplate, setReportTemplate] = useState("infra_assessment");
  const reportTemplates = useQuery({
    queryKey: ["report-templates"],
    queryFn: assessmentApi.templates,
    staleTime: 5 * 60_000,
  });
  // The report opens in a preview (read, copy, download) instead of downloading blind.
  const [reportPreview, setReportPreview] = useState<ReportExport | null>(null);
  const closeReport = useCallback(() => setReportPreview(null), []);
  const report = useMutation({
    mutationFn: () => assessmentApi.exportReport(caseId, reportTemplate),
    onSuccess: setReportPreview,
  });

  // Case exports (T2.08): STIX 2.1 bundle (validated server-side with the official OASIS
  // validator) or CSV. Live OpenCTI import validation is HR-23 (docs/HUMAN_REVIEW.md).
  const stixExport = useMutation({
    mutationFn: () => exportApi.download(caseId, "stix"),
    onSuccess: (res) => download(res.filename, res.blob),
  });
  const csvExport = useMutation({
    mutationFn: () => exportApi.download(caseId, "csv"),
    onSuccess: (res) => download(res.filename, res.blob),
  });

  const toggleCluster = (cluster: ClusterInfo | null) => {
    setOpenCluster(cluster?.id ?? null);
    setEmphasis(cluster ? [...cluster.members, ...cluster.links] : []);
    assess.reset();
  };

  const run = (t: TransformInfo) => {
    const entity = selected ? byId.get(selected) : undefined;
    if (entity) start.mutate({ entity, transform: t });
  };

  const toggle = (set: Set<string>, value: string, update: (s: Set<string>) => void) => {
    const next = new Set(set);
    if (next.has(value)) next.delete(value);
    else next.add(value);
    update(next);
  };

  const exportPng = async () => {
    const cy = cyRef.current;
    if (!cy) return;
    const blob = await cy.png({ output: "blob-promise", full: true, scale: 2, bg: "#ffffff" });
    download(`tia-graph-${caseId.slice(0, 8)}.png`, blob);
  };
  const exportSvg = () => {
    const cy = cyRef.current;
    if (cy)
      download(
        `tia-graph-${caseId.slice(0, 8)}.svg`,
        new Blob([graphToSvg(cy)], { type: "image/svg+xml" }),
      );
  };

  const hoveredEdge = hover ? data?.relationships.find((r) => r.id === hover.id) : undefined;
  const selectedEntity = selected ? byId.get(selected) : undefined;
  const menuEntity = menu ? byId.get(menu.id) : undefined;
  const clusterInfo = openCluster
    ? (data?.clusters ?? []).find((c) => c.id === openCluster)
    : undefined;

  return (
    <div
      className={cn(
        "relative flex min-h-0 overflow-hidden bg-ground",
        fw.full ? "fixed inset-0 z-30" : "h-full",
      )}
      aria-label={fw.full ? "Graph, full window" : undefined}
    >
      {fw.full && !fw.docked("left") && (
        <EdgeZone side="left" onReveal={() => fw.show("left", true)} />
      )}
      {fw.full && !fw.docked("right") && (
        <EdgeZone side="right" onReveal={() => fw.show("right", true)} />
      )}
      {/* Palette + filters */}
      <aside
        className={cn(
          "flex min-h-0 w-52 shrink-0 flex-col overflow-y-auto border-r border-seam bg-panel",
          sidePanelClass(fw.full, fw.docked("left"), fw.visible("left"), "left"),
        )}
        aria-label="Graph filters"
        inert={!fw.visible("left")}
        onMouseLeave={() => fw.show("left", false)}
        onFocus={() => fw.show("left", true)}
      >
        {fw.full && (
          <PinBar
            side="left"
            label="Filters and clusters"
            pinned={fw.pins.left}
            onPin={() => fw.togglePin("left")}
          />
        )}
        <h3 className="px-3 pt-3 pb-1 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
          Entities {data && <span className="font-mono font-normal">{data.entities.length}</span>}
        </h3>
        <ul className="px-1.5">
          {counts.map(([type, n]) => {
            const meta = entityMeta(type);
            const hidden = hiddenTypes.has(type);
            return (
              <li key={type}>
                <button
                  type="button"
                  aria-pressed={!hidden}
                  onClick={() => toggle(hiddenTypes, type, setHiddenTypes)}
                  title={hidden ? `Show ${meta.label}` : `Hide ${meta.label}`}
                  className={cn(
                    "flex w-full items-center gap-2 rounded-[2px] px-1.5 py-1 text-xs hover:bg-raised",
                    hidden && "opacity-40",
                  )}
                  style={cssVar("--c", typeColor(type))}
                >
                  <meta.icon size={13} aria-hidden className="shrink-0 text-(--c)" />
                  <span className="w-8 font-mono text-[0.6875rem] text-(--c)">{meta.code}</span>
                  <span className="min-w-0 flex-1 truncate text-left">{meta.label}</span>
                  <span className="font-mono text-[0.6875rem] text-muted">{n}</span>
                </button>
              </li>
            );
          })}
        </ul>
        <h3 className="px-3 pt-4 pb-1 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
          Filters
        </h3>
        <label className="flex items-center gap-2 px-3 py-1 text-xs">
          <input
            type="checkbox"
            checked={hideNoise}
            onChange={(e) => setHideNoise(e.target.checked)}
            className="accent-(--trace)"
          />
          Hide noise-tagged nodes
        </label>
        <label
          className="flex items-center gap-2 px-3 py-1 text-xs"
          title="Ring every indicator a pivot started from. Hover a step in Runs to see its input (yellow ring) and what it found."
        >
          <input
            type="checkbox"
            checked={markPivots}
            onChange={(e) => setMarkPivots(e.target.checked)}
            className="accent-(--trace)"
          />
          <span
            aria-hidden
            className="inline-block size-3 shrink-0 rounded-full border-[1.5px] border-ink"
          />
          Mark pivot sources{pivotCounts.size > 0 ? ` (${pivotCounts.size})` : ""}
        </label>
        <label
          className="flex items-center gap-2 px-3 py-1 text-xs"
          title="Certificate names of public certificate authorities (CCADB). Hidden by default: they link unrelated servers."
        >
          <input
            type="checkbox"
            checked={showHidden}
            onChange={(e) => setShowHidden(e.target.checked)}
            className="accent-(--trace)"
          />
          Show public CA issuers{hiddenCount > 0 ? ` (${hiddenCount})` : ""}
        </label>
        <label className="flex items-center gap-2 px-3 pt-2 text-xs" htmlFor="min-strength">
          Links at least
        </label>
        <div className="px-3 py-1">
          <Select
            id="min-strength"
            value={minStrength}
            onChange={(e) => setMinStrength(e.target.value as Strength)}
            className="h-7 w-full text-xs"
          >
            <option value="low">weak (all)</option>
            <option value="medium">medium</option>
            <option value="high">strong only</option>
          </Select>
        </div>
        <p className="px-3 pt-2 text-[0.6875rem] text-muted">Links seen between</p>
        <div className="grid grid-cols-2 gap-1 px-3 py-1">
          <label className="sr-only" htmlFor="window-from">
            From
          </label>
          <input
            id="window-from"
            type="date"
            value={window_.from}
            onChange={(e) => setWindow({ ...window_, from: e.target.value })}
            className="h-7 min-w-0 rounded-[3px] border border-seam-strong bg-ground px-1 font-mono text-[0.6875rem]"
          />
          <label className="sr-only" htmlFor="window-to">
            To
          </label>
          <input
            id="window-to"
            type="date"
            value={window_.to}
            onChange={(e) => setWindow({ ...window_, to: e.target.value })}
            className="h-7 min-w-0 rounded-[3px] border border-seam-strong bg-ground px-1 font-mono text-[0.6875rem]"
          />
        </div>
        {sources.length > 0 && (
          <p className="px-3 pt-2 text-[0.6875rem] text-muted">Edges by source</p>
        )}
        {sources.map((s) => (
          <label key={s} className="flex items-center gap-2 px-3 py-0.5 font-mono text-xs">
            <input
              type="checkbox"
              checked={!hiddenSources.has(s)}
              onChange={() => toggle(hiddenSources, s, setHiddenSources)}
              className="accent-(--trace)"
            />
            {s}
          </label>
        ))}
        {data && (
          <ClustersPanel
            clusters={data.clusters ?? []}
            outcome={data.verdict?.kind}
            assessments={latestByKey}
            open={openCluster}
            onToggle={toggleCluster}
            onAssessAll={() => assess.mutate({})}
            canAssessAll={!assessRun && !assess.isPending}
          />
        )}
        {assess.isError && !clusterInfo && (
          <p role="alert" className="px-3 pt-1 text-[0.6875rem] leading-snug text-danger">
            {assess.error.message}
          </p>
        )}
      </aside>

      {/* Canvas */}
      <div className="relative flex min-h-0 min-w-0 flex-1 flex-col">
        <div className="flex flex-wrap items-center gap-2 border-b border-seam bg-panel px-3 py-1.5">
          <label className="sr-only" htmlFor="layout">
            Layout
          </label>
          <Select
            id="layout"
            value={layout.name}
            onChange={(e) =>
              setLayout({ name: e.target.value as LayoutName, nonce: layout.nonce + 1 })
            }
            className="h-7 text-xs"
          >
            <option value="fcose">Force (fcose)</option>
            <option value="concentric">Concentric</option>
            <option value="breadthfirst">Hierarchy</option>
            <option value="grid">Grid</option>
          </Select>
          <Button
            size="sm"
            variant="quiet"
            onClick={() => setLayout({ ...layout, nonce: layout.nonce + 1 })}
            title="Re-run layout"
          >
            <Shuffle size={13} aria-hidden /> Layout
          </Button>
          <Button
            size="sm"
            variant="quiet"
            onClick={() => cyRef.current?.fit(undefined, 40)}
            title="Fit to screen (F)"
          >
            <Maximize size={13} aria-hidden /> Fit
          </Button>
          <Button
            size="sm"
            variant={fw.full ? "outline" : "quiet"}
            aria-pressed={fw.full}
            onClick={() => fw.setFull((f) => !f)}
            title={fw.full ? "Leave full window (Esc)" : "Full window (Shift+F)"}
          >
            {fw.full ? <Minimize2 size={13} aria-hidden /> : <Maximize2 size={13} aria-hidden />}
            {fw.full ? "Exit full window" : "Full window"}
          </Button>
          {fw.full && (
            <>
              <Button
                size="sm"
                variant={fw.pins.left ? "outline" : "quiet"}
                aria-pressed={fw.pins.left}
                onClick={() => fw.togglePin("left")}
                title="Pin the filters and clusters panel (or move the cursor to the left edge)"
              >
                <PanelLeft size={13} aria-hidden />
                <span className="sr-only">Pin the filters panel</span>
              </Button>
              <Button
                size="sm"
                variant={fw.pins.right ? "outline" : "quiet"}
                aria-pressed={fw.pins.right}
                onClick={() => fw.togglePin("right")}
                title="Pin the inspector and runs panel (or move the cursor to the right edge)"
              >
                <PanelRight size={13} aria-hidden />
                <span className="sr-only">Pin the inspector panel</span>
              </Button>
            </>
          )}
          {!fw.full && (
            <Button
              size="sm"
              variant={narrowRight ? "outline" : "quiet"}
              aria-pressed={narrowRight}
              onClick={() => setNarrowRight((v) => !v)}
              className="xl:hidden"
              title="Show the inspector and the run feed (beside the graph on a wider window)"
            >
              <PanelRight size={13} aria-hidden /> Runs
            </Button>
          )}
          <span className="mx-1 h-5 w-px bg-seam" aria-hidden />
          {canPivot && (
            <>
              <Button
                size="sm"
                variant={panel === "agent" ? "outline" : "quiet"}
                aria-expanded={panel === "agent"}
                onClick={() => setPanel((p) => (p === "agent" ? null : "agent"))}
                title="Run the agent: free enrichment, then planned waves within your budgets"
              >
                <Bot size={13} aria-hidden /> Agent
              </Button>
              <Button
                size="sm"
                variant={panel === "playbook" ? "outline" : "quiet"}
                aria-expanded={panel === "playbook"}
                onClick={() => setPanel((p) => (p === "playbook" ? null : "playbook"))}
                title="Run a deterministic playbook (ordered catalog transforms, no LLM, within your budget)"
              >
                <ListChecks size={13} aria-hidden /> Playbook
              </Button>
            </>
          )}
          <Button
            size="sm"
            variant={panel === "query" ? "outline" : "quiet"}
            aria-expanded={panel === "query"}
            onClick={() => setPanel((p) => (p === "query" ? null : "query"))}
            title="Write a Shodan query from typed clauses (count free, search 1 credit)"
          >
            <ScanSearch size={13} aria-hidden /> Shodan query
          </Button>
          <span className="ml-auto flex items-center gap-1">
            {(reportTemplates.data?.length ?? 0) > 1 && (
              <Select
                aria-label="Report template"
                title="Report template (templates/reports/)"
                value={reportTemplate}
                onChange={(e) => setReportTemplate(e.target.value)}
                className="h-7 font-mono text-xs"
              >
                {reportTemplates.data?.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.id.replace(/^infra_/, "").replace(/_/g, " ")}
                  </option>
                ))}
              </Select>
            )}
            <Button
              size="sm"
              variant="quiet"
              disabled={report.isPending}
              onClick={() => report.mutate()}
              title="Open the report (Markdown, TLP-marked, indicators defanged): read, copy or download it"
            >
              <FileText size={13} aria-hidden /> Report
            </Button>
            <Button
              size="sm"
              variant="quiet"
              disabled={stixExport.isPending}
              onClick={() => stixExport.mutate()}
              title="Export the case graph as a STIX 2.1 bundle (validated with the official OASIS validator; TLP-marked). Not yet tested with an OpenCTI import."
            >
              <FileJson size={13} aria-hidden /> STIX
            </Button>
            <Button
              size="sm"
              variant="quiet"
              disabled={csvExport.isPending}
              onClick={() => csvExport.mutate()}
              title="Export the case graph as CSV (all entity types, including the ones STIX 2.1 cannot represent)"
            >
              <FileSpreadsheet size={13} aria-hidden /> CSV
            </Button>
            <Button size="sm" variant="quiet" onClick={() => void exportPng()} title="Export PNG">
              <Download size={13} aria-hidden /> PNG
            </Button>
            <Button size="sm" variant="quiet" onClick={exportSvg} title="Export SVG">
              <Download size={13} aria-hidden /> SVG
            </Button>
          </span>
        </div>
        {data?.verdict && <HuntVerdict verdict={data.verdict} />}
        {panel === "query" && (
          <QueryPanel
            caseId={caseId}
            selected={selectedEntity ?? null}
            onRun={(run) => {
              setNarrowRight(true);
              followRun(run);
            }}
            onClose={() => setPanel(null)}
          />
        )}
        {canPivot && panel === "agent" && (
          <AgentPanel
            caseId={caseId}
            onRun={(run) => {
              setPanel(null);
              setNarrowRight(true);
              followRun(run);
            }}
            onClose={() => setPanel(null)}
          />
        )}
        {canPivot && panel === "playbook" && (
          <PlaybookPanel
            caseId={caseId}
            onRun={(run) => {
              setPanel(null);
              setNarrowRight(true);
              followRun(run);
            }}
            onClose={() => setPanel(null)}
          />
        )}
        <div
          className="relative min-h-0 flex-1"
          onKeyDown={(e) => {
            if (e.key === "f" || e.key === "F") cyRef.current?.fit(undefined, 40);
          }}
          tabIndex={-1}
        >
          {graph.isError && (
            <p role="alert" className="p-4 text-sm text-danger">
              {graph.error.message}
            </p>
          )}
          {data && (
            <GraphCanvas
              graph={data}
              hiddenTypes={hiddenTypes}
              hiddenSources={hiddenSources}
              hideNoise={hideNoise}
              showHidden={showHidden}
              minStrength={minStrength}
              window={window_}
              emphasis={emphasis}
              pivotInputs={pivotInputs}
              pivotSources={markPivots ? pivotCounts : noMarks}
              selectedId={selected}
              highlightPath={path}
              layoutRequest={layout}
              onSelect={(id) => {
                setSelected(id);
                setPath([]);
                if (id) setOpenCluster(null);
              }}
              onContextMenu={(id, x, y) => canPivot && setMenu({ id, x, y })}
              onEdgeHover={setHover}
              onReady={(cy) => (cyRef.current = cy)}
            />
          )}
          {data && data.entities.length === 0 && (
            <p className="absolute inset-0 grid place-items-center text-sm text-muted">
              {canPivot
                ? "No entity yet: add seeds in the Indicators tab."
                : "No host here: a framework case proposes rules (Frameworks and Rules tabs)."}
            </p>
          )}
          {!showHidden && hiddenCount > 0 && (
            // Nothing is hidden silently (analyst batch #11, T1.31.f).
            <button
              type="button"
              onClick={() => setShowHidden(true)}
              title="Certificate names of public certificate authorities (CCADB), hidden by default. Click to show them."
              className="absolute top-2 left-2 rounded-[3px] border border-seam-strong bg-panel px-2 py-1 text-xs text-muted hover:text-ink"
            >
              {hiddenCount} public CA {hiddenCount === 1 ? "name" : "names"} hidden · Show
            </button>
          )}
        </div>
        {hoveredEdge && hover && (
          <div
            role="tooltip"
            className="pointer-events-none fixed z-40 max-w-xs rounded-[3px] border border-seam-strong bg-raised px-2.5 py-1.5 text-xs left-(--x) top-(--y)"
            style={{ ...cssVar("--x", `${hover.x + 12}px`), ...cssVar("--y", `${hover.y + 12}px`) }}
          >
            <p className="font-mono">{hoveredEdge.type}</p>
            {hoveredEdge.score?.strength !== undefined && (
              <p>
                <span className="font-mono">{hoveredEdge.score.strength.toFixed(2)}</span>{" "}
                {hoveredEdge.score.band} link · source {hoveredEdge.score.reliability}, credibility{" "}
                {hoveredEdge.score.credibility}
              </p>
            )}
            {(hoveredEdge.score?.notes ?? []).map((note) => (
              <p key={note} className="text-warn">
                {note}
              </p>
            ))}
            <p className="text-muted">
              via {(hoveredEdge.provenance.transforms ?? []).join(", ") || "unknown"}
            </p>
            {hoveredEdge.provenance.last_retrieved && (
              <p className="text-faint">
                retrieved {new Date(hoveredEdge.provenance.last_retrieved).toLocaleString()}
              </p>
            )}
          </div>
        )}
        {menu && menuEntity && (
          <ContextMenu
            caseId={caseId}
            entity={menuEntity}
            x={menu.x}
            y={menu.y}
            pending={start.isPending}
            onRun={run}
            onClose={() => setMenu(null)}
          />
        )}
        {reportPreview && <ReportPreview report={reportPreview} onClose={closeReport} />}
        {report.isError && (
          <p
            role="alert"
            className="absolute right-2 bottom-2 rounded-[3px] border border-danger/50 bg-panel px-2 py-1 text-xs text-danger"
          >
            Report export failed: {report.error.message}
          </p>
        )}
        {(stixExport.isError || csvExport.isError) && (
          <p
            role="alert"
            className="absolute right-2 bottom-2 rounded-[3px] border border-danger/50 bg-panel px-2 py-1 text-xs text-danger"
          >
            Export failed: {(stixExport.error ?? csvExport.error)?.message}
          </p>
        )}
        {start.isError && (
          <p
            role="alert"
            className="absolute bottom-2 left-2 rounded-[3px] border border-danger/50 bg-panel px-2 py-1 text-xs text-danger"
          >
            {start.error.message}
          </p>
        )}
      </div>

      {/* Inspector + feed */}
      <aside
        className={cn(
          "min-h-0 max-w-[90vw] shrink-0 grid-cols-[minmax(0,1fr)] border-l border-seam bg-panel",
          // Runs focus: a wider panel, most of its height for the run feed.
          runsView.wide ? "w-[min(42rem,55vw)]" : "w-[22rem]",
          fw.full
            ? runsView.wide
              ? "grid grid-rows-[auto_minmax(0,1fr)_minmax(16rem,3fr)]"
              : "grid grid-rows-[auto_minmax(0,3fr)_minmax(8rem,2fr)]"
            : cn(
                runsView.wide
                  ? "grid-rows-[minmax(0,1fr)_minmax(16rem,3fr)]"
                  : "grid-rows-[minmax(0,3fr)_minmax(8rem,2fr)]",
                narrowRight
                  ? "absolute inset-y-0 right-0 z-20 grid shadow-xl xl:static xl:shadow-none"
                  : "hidden xl:grid",
              ),
          sidePanelClass(fw.full, fw.docked("right"), fw.visible("right"), "right"),
        )}
        aria-label="Inspector"
        inert={!fw.visible("right")}
        onMouseLeave={() => fw.show("right", false)}
        onFocus={() => fw.show("right", true)}
      >
        {fw.full && (
          <PinBar
            side="right"
            label="Inspector and runs"
            pinned={fw.pins.right}
            onPin={() => fw.togglePin("right")}
          />
        )}
        {clusterInfo ? (
          <AssessmentCard
            cluster={clusterInfo}
            assessment={latestByKey.get(clusterInfo.key)}
            canAssess={!assessRun}
            running={!!assessRun}
            pending={assess.isPending}
            error={assess.isError ? assess.error.message : null}
            onAssess={(force) => assess.mutate({ cluster_keys: [clusterInfo.key], force })}
            onHighlight={(ids) =>
              setEmphasis(ids.length ? ids : [...clusterInfo.members, ...clusterInfo.links])
            }
            onClose={() => toggleCluster(null)}
          />
        ) : selectedEntity ? (
          <Inspector
            caseId={caseId}
            entity={selectedEntity}
            entitiesById={byId}
            pending={start.isPending}
            onRun={run}
            onSelect={setSelected}
            onPath={setPath}
            pivots={pivots.data ?? []}
            onHighlight={setEmphasis}
            agentRunId={steerRun?.id ?? null}
            canPivot={canPivot}
          />
        ) : (
          <p className="px-4 py-4 text-xs text-muted">
            Select a node to see its details and how it was found.
            {canPivot && " Right-click to pivot."}
          </p>
        )}
        <RunsPanel
          caseId={caseId}
          live={feed}
          active={active}
          focusEntity={selected}
          onHighlight={setEmphasis}
          onPivotInputs={setPivotInputs}
          wide={runsView.wide}
          onToggleWide={runsView.toggle}
          onResume={(run) => {
            const seen = feed.filter((f) => f.runId === run.id).map((f) => f.seq);
            followRun(run, seen.length ? Math.max(...seen) : 0);
          }}
        />
      </aside>
    </div>
  );
}

/** Panel placement: docked beside the canvas, or an overlay that slides in from its edge. */
function sidePanelClass(full: boolean, docked: boolean, visible: boolean, side: Side): string {
  if (!full || docked) return "";
  return cn(
    "absolute inset-y-0 z-20 shadow-xl transition-transform duration-150 motion-reduce:transition-none",
    side === "left" ? "left-0" : "right-0",
    visible ? "translate-x-0" : side === "left" ? "-translate-x-full" : "translate-x-full",
  );
}

/** A thin strip at the window edge: the cursor reaching it slides the panel in. */
function EdgeZone({ side, onReveal }: { side: Side; onReveal: () => void }) {
  return (
    <div
      aria-hidden
      onMouseEnter={onReveal}
      className={cn(
        "absolute inset-y-0 z-10 w-2 hover:bg-trace/20",
        side === "left" ? "left-0" : "right-0",
      )}
    />
  );
}

function PinBar({
  side,
  label,
  pinned,
  onPin,
}: {
  side: Side;
  label: string;
  pinned: boolean;
  onPin: () => void;
}) {
  return (
    <div className="flex items-center justify-between border-b border-seam px-3 py-1 text-[0.6875rem] text-muted">
      <span>{label}</span>
      <Button
        size="sm"
        variant="quiet"
        aria-pressed={pinned}
        onClick={onPin}
        title={pinned ? `Unpin: the ${side} panel slides away` : `Pin: keep the ${side} panel open`}
      >
        {pinned ? <PinOff size={12} aria-hidden /> : <Pin size={12} aria-hidden />}
        <span className="sr-only">{pinned ? "Unpin" : "Pin"} this panel</span>
      </Button>
    </div>
  );
}
