import { useQuery } from "@tanstack/react-query";
import { lazy, Suspense, useState } from "react";
import { api, type CaseKind } from "../../api/client";
import { cn } from "../../lib/utils";
import { CaseHeader } from "./CaseHeader";
import { Indicators } from "./Indicators";
import { RulesPanel, type RuleFocus } from "../rules/RulesPanel";
import { CodeAnalysisPanel } from "../codeanalysis/CodeAnalysisPanel";
import { SeedIntake } from "./SeedIntake";

type Tab = "graph" | "indicators" | "rules" | "frameworks" | "trends";

// T1.37: a case's kind decides its inputs (the server enforces it; these tabs follow it).
const TABS: Record<CaseKind, readonly Tab[]> = {
  pivot: ["graph", "indicators", "rules"],
  framework: ["frameworks", "rules", "graph"],
  trends: ["trends"],
};

// Cytoscape is ~600 kB: load the graph bundle only when the graph tab opens.
const GraphWorkspace = lazy(() =>
  import("../graph/GraphWorkspace").then((m) => ({ default: m.GraphWorkspace })),
);
const TrendsPanel = lazy(() =>
  import("../trends/TrendsPanel").then((m) => ({ default: m.TrendsPanel })),
);

export function CaseDetail({ caseId }: { caseId: string }) {
  const detail = useQuery({ queryKey: ["case", caseId], queryFn: () => api.getCase(caseId) });
  const entities = useQuery({
    queryKey: ["entities", caseId],
    queryFn: () => api.listEntities(caseId),
  });
  const [tab, setTab] = useState<Tab | null>(null);
  // T2.32: the Frameworks tab lists an analysis's rules; the Rules tab is where one is read.
  const [ruleFocus, setRuleFocus] = useState<RuleFocus | null>(null);
  const openRule = (target: string) => {
    setRuleFocus((prev) => ({ target, nonce: (prev?.nonce ?? 0) + 1 }));
    setTab("rules");
  };
  const kind: CaseKind = detail.data?.kind ?? "pivot";
  const tabs = TABS[kind];
  // Default: a framework case opens on its analyses; a pivot case on the graph once it has
  // entities, on the seed intake while it is empty.
  const fallback: Tab =
    kind === "trends"
      ? "trends"
      : kind === "framework"
        ? "frameworks"
        : (entities.data?.length ?? 0) > 0
          ? "graph"
          : "indicators";
  const current: Tab = tab !== null && tabs.includes(tab) ? tab : fallback;

  if (detail.isPending) {
    return <div className="h-full" aria-busy="true" aria-label="Loading case" />;
  }
  if (detail.isError) {
    return (
      <div className="p-6">
        <p role="alert" className="text-sm text-danger">
          {detail.error.message}
        </p>
      </div>
    );
  }

  return (
    <div className="flex min-h-full flex-col md:h-full md:min-h-0">
      <CaseHeader data={detail.data} />
      <div
        role="tablist"
        aria-label="Case views"
        hidden={tabs.length < 2}
        className="flex gap-1 overflow-x-auto border-b border-seam bg-panel px-4"
      >
        {tabs.map((t) => (
          <button
            key={t}
            role="tab"
            type="button"
            aria-selected={current === t}
            onClick={() => setTab(t)}
            className={cn(
              "-mb-px border-b-2 px-3 py-1.5 text-sm transition-colors",
              current === t
                ? "border-trace text-ink"
                : "border-transparent text-muted hover:text-ink",
            )}
          >
            {t === "graph"
              ? "Graph"
              : t === "rules"
                ? "Rules"
                : t === "frameworks"
                  ? "Frameworks"
                  : t === "trends"
                    ? "Trends"
                    : `Indicators${entities.data ? ` (${entities.data.length})` : ""}`}
          </button>
        ))}
      </div>
      {current === "trends" ? (
        <Suspense
          fallback={
            <p className="p-4 text-sm text-muted" aria-busy="true">
              Loading trends…
            </p>
          }
        >
          <TrendsPanel caseId={caseId} caseTlp={detail.data.tlp} />
        </Suspense>
      ) : current === "rules" ? (
        <RulesPanel caseId={caseId} kind={detail.data.kind} focus={ruleFocus} />
      ) : current === "frameworks" ? (
        <CodeAnalysisPanel caseId={caseId} onOpenRule={openRule} />
      ) : current === "graph" ? (
        <div className="min-h-[32rem] flex-1 md:min-h-0">
          <Suspense
            fallback={
              <p className="p-4 text-sm text-muted" aria-busy="true">
                Loading graph…
              </p>
            }
          >
            <GraphWorkspace caseId={caseId} canPivot={kind === "pivot"} />
          </Suspense>
        </div>
      ) : (
        <div className="grid min-h-0 flex-1 grid-rows-[auto_minmax(20rem,1fr)] gap-px bg-seam xl:grid-cols-[minmax(24rem,2fr)_3fr] xl:grid-rows-1">
          <SeedIntake caseId={caseId} entities={entities.data ?? []} />
          <Indicators
            entities={entities.data ?? []}
            loading={entities.isPending}
            error={entities.isError ? entities.error.message : null}
          />
        </div>
      )}
    </div>
  );
}
