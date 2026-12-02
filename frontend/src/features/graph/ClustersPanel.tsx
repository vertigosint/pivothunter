import { Check, FileCheck2, Sparkles, TriangleAlert, X } from "lucide-react";
import {
  type Assessment,
  type ClusterInfo,
  type Confidence,
  type RuleCheck,
  type VerdictKind,
} from "../../api/client";
import { cn } from "../../lib/utils";

const CONFIDENCE_STYLE: Record<Confidence, string> = {
  high: "text-ok border-ok/40",
  moderate: "text-trace border-trace/40",
  low: "text-muted border-seam-strong",
};

const LEVEL_LABEL: Record<Confidence, string> = {
  high: "High",
  moderate: "Moderate",
  low: "Low",
};

const METRIC_LABEL: Record<string, string> = {
  strong_links: "strong links",
  medium_links: "medium links",
  pivot_families: "pivot families",
  source_groups: "independent sources",
  noise_members: "noise members",
  temporal_coherence: "time coherence",
  reliability: "best source rating",
};

function bound(check: RuleCheck): string {
  const [prefix, ...rest] = check.condition.split("_");
  const metric = rest.join("_");
  if (metric === "reliability") return `${check.required} or better`;
  return `${prefix === "min" ? "≥" : "≤"} ${check.required}`;
}

function actual(value: RuleCheck["actual"]): string {
  if (value === null) return "n/a";
  return typeof value === "number" && !Number.isInteger(value) ? value.toFixed(2) : String(value);
}

function Rule({ check }: { check: RuleCheck }) {
  const metric = check.condition.split("_").slice(1).join("_");
  return (
    <li className="flex items-baseline gap-1.5">
      {check.ok ? (
        <Check size={11} aria-label="met" className="shrink-0 text-ok" />
      ) : (
        <X size={11} aria-label="not met" className="shrink-0 text-danger" />
      )}
      <span className="min-w-0 flex-1">
        {METRIC_LABEL[metric] ?? metric} {bound(check)}
      </span>
      <span className="font-mono text-faint">{actual(check.actual)}</span>
    </li>
  );
}

function Status({ assessment }: { assessment: Assessment | undefined }) {
  if (!assessment) return null;
  return assessment.status === "accepted" ? (
    <FileCheck2 size={12} aria-label="assessed" className="shrink-0 text-ok" />
  ) : (
    <TriangleAlert size={12} aria-label="assessment rejected" className="shrink-0 text-danger" />
  );
}

/** Deterministic clusters (strong, temporally coherent links) with their confidence rule trace.
 * Opening one highlights it and shows its assessment in the inspector column. */
export function ClustersPanel({
  clusters,
  outcome,
  assessments,
  open,
  onToggle,
  onAssessAll,
  canAssessAll,
}: {
  clusters: ClusterInfo[];
  /** The case's hunt outcome (T2.27), when it is a pivot case. */
  outcome?: VerdictKind;
  /** Latest assessment per cluster key. */
  assessments: Map<string, Assessment>;
  open: string | null;
  onToggle: (cluster: ClusterInfo | null) => void;
  onAssessAll: () => void;
  canAssessAll: boolean;
}) {
  const toggle = (cluster: ClusterInfo) => onToggle(open === cluster.id ? null : cluster);
  const pending = clusters.filter((c) => assessments.get(c.key)?.status !== "accepted").length;

  return (
    <>
      <div className="flex items-center px-3 pt-4 pb-1">
        <h3 className="text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
          Clusters <span className="font-mono font-normal">{clusters.length}</span>
        </h3>
        {pending > 0 && (
          <button
            type="button"
            onClick={onAssessAll}
            disabled={!canAssessAll}
            title={`Write the LLM assessment of the ${pending} cluster(s) not assessed yet (largest first, at most 5 per run)`}
            className="ml-auto inline-flex items-center gap-1 rounded-[2px] px-1 text-[0.6875rem] text-trace hover:bg-raised disabled:opacity-40"
          >
            <Sparkles size={11} aria-hidden /> Assess
          </button>
        )}
      </div>
      {clusters.length === 0 && (
        <p className="px-3 text-[0.6875rem] leading-snug text-muted">
          {outcome && outcome !== "pending"
            ? "None: no strong link joins the entities found (see the hunt outcome above the graph). "
            : "None yet. "}
          A cluster forms when strong links (same certificate, body hash, SSH key…) join entities
          seen at the same time.
        </p>
      )}
      <ul className="space-y-0.5 px-1.5">
        {clusters.map((c) => {
          const expanded = open === c.id;
          return (
            <li key={c.key}>
              <button
                type="button"
                aria-expanded={expanded}
                onClick={() => toggle(c)}
                title="Highlight on the graph and show the confidence rules"
                className={cn(
                  "flex w-full items-center gap-2 rounded-[2px] px-1.5 py-1 text-xs hover:bg-raised",
                  expanded && "bg-raised",
                )}
              >
                <span className="font-mono text-[0.6875rem]">{c.id}</span>
                <Status assessment={assessments.get(c.key)} />
                <span className="min-w-0 flex-1 truncate text-left text-muted">
                  {c.members.length} entities
                  {c.seeds.length > 0 &&
                    ` · ${c.seeds.length} seed${c.seeds.length > 1 ? "s" : ""}`}
                </span>
                <span
                  className={cn(
                    "inline-flex h-4 items-center rounded-[2px] border px-1 text-[0.625rem] font-semibold tracking-[0.06em] uppercase",
                    CONFIDENCE_STYLE[c.confidence],
                  )}
                >
                  {c.confidence}
                </span>
              </button>
              {expanded && (
                <div className="space-y-2 px-1.5 pt-1 pb-2 text-[0.6875rem]">
                  <p className="leading-snug text-muted">
                    Confidence is computed by rules (config/scoring.yaml), not by the LLM. The
                    assessment opens in the right column.
                  </p>
                  {c.trace.map((level) => (
                    <div key={level.level}>
                      <p className={cn("font-semibold", level.met ? "text-ok" : "text-muted")}>
                        {LEVEL_LABEL[level.level]} {level.met ? "· met" : "· not met"}
                      </p>
                      <ul className="space-y-0.5">
                        {level.all.map((check) => (
                          <Rule key={check.condition} check={check} />
                        ))}
                      </ul>
                      {level.any.length > 0 && (
                        <>
                          <p className="pt-0.5 text-faint">and one of</p>
                          <ul className="space-y-0.5">
                            {level.any.flat().map((check, i) => (
                              <Rule key={i} check={check} />
                            ))}
                          </ul>
                        </>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </>
  );
}
