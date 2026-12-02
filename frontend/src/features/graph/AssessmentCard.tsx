import { FileCheck2, RotateCcw, Sparkles, TriangleAlert, X } from "lucide-react";
import { Fragment, type ReactNode } from "react";
import { type Assessment, type ClusterInfo, type Confidence } from "../../api/client";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";

const LEVEL: Record<Confidence, string> = { low: "Low", moderate: "Moderate", high: "High" };
const LEVEL_STYLE: Record<Confidence, string> = {
  high: "text-ok border-ok/40",
  moderate: "text-trace border-trace/40",
  low: "text-muted border-seam-strong",
};
const CITATION = /(\[E:\s*\d{1,4}(?:\s*[,;]\s*E:\s*\d{1,4})*\])/;
const when = new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "short" });

function Level({ label, level }: { label: string; level: Confidence | null }) {
  return (
    <div className="min-w-0 flex-1 rounded-[3px] border border-seam px-2 py-1.5">
      <p className="text-[0.625rem] font-semibold tracking-[0.08em] text-muted uppercase">
        {label}
      </p>
      {level ? (
        <span
          className={cn(
            "mt-0.5 inline-flex h-5 items-center rounded-[2px] border px-1.5 text-xs font-semibold",
            LEVEL_STYLE[level],
          )}
        >
          {LEVEL[level]}
        </span>
      ) : (
        <span className="text-xs text-faint">none</span>
      )}
    </div>
  );
}

/** LLM text as plain React text; `[E:n]` citations become buttons that highlight the evidence. */
function Cited({ text, onCite }: { text: string; onCite: (ids: number[]) => void }) {
  return (
    <>
      {text.split(CITATION).map((part, i) => {
        if (!CITATION.test(part)) return <Fragment key={i}>{part}</Fragment>;
        const ids = [...part.matchAll(/E:\s*(\d{1,4})/g)].map((m) => Number(m[1]));
        return (
          <button
            key={i}
            type="button"
            onClick={() => onCite(ids)}
            title="Highlight this evidence on the graph"
            className="mx-px rounded-[2px] bg-raised px-1 font-mono text-[0.6875rem] text-trace hover:bg-trace/15"
          >
            {ids.map((id) => `E:${id}`).join(",")}
          </button>
        );
      })}
    </>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-1">
      <h4 className="text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
        {title}
      </h4>
      {children}
    </section>
  );
}

type Props = {
  cluster: ClusterInfo;
  /** Latest assessment written for these exact members, if any. */
  assessment: Assessment | undefined;
  /** An LLM is configured and no assessment run is in progress for the case. */
  canAssess: boolean;
  running: boolean;
  pending: boolean;
  error: string | null;
  onAssess: (force: boolean) => void;
  onHighlight: (ids: string[]) => void;
  onClose: () => void;
};

/** Cluster assessment: computed vs argued confidence, cited narrative, gaps and next steps. */
export function AssessmentCard(props: Props) {
  const { cluster, assessment: a } = props;

  const cite = (ids: number[]) => {
    if (!a) return;
    props.onHighlight(ids.map((id) => a.evidence[String(id)]?.ref).filter((r): r is string => !!r));
  };

  const action = (force: boolean, label: string, Icon: typeof Sparkles) => (
    <Button
      size="sm"
      variant={force ? "quiet" : "primary"}
      disabled={!props.canAssess || props.pending || props.running}
      onClick={() => props.onAssess(force)}
      title="One LLM call (a second one if the validator asks for a fix), within the budget"
    >
      <Icon size={13} aria-hidden /> {label}
    </Button>
  );

  return (
    <div className="flex min-h-0 flex-col">
      <div className="flex items-center gap-2 border-b border-seam px-4 py-3">
        <FileCheck2 size={14} aria-hidden className="text-trace" />
        <h3 className="text-sm font-semibold">
          Cluster <span className="font-mono">{cluster.id}</span>
        </h3>
        <span className="text-xs text-muted">{cluster.members.length} entities</span>
        <button
          type="button"
          onClick={props.onClose}
          aria-label="Close the assessment"
          className="ml-auto rounded-[2px] p-0.5 text-muted hover:bg-raised hover:text-ink"
        >
          <X size={14} aria-hidden />
        </button>
      </div>
      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-4 py-3 text-xs leading-relaxed">
        <div className="flex gap-2">
          <Level label="Computed (rules)" level={cluster.confidence} />
          <Level label="Argued (LLM)" level={a?.status === "accepted" ? a.confidence_llm : null} />
        </div>
        {props.running && (
          <p className="text-trace" role="status">
            Assessment run in progress: follow it in the run feed below.
          </p>
        )}
        {props.error && (
          <p role="alert" className="text-danger">
            {props.error}
          </p>
        )}

        {!a && (
          <div className="space-y-2">
            <p className="text-muted">
              Not assessed yet. The LLM writes the judgment in ICD 203 language and must cite the
              evidence for every claim; a validator rejects anything it cannot trace.
            </p>
            {action(false, "Assess this cluster", Sparkles)}
          </div>
        )}

        {a?.status === "rejected" && (
          <div className="space-y-2">
            <p className="flex items-center gap-1.5 font-semibold text-danger">
              <TriangleAlert size={13} aria-hidden /> Rejected by the evidence validator
            </p>
            <ul className="list-disc space-y-0.5 pl-4 text-muted">
              {a.errors.slice(0, 6).map((e) => (
                <li key={e}>{e}</li>
              ))}
            </ul>
            {a.narrative && (
              <details className="text-muted">
                <summary className="cursor-pointer">Show the rejected text</summary>
                <p className="mt-1 whitespace-pre-line">{a.narrative}</p>
              </details>
            )}
            {action(true, "Try again", RotateCcw)}
          </div>
        )}

        {a?.status === "accepted" && (
          <>
            <p className="font-medium text-ink">
              <Cited text={a.summary} onCite={cite} />
            </p>
            {a.likelihood && (
              <p className="text-muted">
                Likelihood: <span className="font-semibold text-ink">{a.likelihood}</span> (ICD 203)
              </p>
            )}
            <Section title="Assessment">
              {a.narrative.split(/\n\s*\n/).map((p, i) => (
                <p key={i}>
                  <Cited text={p} onCite={cite} />
                </p>
              ))}
            </Section>
            {(a.decisive ?? []).length > 0 && (
              <Section title="What ties the cluster">
                <ul className="list-disc space-y-0.5 pl-4">
                  {(a.decisive ?? []).map((j) => (
                    <li key={j.id}>
                      <Cited text={j.why} onCite={cite} />
                    </li>
                  ))}
                </ul>
              </Section>
            )}
            {(a.generic ?? []).length > 0 && (
              <Section title="Shared but generic">
                <ul className="list-disc space-y-0.5 pl-4 text-muted">
                  {(a.generic ?? []).map((j) => (
                    <li key={j.id}>
                      <Cited text={j.why} onCite={cite} />
                    </li>
                  ))}
                </ul>
              </Section>
            )}
            {a.alternative && (
              <Section title="Alternative explanation">
                <p>
                  <Cited text={a.alternative.explanation} onCite={cite} />
                </p>
                {a.alternative.rule_out && (
                  <p className="text-muted">
                    <span className="text-ink">What would rule it out:</span>{" "}
                    <Cited text={a.alternative.rule_out} onCite={cite} />
                  </p>
                )}
              </Section>
            )}
            <Section title="Confidence">
              <p>
                <span className="font-semibold text-ink">
                  Assessment: {LEVEL[a.confidence_llm ?? a.confidence_computed]}.{" "}
                </span>
                <span
                  className={cn(
                    a.confidence_llm && a.confidence_llm !== a.confidence_computed
                      ? "font-semibold text-warn"
                      : "text-muted",
                  )}
                >
                  Computed signals (indicative): {LEVEL[a.confidence_computed]}
                  {a.confidence_llm && a.confidence_llm !== a.confidence_computed
                    ? ", which differs."
                    : "."}{" "}
                </span>
                <Cited text={a.justification} onCite={cite} />
              </p>
            </Section>
            {a.gaps.length > 0 && (
              <Section title="Gaps">
                <ul className="list-disc space-y-0.5 pl-4">
                  {a.gaps.map((g) => (
                    <li key={g}>
                      <Cited text={g} onCite={cite} />
                    </li>
                  ))}
                </ul>
              </Section>
            )}
            {a.next_steps.length > 0 && (
              <Section title="Next steps">
                <ul className="list-disc space-y-0.5 pl-4">
                  {a.next_steps.map((s) => (
                    <li key={s}>
                      <Cited text={s} onCite={cite} />
                    </li>
                  ))}
                </ul>
              </Section>
            )}
            {a.warnings.map((w) => (
              <p key={w} className="text-warn">
                {w}
              </p>
            ))}
            <p className="text-faint">
              {a.models.join(", ")} · ${a.cost_usd.toFixed(4)} ·{" "}
              {when.format(new Date(a.created_at))}
            </p>
            {action(true, "Re-assess", RotateCcw)}
          </>
        )}
      </div>
    </div>
  );
}
