import { Check, Copy, Download } from "lucide-react";
import { useState } from "react";
import {
  ATHAR_ENGINES,
  type AtharEngine,
  type AtharEngineView,
  type AtharFidelity,
  type AtharRule,
  type CountEngine,
  type EngineCount,
  type RuleBreadth,
} from "../../api/client";
import { Button } from "../../components/ui/button";
import { YamlView } from "../../components/ui/yaml";
import { cn } from "../../lib/utils";
import {
  BREADTH_LABEL,
  BREADTH_STYLE,
  ENGINE_LABEL,
  FIDELITY_HELP,
  countUnit,
  downloadRule,
} from "./labels";

const FIDELITY_STYLE: Record<AtharFidelity, string> = {
  exact: "text-ok border-ok/40",
  approximate: "text-ink border-seam-strong",
  superset: "text-warn border-warn/40",
  partial: "text-warn border-warn/40",
  unsupported: "text-faint border-seam",
};

export function FidelityBadge({ fidelity }: { fidelity: AtharFidelity }) {
  return (
    <span
      className={cn("rounded-[2px] border px-1 text-[0.6875rem]", FIDELITY_STYLE[fidelity])}
      title={FIDELITY_HELP[fidelity]}
    >
      {fidelity}
    </span>
  );
}

/** What a free Shodan count says, as a word (the server rates it). */
export function BreadthTag({ breadth }: { breadth: RuleBreadth["breadth"] }) {
  return (
    <span className={cn("rounded-[2px] border px-1 text-[0.6875rem]", BREADTH_STYLE[breadth])}>
      {BREADTH_LABEL[breadth]}
    </span>
  );
}

export function CopyButton({
  text,
  label,
  children,
}: {
  text: string;
  label: string;
  /** A visible label next to the icon; without one the button is the icon alone. */
  children?: React.ReactNode;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      size="sm"
      variant="quiet"
      aria-label={children ? undefined : label}
      title={label}
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1500);
        });
      }}
    >
      {copied ? <Check size={12} aria-hidden /> : <Copy size={12} aria-hidden />}
      {children}
      <span aria-live="polite" className="sr-only">
        {copied ? "Copied" : ""}
      </span>
    </Button>
  );
}

const countedAt = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

const countText = (n: number | null, unit: string, upperBound?: boolean) =>
  n === null
    ? "no answer"
    : `${upperBound ? "at most " : ""}${n.toLocaleString()} ${countUnit(n, unit)}`;

const UPPER_BOUND_NOTE =
  "At most: this engine's query is broader than the rule (superset), so it counts at least what the rule matches.";

/**
 * A count the analyst asked for on this engine (T2.33): one total per alternative of the rule,
 * since TIA sends each alternative alone. Plain text; the number is what the engine indexes
 * (its own unit), indicative like every count.
 */
function EngineCounted({ engine, counted }: { engine: AtharEngine; counted: EngineCount }) {
  const rows = counted.rows;
  return (
    <div className="mt-0.5 mb-1 text-[0.6875rem] text-muted">
      {rows.length === 1 ? (
        <p>
          <span className="font-mono text-ink">
            {countText(rows[0].total, counted.unit, rows[0].upper_bound)}
          </span>{" "}
          on {ENGINE_LABEL[engine]}, counted {countedAt(counted.at)}.
          {rows[0].upper_bound && rows[0].total !== null && ` ${UPPER_BOUND_NOTE}`}
        </p>
      ) : (
        <>
          <p>
            Counted on {ENGINE_LABEL[engine]} {countedAt(counted.at)}, one alternative at a time (a
            record matching two of them counts twice):
          </p>
          <ul className="mt-0.5 space-y-0.5">
            {rows.map((row, i) => (
              <li key={i} className="flex items-baseline gap-2">
                <code className="min-w-0 flex-1 font-mono [overflow-wrap:anywhere]">
                  {row.query}
                </code>
                <span className="shrink-0 font-mono text-ink">
                  {countText(row.total, counted.unit, row.upper_bound)}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
      {rows.length > 1 && rows.some((r) => r.upper_bound && r.total !== null) && (
        <p>{UPPER_BOUND_NOTE}</p>
      )}
      {counted.stopped && <p className="text-warn">Stopped before the end: {counted.stopped}.</p>}
    </div>
  );
}

/** One engine's queries, fidelity and notes (all plain text). */
export function EngineView({
  engine,
  view,
  breadth,
  counted,
}: {
  engine: AtharEngine;
  view: AtharEngineView;
  /** Shodan only: what each free count says, in the queries' order. */
  breadth?: RuleBreadth[] | null;
  /** A count asked on this engine (not Shodan), when there is one. */
  counted?: EngineCount | null;
}) {
  return (
    <div className="space-y-1">
      <p className="flex flex-wrap items-baseline gap-1.5 text-xs">
        <FidelityBadge fidelity={view.fidelity} />
        <span className="text-muted">
          {view.queries.length === 0
            ? "No query on this engine."
            : view.queries.length === 1
              ? "One query."
              : `${view.queries.length} queries${engine === "shodan" ? " (Shodan has no OR across filters: one per alternative)" : ""}.`}
        </span>
      </p>
      {view.queries.length > 0 && (
        <ul className="space-y-0.5">
          {view.queries.map((q, i) => {
            const total = view.counts?.[i];
            const rated = breadth?.[i];
            return (
              <li key={i}>
                <div className="flex items-start gap-1">
                  <code className="min-w-0 flex-1 rounded-[2px] bg-raised px-1.5 py-1 font-mono text-[0.75rem] leading-snug [overflow-wrap:anywhere]">
                    {q}
                  </code>
                  <CopyButton text={q} label={`Copy the ${ENGINE_LABEL[engine]} query`} />
                </div>
                {total !== undefined && (
                  <p
                    className="mt-0.5 mb-1 flex flex-wrap items-baseline gap-1.5 text-[0.6875rem] text-muted"
                    title="Free Shodan count (no credit)"
                  >
                    {total === null ? (
                      <span>No count: Shodan did not answer for this query.</span>
                    ) : rated ? (
                      <>
                        <BreadthTag breadth={rated.breadth} />
                        <span>{rated.note}</span>
                      </>
                    ) : (
                      <span className="font-mono">
                        {total.toLocaleString()} {total === 1 ? "host" : "hosts"}
                      </span>
                    )}
                  </p>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {counted && <EngineCounted engine={engine} counted={counted} />}
      {view.uncovered.length > 0 && (
        <p className="text-[0.6875rem] text-warn">
          Not covered on {ENGINE_LABEL[engine]}: {view.uncovered.join(", ")}.
        </p>
      )}
      {view.notes.length > 0 && (
        <ul className="list-disc pl-4 text-[0.6875rem] text-faint">
          {view.notes.map((n, i) => (
            <li key={i}>{n}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

/**
 * Every engine's queries at once (T2.32): the queries are what the analyst takes away, so none
 * hides behind a tab. Engines the rule does not convert to close the list on one line.
 */
export function EngineQueries({
  engines,
  breadth,
  counted,
}: {
  engines: Partial<Record<AtharEngine, AtharEngineView>>;
  breadth?: RuleBreadth[] | null;
  /** Counts asked on other engines than Shodan (T2.33), by engine. */
  counted?: Partial<Record<CountEngine, EngineCount>>;
}) {
  const shown = ATHAR_ENGINES.filter(
    (e) => engines[e] !== undefined && engines[e].fidelity !== "unsupported",
  );
  const without = ATHAR_ENGINES.filter((e) => !shown.includes(e));
  if (shown.length === 0) {
    return (
      <p className="text-xs text-muted">
        This rule converts to no engine: its conditions have no field any of them indexes.
      </p>
    );
  }
  return (
    <div>
      {shown.map((engine) => {
        const view = engines[engine];
        if (!view) return null;
        return (
          <section
            key={engine}
            aria-label={`${ENGINE_LABEL[engine]} queries`}
            className="grid gap-x-3 gap-y-1 border-t border-seam py-2.5 first:border-t-0 first:pt-0 @md:grid-cols-[4.5rem_minmax(0,1fr)]"
          >
            <h4 className="text-xs font-semibold">{ENGINE_LABEL[engine]}</h4>
            <EngineView
              engine={engine}
              view={view}
              breadth={engine === "shodan" ? breadth : null}
              counted={engine === "shodan" || engine === "fofa" ? null : counted?.[engine]}
            />
          </section>
        );
      })}
      {without.length > 0 && (
        <p className="border-t border-seam pt-2 text-[0.6875rem] text-faint">
          No query on {without.map((e) => ENGINE_LABEL[e]).join(", ")}: nothing of the rule converts
          to {without.length === 1 ? "it" : "them"}.
        </p>
      )}
    </div>
  );
}

const KIND_LABEL: Record<AtharRule["kind"], string> = {
  family: "family rule",
  variant: "variant",
  service: "one service",
};

/**
 * One Athar rule in a run's outcome (T2.25, ADR-0016): the rule first, then its render on the
 * engine you pick. Built by code server-side; every string is shown as plain text, never as
 * HTML. The case's Rules tab is where a rule is reviewed, edited and validated (T2.29, T2.32).
 */
function AtharRuleCard({ rule }: { rule: AtharRule }) {
  const firstUseful =
    ATHAR_ENGINES.find((e) => rule.engines[e]?.fidelity !== "unsupported") ?? "shodan";
  const [engine, setEngine] = useState<AtharEngine>(firstUseful);
  const [showYaml, setShowYaml] = useState(false);
  const view = rule.engines[engine];
  return (
    <li className="rounded-[3px] border border-seam px-2.5 py-2 text-xs">
      <div className="flex flex-wrap items-baseline gap-1.5">
        <span className="font-semibold">Athar</span>
        <span className="text-[0.6875rem] text-muted">{KIND_LABEL[rule.kind]}</span>
        <span className="min-w-0 truncate" title={rule.title}>
          {rule.title}
        </span>
        <span
          className={cn("text-[0.6875rem]", rule.verified ? "text-ok" : "text-danger")}
          title="athar verify: the rule's own checks and tests"
        >
          {rule.verified ? "verified" : "does not verify"}
        </span>
        <span className="ml-auto flex items-center gap-0.5">
          <Button
            size="sm"
            variant="quiet"
            onClick={() => setShowYaml((v) => !v)}
            aria-expanded={showYaml}
          >
            {showYaml ? "Hide YAML" : "YAML"}
          </Button>
          <CopyButton text={rule.yaml} label="Copy the Athar rule" />
          <Button
            size="sm"
            variant="quiet"
            onClick={() => downloadRule(rule)}
            aria-label="Download the Athar rule (.yml)"
          >
            <Download size={12} aria-hidden />
          </Button>
        </span>
      </div>
      {showYaml && (
        <YamlView text={rule.yaml} label="Athar rule (YAML)" className="mt-1.5 max-h-80" />
      )}
      <div role="tablist" aria-label="Engine" className="mt-1.5 flex flex-wrap gap-0.5">
        {ATHAR_ENGINES.map((e) => (
          <button
            key={e}
            type="button"
            role="tab"
            aria-selected={e === engine}
            onClick={() => setEngine(e)}
            className={cn(
              "rounded-[2px] border px-1.5 py-0.5 text-[0.6875rem]",
              e === engine
                ? "border-seam-strong bg-raised text-ink"
                : "border-transparent text-muted hover:text-ink",
            )}
          >
            {ENGINE_LABEL[e]}
            {rule.engines[e]?.fidelity === "unsupported" && " ·"}
          </button>
        ))}
      </div>
      <div className="mt-1.5">{view ? <EngineView engine={engine} view={view} /> : null}</div>
    </li>
  );
}

/** A list of Athar rules, or nothing when the server sent none. Validating one happens in the
 * case's Rules tab (T2.29). */
export function AtharRules({ rules }: { rules: AtharRule[] | undefined }) {
  if (!rules || rules.length === 0) return null;
  return (
    <ul className="mt-1 space-y-1.5">
      {rules.map((rule) => (
        <AtharRuleCard key={rule.id} rule={rule} />
      ))}
    </ul>
  );
}
