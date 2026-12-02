import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { Bot, X } from "lucide-react";
import { useEffect, useState } from "react";
import {
  agentApi,
  settingsApi,
  type AgentBudget,
  type AgentProvider,
  type LimitedSource,
  type RunInfo,
  type SearchProvider,
} from "../../api/client";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import { NumberInput, Select } from "../cases/fields";

const DEFAULTS: AgentBudget = {
  max_waves: 3,
  max_steps_per_wave: 4,
  max_api_credits: 2,
  max_llm_cost_usd: 0.2,
  max_nodes: 300,
  veto_countdown_s: 0,
  approval_above_credits: null,
};

type NumberKey = "max_waves" | "max_steps_per_wave" | "max_api_credits" | "max_llm_cost_usd";
const FIELDS: { key: NumberKey; label: string; min: number; max: number; step: number }[] = [
  { key: "max_waves", label: "Waves", min: 1, max: 10, step: 1 },
  { key: "max_steps_per_wave", label: "Steps / wave", min: 1, max: 10, step: 1 },
  { key: "max_api_credits", label: "Shodan + Censys credits", min: 0, max: 20, step: 1 },
  { key: "max_llm_cost_usd", label: "LLM budget (USD)", min: 0.01, max: 5, step: 0.01 },
];

/** Agentic run launcher (T1.19): budgets, pre-run estimate (spec §6.4 rule 1), start. */
type PanelProps = {
  caseId: string;
  onRun: (run: RunInfo) => void;
  onClose: () => void;
};

/** Starts from the analyst's saved defaults (Settings, T1.27); the built-ins if unreadable. */
export function AgentPanel(props: PanelProps) {
  const defaults = useQuery({ queryKey: ["run-defaults"], queryFn: settingsApi.runDefaults });
  if (defaults.isPending) return <p className="px-3 py-2 text-xs text-muted">Loading defaults…</p>;
  return <AgentForm {...props} initial={defaults.data?.agent ?? DEFAULTS} />;
}

function AgentForm(props: PanelProps & { initial: AgentBudget }) {
  const [budget, setBudget] = useState<AgentBudget>(props.initial);
  const [debounced, setDebounced] = useState<AgentBudget>(props.initial);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(budget), 300);
    return () => window.clearTimeout(id);
  }, [budget]);

  const est = useQuery({
    queryKey: ["agent-estimate", props.caseId, debounced],
    queryFn: () => agentApi.estimate(props.caseId, debounced),
    retry: false,
    placeholderData: keepPreviousData, // the provider rows stay put while a new estimate loads
  });
  const start = useMutation({
    mutationFn: () => agentApi.start(props.caseId, budget),
    onSuccess: (run) => props.onRun(run),
  });

  const e = est.data?.estimate;
  const seeds = est.data ? Object.entries(est.data.seeds) : [];
  const ready = est.data?.planner_available && seeds.length > 0;

  return (
    <section
      aria-labelledby="agent-title"
      className="border-b border-seam bg-panel px-3 py-2.5"
      onKeyDown={(ev) => ev.key === "Escape" && props.onClose()}
    >
      <div className="mb-2 flex items-center">
        <h3 id="agent-title" className="flex items-center gap-2 text-sm font-semibold">
          <Bot size={15} aria-hidden /> Agent run
          <span className="text-xs font-normal text-muted">
            free enrichment of the seeds, then planned waves within these limits
          </span>
        </h3>
        <Button
          size="sm"
          variant="quiet"
          className="ml-auto"
          aria-label="Close agent panel"
          onClick={props.onClose}
        >
          <X size={13} aria-hidden />
        </Button>
      </div>

      <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4">
        {FIELDS.map((f) => (
          <label key={f.key} className="flex flex-col gap-1 text-xs text-muted">
            {f.label}
            <NumberInput
              aria-label={f.label}
              min={f.min}
              max={f.max}
              step={f.step}
              value={budget[f.key]}
              onChange={(n) => n !== null && setBudget((b) => ({ ...b, [f.key]: n }))}
              className="w-full text-xs"
            />
          </label>
        ))}
        <label className="flex flex-col gap-1 text-xs text-muted">
          Veto window (s)
          <NumberInput
            aria-label="Veto window (s)"
            min={0}
            max={60}
            step={1}
            value={budget.veto_countdown_s}
            title="Each planned pivot waits this long so you can veto it (0 = no wait)"
            onChange={(n) => n !== null && setBudget((b) => ({ ...b, veto_countdown_s: n }))}
            className="w-full text-xs"
          />
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted">
          Approval
          <Select
            value={
              budget.approval_above_credits === null ? "" : String(budget.approval_above_credits)
            }
            title="Paid pivots above this cost wait for your approval (2 min, then skipped)"
            onChange={(ev) =>
              setBudget((b) => ({
                ...b,
                approval_above_credits: ev.target.value === "" ? null : Number(ev.target.value),
              }))
            }
            className="w-full text-xs"
          >
            <option value="">Never ask</option>
            <option value="0">Every paid pivot</option>
            <option value="1">Above 1 credit</option>
            <option value="2">Above 2 credits</option>
          </Select>
        </label>
      </div>

      <ProviderBudgets
        providers={est.data?.providers ?? []}
        budget={budget}
        onChange={(patch) => setBudget((b) => ({ ...b, ...patch }))}
      />

      <div className="mt-3 border-t border-seam pt-2 text-xs">
        {est.isPending && <p className="text-muted">Estimating…</p>}
        {est.isError && (
          <p role="alert" className="text-danger">
            {est.error.message}
          </p>
        )}
        {e && est.data && (
          <dl className="grid grid-cols-[repeat(auto-fit,minmax(8.5rem,1fr))] gap-x-4 gap-y-1">
            <Fact
              label="Seeds"
              value={seeds.length ? seeds.map(([t, n]) => `${n} ${t}`).join(", ") : "none"}
              warn={!seeds.length}
            />
            {e.enrichment_tier2_entities ? (
              <Fact
                label="Enrichment (seeds, then one hop)"
                value={`${e.enrichment_steps} steps on the seeds, then up to ${e.enrichment_tier2_entities} discovered entities, free`}
                hint="One free pass over the seeds, then the same free lookups once on what they found (never further); the budget does not change it."
              />
            ) : (
              <Fact
                label="Enrichment (seeds only)"
                value={`${e.enrichment_steps} steps, free`}
                hint="One free pass over the seeds, fixed by their types; the budget does not change it."
              />
            )}
            <Fact
              label="Planned pivots"
              value={`up to ${e.max_steps} (${e.max_waves} × ${e.max_steps / e.max_waves})`}
              hint="What the budget buys: waves × steps per wave, stopped earlier by credits or LLM dollars."
            />
            <Fact
              label="Max Shodan + Censys credits"
              value={String(e.max_api_credits)}
              hint="One pool for this run: Shodan searches and Censys lookups both draw on it."
            />
            {e.preferred_source && (
              <Fact label="Preferred provider" value={labelOf(est.data, e.preferred_source)} />
            )}
            {e.source_limits && Object.keys(e.source_limits).length > 0 && (
              <Fact
                label="Provider caps (this run)"
                value={Object.entries(e.source_limits)
                  .map(([name, n]) => `${labelOf(est.data, name)} ${n}`)
                  .join(", ")}
              />
            )}
            <Fact
              label="Max LLM cost"
              value={`$${e.max_llm_cost_usd.toFixed(3)} (~$${e.llm_cost_per_wave_usd.toFixed(3)}/wave)`}
            />
            <div className="col-span-full">
              <dt className="inline text-muted">Planner chain: </dt>
              <dd className="inline font-mono">
                {est.data.planner_available
                  ? est.data.planner_models.join(" → ")
                  : "no LLM configured"}
              </dd>
            </div>
          </dl>
        )}
      </div>

      <div className="mt-2 flex items-center gap-2">
        {start.isError && (
          <p role="alert" className="text-xs text-danger">
            {start.error.message}
          </p>
        )}
        <Button
          size="sm"
          variant="primary"
          className="ml-auto"
          disabled={!ready || start.isPending}
          onClick={() => start.mutate()}
          title={ready ? "Start with these limits" : "Needs seed indicators and a configured LLM"}
        >
          <Bot size={13} aria-hidden />
          {start.isPending ? "Starting…" : "Start agent"}
        </Button>
      </div>
    </section>
  );
}

function Fact(props: { label: string; value: string; warn?: boolean; hint?: string }) {
  const { label, value, warn, hint } = props;
  return (
    <div title={hint}>
      <dt className="text-muted">{label}</dt>
      <dd className={cn("font-mono", warn && "text-warn")}>{value}</dd>
    </div>
  );
}

function labelOf(data: { providers?: AgentProvider[] } | undefined, name: string): string {
  return data?.providers?.find((p) => p.name === name)?.label ?? name;
}

function left(p: AgentProvider): string {
  const period = p.window === "day" ? "today" : "this month";
  if (p.limit === null) return `${p.used} ${p.unit} used ${period}`;
  return `${Math.max(0, p.limit - p.used)} of ${p.limit} ${p.unit} left ${period}`;
}

/** T2.26: the analyst names the provider they hold the most quota on and caps each quota
 *  provider for this run. Daily and monthly caps still apply on top. */
function ProviderBudgets(props: {
  providers: AgentProvider[];
  budget: AgentBudget;
  onChange: (patch: Partial<AgentBudget>) => void;
}) {
  const { providers, budget } = props;
  if (!providers.length) return null;
  const searchable = providers.filter((p) => p.searchable && p.enabled);
  const limitable = providers.filter((p) => p.limitable && p.enabled);
  const missing = providers.filter((p) => !p.enabled);
  // A saved default whose key was removed since: shown and flagged, never silently dropped.
  const stale = missing.find((p) => p.name === budget.preferred_source);
  const limits = budget.source_limits ?? {};
  const setLimit = (name: LimitedSource, n: number | null) => {
    const next = { ...limits };
    if (n === null) delete next[name];
    else next[name] = n;
    props.onChange({ source_limits: next });
  };

  return (
    <fieldset className="mt-3 border-t border-seam pt-2 text-xs">
      <legend className="sr-only">Search providers</legend>
      <div className="flex flex-wrap items-end gap-x-4 gap-y-2">
        <label className="flex min-w-[12rem] flex-col gap-1 text-muted">
          Preferred search provider
          <Select
            value={budget.preferred_source ?? ""}
            title="The planner chooses this provider's transforms first when several answer the same question. The trait census and the hunt stay on Shodan (free counts)."
            onChange={(ev) =>
              props.onChange({
                preferred_source:
                  ev.target.value === "" ? null : (ev.target.value as SearchProvider),
              })
            }
            className="w-full text-xs"
          >
            <option value="">No preference</option>
            {stale && <option value={stale.name}>{stale.label} (no API key)</option>}
            {searchable.map((p) => (
              <option key={p.name} value={p.name}>
                {p.label} ({left(p)})
              </option>
            ))}
          </Select>
        </label>
        <p className="pb-1 text-muted">
          Pick the provider where you have the most quota. Free steps still come first.
        </p>
      </div>

      {stale && (
        <p role="alert" className="mt-1.5 text-warn">
          {stale.label} has no API key: pick another provider or set its key to start this run.
        </p>
      )}

      {limitable.length > 0 && (
        <div className="mt-2">
          <p className="mb-1 text-muted">
            Max per provider for this run{" "}
            <span className="text-faint">(empty = its daily or monthly cap only)</span>
          </p>
          <div className="grid grid-cols-1 gap-x-4 gap-y-1.5 sm:grid-cols-2 lg:grid-cols-3">
            {limitable.map((p) => {
              const name = p.name as LimitedSource;
              return (
                <label key={p.name} className="flex items-center gap-2">
                  <span className="w-24 shrink-0 truncate text-ink">{p.label}</span>
                  <NumberInput
                    aria-label={`${p.label}: max ${p.unit} for this run`}
                    nullable
                    min={0}
                    max={1000}
                    step={1}
                    value={limits[name] ?? null}
                    placeholder="cap only"
                    onChange={(n) => setLimit(name, n)}
                    className="w-20 text-xs"
                  />
                  <span className="truncate text-muted" title={left(p)}>
                    {left(p)}
                  </span>
                </label>
              );
            })}
          </div>
        </div>
      )}

      {missing.length > 0 && (
        <p className="mt-1.5 text-faint">
          No API key: {missing.map((p) => p.label).join(", ")} (set one in Settings › API keys).
        </p>
      )}
    </fieldset>
  );
}
