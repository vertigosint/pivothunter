import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleAlert, CircleDashed, PlugZap, ShieldAlert } from "lucide-react";
import { useState, type ReactNode } from "react";
import {
  LIMITED_SOURCES,
  SEARCH_PROVIDERS,
  settingsApi,
  type AccountCheck,
  type AgentBudget,
  type AppSettings,
  type LimitedSource,
  type PlaybookBudget,
  type RunDefaults,
  type SearchProvider,
  type SourceSetting,
} from "../../api/client";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import { NumberInput, Select } from "../cases/fields";
import { KeysPanel } from "./KeysPanel";
import { WarninglistsPanel } from "./WarninglistsPanel";

const SECTION_TITLE = "text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase";

/**
 * Settings (T1.27, spec §8.4). Keys are never shown: the page says whether a key is set, runs a
 * free account check and shows what is left. An admin sets keys in the write-only Keys section
 * (T1.36). Changing a default or a model preference takes an admin account; everyone else reads.
 */
export function SettingsPage({ isAdmin }: { isAdmin: boolean }) {
  const settings = useQuery({ queryKey: ["settings"], queryFn: settingsApi.get });
  return (
    <main className="min-h-0 min-w-0 overflow-y-auto p-6">
      <div className="mx-auto max-w-4xl space-y-8">
        <header>
          <h1 className="text-base font-semibold text-ink">Settings</h1>
          <p className="mt-1 text-sm leading-relaxed text-muted">
            Sources, language models, run budgets and expertise packs. A key is never shown back: an
            admin sets it once under API keys (or with{" "}
            <code className="font-mono">tia secrets set &lt;name&gt;</code> on the host), and runs
            use it without a restart.
          </p>
        </header>
        {settings.isPending && <SkeletonRows />}
        {settings.isError && (
          <p role="alert" className="text-sm text-danger">
            {settings.error.message}
          </p>
        )}
        {settings.data && (
          <>
            <Sources rows={settings.data.sources.filter((s) => s.role === "source")} />
            <KeysPanel isAdmin={isAdmin} />
            <WarninglistsPanel isAdmin={isAdmin} />
            <Models data={settings.data} isAdmin={isAdmin} />
            <Budgets
              defaults={settings.data.run_defaults}
              sources={settings.data.sources}
              isAdmin={isAdmin}
            />
            <Packs data={settings.data} />
          </>
        )}
      </div>
    </main>
  );
}

function SkeletonRows() {
  return (
    <div aria-busy="true" aria-label="Loading settings" className="space-y-2">
      {[0, 1, 2, 3].map((i) => (
        <div
          key={i}
          className="h-9 animate-pulse rounded-[3px] bg-raised motion-reduce:animate-none"
        />
      ))}
    </div>
  );
}

function Section({
  title,
  intro,
  children,
}: {
  title: string;
  intro: ReactNode;
  children: ReactNode;
}) {
  return (
    <section aria-label={title} className="space-y-2">
      <h2 className={SECTION_TITLE}>{title}</h2>
      <p className="text-xs leading-relaxed text-muted">{intro}</p>
      {children}
    </section>
  );
}

function KeyState({ row }: { row: SourceSetting }) {
  if (row.key === "not_needed") return <span className="text-xs text-faint">no key needed</span>;
  return row.key === "set" ? (
    <span className="text-xs text-ok">key set</span>
  ) : (
    <span className="text-xs text-muted" title={`Set it under API keys (${row.secret ?? ""})`}>
      no key
    </span>
  );
}

function quotaText(check: AccountCheck): string {
  const q = check.quota;
  if (q.remaining === undefined || q.remaining === null) return "";
  const of = q.limit ? ` of ${q.limit}` : "";
  const per = q.window ? ` this ${q.window}` : "";
  return `${q.remaining}${of} ${q.unit ?? ""} left${per}${q.plan ? ` (plan ${q.plan})` : ""}`;
}

const CHECK_ICON = {
  ok: <CheckCircle2 size={13} aria-hidden className="text-ok" />,
  rejected: <ShieldAlert size={13} aria-hidden className="text-danger" />,
  error: <CircleAlert size={13} aria-hidden className="text-warn" />,
  unchecked: <CircleDashed size={13} aria-hidden className="text-muted" />,
};

function TestButton({ row }: { row: SourceSetting }) {
  const test = useMutation({ mutationFn: () => settingsApi.test(row.name) });
  const result = test.data;
  return (
    <div className="flex min-w-0 flex-col items-end gap-0.5">
      <Button
        size="sm"
        variant="quiet"
        disabled={!row.testable || test.isPending}
        title={
          row.testable
            ? "Free check: is the key accepted, and what is left (no credit spent)"
            : row.key === "set"
              ? "No free check is available for this source"
              : "Set a key first"
        }
        onClick={() => test.mutate()}
      >
        <PlugZap size={13} aria-hidden />
        {test.isPending ? "Testing…" : "Test connection"}
      </Button>
      {result && (
        <p className="flex items-center gap-1 text-right text-[0.6875rem] text-muted" role="status">
          {CHECK_ICON[result.status]} {result.message} {quotaText(result)}
        </p>
      )}
      {test.isError && (
        <p role="alert" className="text-[0.6875rem] text-danger">
          {test.error.message}
        </p>
      )}
    </div>
  );
}

function Sources({ rows }: { rows: SourceSetting[] }) {
  return (
    <Section
      title="Sources and keys"
      intro="PivotHunter's own counters (from the requests it sent) back up each provider's limit. A test spends no credit."
    >
      <ul className="divide-y divide-seam border border-seam bg-panel">
        {rows.map((row) => (
          <li
            key={row.name}
            className="grid grid-cols-[9rem_5rem_1fr_auto] items-center gap-3 px-3 py-2"
          >
            <span className="text-sm font-medium">{row.label}</span>
            <KeyState row={row} />
            <span className="min-w-0 text-xs text-muted">
              {row.local && (
                <span className="font-mono">
                  {row.local.used}
                  {row.local.limit !== null && ` / ${row.local.limit}`} this {row.local.window}
                </span>
              )}
              {row.local && row.note && " · "}
              {row.note}
            </span>
            {row.secret ? <TestButton row={row} /> : <span />}
          </li>
        ))}
      </ul>
    </Section>
  );
}

type TaskRouting = AppSettings["llm"]["tasks"][number];

/** For each task, the first model of `provider` in its configured chain (null: none there). */
function providerModels(tasks: TaskRouting[], provider: string): Record<string, string | null> {
  return Object.fromEntries(
    tasks.map((t) => [t.task, t.chain.find((ref) => ref.split("/")[0] === provider) ?? null]),
  );
}

/**
 * One choice for every task (analyst feedback 2026-11-12): "Mistral first" sets each task's
 * preferred model to the Mistral model of its own chain; a task whose chain has no model of that
 * provider keeps its chain. The per-task table below still allows exceptions.
 */
function ProviderPreference(props: {
  tasks: TaskRouting[];
  keyed: Set<string>;
  disabled: boolean;
  onSave: (preferred: Record<string, string | null>) => void;
}) {
  const providers = [...new Set(props.tasks.flatMap((t) => t.chain.map((r) => r.split("/")[0])))];
  const matches = (provider: string) => {
    const wanted = providerModels(props.tasks, provider);
    return props.tasks.every((t) => (wanted[t.task] ?? null) === (t.preferred ?? null));
  };
  const current = props.tasks.every((t) => !t.preferred)
    ? ""
    : (providers.find(matches) ?? "custom");
  return (
    <label className="flex flex-wrap items-center gap-3 border border-seam bg-panel px-3 py-2 text-xs">
      <span className="font-medium text-ink">Preferred provider for every task</span>
      <Select
        className="h-7 w-56 text-xs"
        value={current}
        disabled={props.disabled}
        onChange={(e) => {
          const provider = e.target.value;
          if (provider === "custom") return;
          props.onSave(
            provider
              ? providerModels(props.tasks, provider)
              : Object.fromEntries(props.tasks.map((t) => [t.task, null])),
          );
        }}
      >
        <option value="">Configured chain</option>
        {providers.map((p) => (
          <option key={p} value={p}>
            {p.charAt(0).toUpperCase() + p.slice(1)} first
            {props.keyed.has(p) ? "" : " (no key)"}
          </option>
        ))}
        {current === "custom" && <option value="custom">Per task (below)</option>}
      </Select>
      <span className="text-muted">
        Tasks whose chain has no model of this provider keep their chain. Fine-tune per task below.
      </span>
    </label>
  );
}

function Models({ data, isAdmin }: { data: AppSettings; isAdmin: boolean }) {
  const queryClient = useQueryClient();
  const providers = data.sources.filter((s) => s.role === "llm");
  const save = useMutation({
    mutationFn: settingsApi.saveRouting,
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["settings"] }),
  });
  const keyed = new Set(providers.filter((p) => p.key === "set").map((p) => p.name));
  return (
    <Section
      title="Language models"
      intro={
        <>
          Each task tries its preferred model first, then the configured chain (
          <code className="font-mono">config/models.yaml</code>). The egress policy still decides
          what each provider may receive, and every run keeps its LLM budget.
        </>
      }
    >
      <p className="flex items-start gap-2 rounded-[3px] border border-warn/40 px-3 py-2 text-xs leading-relaxed text-ink">
        <ShieldAlert size={14} aria-hidden className="mt-0.5 shrink-0 text-warn" />
        You are responsible for following your employer&apos;s policy on AI use. Case data sent to a
        cloud provider leaves this machine; the egress policy lists what each provider may receive.
      </p>
      <ul className="divide-y divide-seam border border-seam bg-panel">
        {providers.map((row) => (
          <li
            key={row.name}
            className="grid grid-cols-[9rem_5rem_1fr_auto] items-center gap-3 px-3 py-2"
          >
            <span className="text-sm font-medium">{row.label}</span>
            <KeyState row={row} />
            <span className="text-xs text-muted">{row.note}</span>
            <TestButton row={row} />
          </li>
        ))}
      </ul>
      <ProviderPreference
        tasks={data.llm.tasks}
        keyed={keyed}
        disabled={!isAdmin || save.isPending}
        onSave={(preferred) => save.mutate(preferred)}
      />
      <table className="w-full border border-seam bg-panel text-xs">
        <thead className="text-left text-[0.6875rem] tracking-[0.08em] text-muted uppercase">
          <tr>
            <th className="px-3 py-1.5 font-semibold">Task</th>
            <th className="px-3 py-1.5 font-semibold">Configured chain</th>
            <th className="px-3 py-1.5 font-semibold">Preferred model</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-seam">
          {data.llm.tasks.map((t) => (
            <tr key={t.task}>
              <td className="px-3 py-1.5 font-mono">{t.task}</td>
              <td className="px-3 py-1.5 font-mono text-muted">
                {t.chain.map((ref) => (
                  <span
                    key={ref}
                    className={cn(
                      "mr-2",
                      !keyed.has(ref.split("/")[0]) && "line-through opacity-60",
                    )}
                    title={keyed.has(ref.split("/")[0]) ? ref : `${ref}: no key, skipped`}
                  >
                    {ref}
                  </span>
                ))}
              </td>
              <td className="px-3 py-1">
                <label className="sr-only" htmlFor={`pref-${t.task}`}>
                  Preferred model for {t.task}
                </label>
                <Select
                  id={`pref-${t.task}`}
                  className="h-7 w-full font-mono text-xs"
                  value={t.preferred ?? ""}
                  disabled={!isAdmin || save.isPending}
                  title={isAdmin ? undefined : "Admin account required"}
                  onChange={(e) => save.mutate({ [t.task]: e.target.value || null })}
                >
                  <option value="">Configured chain</option>
                  {data.llm.models.map((m) => (
                    <option key={m.ref} value={m.ref}>
                      {m.ref}
                      {keyed.has(m.ref.split("/")[0]) ? "" : " (no key)"}
                      {m.verified_price ? "" : " · price estimated"}
                    </option>
                  ))}
                </Select>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {save.isError && (
        <p role="alert" className="text-xs text-danger">
          {save.error.message}
        </p>
      )}
      <p className="text-xs text-muted">
        Agent engine: <span className="font-mono">{data.engine.agent_engine}</span> · supervisor{" "}
        {data.engine.agent_supervisor ? "on" : "off"} · active transforms (live DNS){" "}
        {data.engine.active_transforms ? "on" : "off"}. These are set in the environment (
        <code className="font-mono">TIA_AGENT_ENGINE</code>,{" "}
        <code className="font-mono">TIA_ACTIVE_TRANSFORMS</code>).
      </p>
    </Section>
  );
}

type AgentNumber =
  | "max_waves"
  | "max_steps_per_wave"
  | "max_api_credits"
  | "max_llm_cost_usd"
  | "max_nodes"
  | "veto_countdown_s";
const AGENT_FIELDS: { key: AgentNumber; label: string; min: number; max: number; step: number }[] =
  [
    { key: "max_waves", label: "Waves", min: 1, max: 10, step: 1 },
    { key: "max_steps_per_wave", label: "Steps / wave", min: 1, max: 10, step: 1 },
    { key: "max_api_credits", label: "Shodan + Censys credits", min: 0, max: 20, step: 1 },
    { key: "max_llm_cost_usd", label: "LLM budget (USD)", min: 0.01, max: 5, step: 0.01 },
    { key: "max_nodes", label: "Max nodes", min: 10, max: 5000, step: 10 },
    { key: "veto_countdown_s", label: "Veto window (s)", min: 0, max: 60, step: 1 },
  ];
const PLAYBOOK_FIELDS: { key: keyof PlaybookBudget; label: string; min: number; max: number }[] = [
  { key: "max_api_credits", label: "Shodan credits", min: 0, max: 20 },
  { key: "max_nodes", label: "Max nodes", min: 10, max: 5000 },
];

function NumberField(props: {
  id: string;
  label: string;
  value: number;
  min: number;
  max: number;
  step?: number;
  disabled: boolean;
  onChange: (value: number) => void;
}) {
  return (
    <label htmlFor={props.id} className="flex flex-col gap-1 text-xs text-muted">
      {props.label}
      <NumberInput
        id={props.id}
        className="w-28"
        value={props.value}
        min={props.min}
        max={props.max}
        step={props.step ?? 1}
        disabled={props.disabled}
        onChange={(n) => n !== null && props.onChange(n)}
      />
    </label>
  );
}

function Budgets({
  defaults,
  sources,
  isAdmin,
}: {
  defaults: RunDefaults;
  sources: SourceSetting[];
  isAdmin: boolean;
}) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<RunDefaults>(defaults);
  const save = useMutation({
    mutationFn: settingsApi.saveRunDefaults,
    onSuccess: (saved) => {
      setDraft(saved);
      void queryClient.invalidateQueries({ queryKey: ["settings"] });
      void queryClient.invalidateQueries({ queryKey: ["run-defaults"] });
    },
  });
  const setAgent = (key: keyof AgentBudget, value: number | null) =>
    setDraft((d) => ({ ...d, agent: { ...d.agent, [key]: value } }));
  const dirty = JSON.stringify(draft) !== JSON.stringify(defaults);
  const disabled = !isAdmin || save.isPending;
  return (
    <Section
      title="Run budget defaults"
      intro="The values the Agent and Playbook panels start from. Each run can still change them, within the hard limits."
    >
      <form
        className="space-y-4 border border-seam bg-panel p-3"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate(draft);
        }}
      >
        <fieldset className="flex flex-wrap gap-4">
          <legend className="mb-2 text-xs font-medium text-ink">Agent</legend>
          {AGENT_FIELDS.map((f) => (
            <NumberField
              key={f.key}
              id={`agent-${f.key}`}
              label={f.label}
              value={draft.agent[f.key]}
              min={f.min}
              max={f.max}
              step={f.step}
              disabled={disabled}
              onChange={(v) => setAgent(f.key, v)}
            />
          ))}
          <label htmlFor="agent-approval" className="flex flex-col gap-1 text-xs text-muted">
            Approval above (credits)
            <NumberInput
              id="agent-approval"
              className="w-28"
              placeholder="never"
              nullable
              min={0}
              max={20}
              value={draft.agent.approval_above_credits}
              disabled={disabled}
              onChange={(n) => setAgent("approval_above_credits", n)}
            />
          </label>
        </fieldset>
        <ProviderDefaults
          agent={draft.agent}
          sources={sources}
          disabled={disabled}
          onChange={(patch) => setDraft((d) => ({ ...d, agent: { ...d.agent, ...patch } }))}
        />
        <fieldset className="flex flex-wrap gap-4">
          <legend className="mb-2 text-xs font-medium text-ink">Playbook</legend>
          {PLAYBOOK_FIELDS.map((f) => (
            <NumberField
              key={f.key}
              id={`playbook-${f.key}`}
              label={f.label}
              value={draft.playbook[f.key]}
              min={f.min}
              max={f.max}
              disabled={disabled}
              onChange={(v) => setDraft((d) => ({ ...d, playbook: { ...d.playbook, [f.key]: v } }))}
            />
          ))}
        </fieldset>
        <div className="flex items-center gap-2">
          <Button
            type="submit"
            size="sm"
            variant="primary"
            disabled={disabled || !dirty}
            title={isAdmin ? undefined : "Admin account required"}
          >
            Save defaults
          </Button>
          {dirty && (
            <Button size="sm" variant="quiet" onClick={() => setDraft(defaults)}>
              Discard
            </Button>
          )}
          {save.isSuccess && !dirty && (
            <span className="text-xs text-ok" role="status">
              Saved.
            </span>
          )}
          {save.isError && (
            <span role="alert" className="text-xs text-danger">
              {save.error.message}
            </span>
          )}
        </div>
      </form>
    </Section>
  );
}

function leftText(s: SourceSetting | undefined): string {
  const local = s?.local;
  if (!local || local.limit === null) return "";
  const period = local.window === "day" ? "a day" : "a month";
  return `cap ${local.limit} ${period}`;
}

/** T2.26: the agent's preferred search provider and per-provider caps, as defaults. A provider
 *  without a key is listed but cannot be picked; a saved choice whose key was removed since
 *  stays visible, flagged, so the admin can change it. */
function ProviderDefaults(props: {
  agent: AgentBudget;
  sources: SourceSetting[];
  disabled: boolean;
  onChange: (patch: Partial<AgentBudget>) => void;
}) {
  const byName = new Map(props.sources.map((s) => [s.name, s]));
  const hasKey = (name: string) => byName.get(name)?.key === "set";
  const label = (name: string) => byName.get(name)?.label ?? name;
  const limits = props.agent.source_limits ?? {};
  const preferred = props.agent.preferred_source ?? null;
  const setLimit = (name: LimitedSource, n: number | null) => {
    const next = { ...limits };
    if (n === null) delete next[name];
    else next[name] = n;
    props.onChange({ source_limits: next });
  };
  return (
    <fieldset className="space-y-3">
      <legend className="mb-2 text-xs font-medium text-ink">Agent: search providers</legend>
      <label htmlFor="agent-preferred" className="flex max-w-sm flex-col gap-1 text-xs text-muted">
        Preferred search provider
        <Select
          id="agent-preferred"
          value={preferred ?? ""}
          disabled={props.disabled}
          title="The planner gets this provider's pivots first. The trait census and the hunt stay on Shodan."
          onChange={(ev) =>
            props.onChange({
              preferred_source: ev.target.value === "" ? null : (ev.target.value as SearchProvider),
            })
          }
          className="text-xs"
        >
          <option value="">No preference</option>
          {SEARCH_PROVIDERS.map((name) => (
            <option key={name} value={name} disabled={!hasKey(name) && name !== preferred}>
              {label(name)}
              {hasKey(name) ? "" : " (no API key)"}
            </option>
          ))}
        </Select>
      </label>
      {preferred && !hasKey(preferred) && (
        <p role="alert" className="text-xs text-warn">
          {label(preferred)} has no API key: agent runs started with this default are refused. Set
          the key under API keys or pick another provider.
        </p>
      )}
      <div>
        <p className="mb-1.5 text-xs text-muted">
          Max per provider for each agent run{" "}
          <span className="text-faint">
            (empty = its daily or monthly cap only; Censys in credits, the others in requests)
          </span>
        </p>
        <div className="flex flex-wrap gap-4">
          {LIMITED_SOURCES.map((name) => (
            <label
              key={name}
              htmlFor={`agent-limit-${name}`}
              className="flex flex-col gap-1 text-xs text-muted"
              title={leftText(byName.get(name)) || undefined}
            >
              {label(name)}
              {hasKey(name) ? "" : " (no key)"}
              <NumberInput
                id={`agent-limit-${name}`}
                className="w-28"
                placeholder="cap only"
                nullable
                min={0}
                max={1000}
                value={limits[name] ?? null}
                disabled={props.disabled}
                onChange={(n) => setLimit(name, n)}
              />
            </label>
          ))}
        </div>
      </div>
    </fieldset>
  );
}

const APPROVAL_TEXT = {
  approved: {
    label: "locked",
    className: "text-ok",
    title: "Matches the hash the analyst approved",
  },
  changed: {
    label: "changed since approval",
    className: "text-warn",
    title: "Files changed after `tia skills approve`: review, then approve again",
  },
  unapproved: {
    label: "not locked",
    className: "text-muted",
    title: "Run `tia skills approve <pack>` once reviewed",
  },
};

function Packs({ data }: { data: AppSettings }) {
  const { packs, errors, enforced } = data.skills;
  return (
    <Section
      title="Expertise packs"
      intro={
        <>
          Knowledge the agents read on demand. Reviewing and locking a pack stays a command for the
          analyst (<code className="font-mono">tia skills approve &lt;pack&gt;</code>).{" "}
          {enforced
            ? "A pack that is not locked, or changed since, is not used by the agents."
            : "TIA_SKILLS_ALLOW_UNREVIEWED is on: the agents also read packs that are not locked."}
        </>
      }
    >
      {packs.length === 0 ? (
        <p className="text-xs text-muted">No pack loaded.</p>
      ) : (
        <ul className="divide-y divide-seam border border-seam bg-panel">
          {packs.map((p) => {
            const approval = APPROVAL_TEXT[p.approval];
            return (
              <li
                key={p.name}
                className="grid grid-cols-[12rem_1fr_auto] items-baseline gap-3 px-3 py-2"
              >
                <span className="font-mono text-xs">{p.name}</span>
                <span className="min-w-0 text-xs text-muted">{p.description}</span>
                <span className="flex items-baseline gap-2 text-[0.6875rem] whitespace-nowrap">
                  <span className="text-muted">review: {p.review_status}</span>
                  <span className={approval.className} title={approval.title}>
                    {approval.label}
                  </span>
                  <span className="font-mono text-faint" title="Integrity hash (first 12 hex)">
                    {p.hash}
                  </span>
                </span>
              </li>
            );
          })}
        </ul>
      )}
      {errors.length > 0 && (
        <p role="alert" className="text-xs text-danger">
          Not loaded (see the API log): {errors.map((e) => e.pack).join(", ")}
        </p>
      )}
    </Section>
  );
}
