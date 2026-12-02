import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, ChevronDown, Download, Hash, Pencil, ShieldCheck, Undo2, X } from "lucide-react";
import { useId, useState } from "react";
import {
  ATHAR_ENGINES,
  rulesApi,
  type AtharEngine,
  type AtharEngineView,
  type CaseRule,
  type CountEngine,
  type CountEngineInfo,
  type RulePreview,
} from "../../api/client";
import { Button } from "../../components/ui/button";
import { YamlEditor, YamlView } from "../../components/ui/yaml";
import { cn } from "../../lib/utils";
import { CopyButton, EngineQueries } from "../athar/AtharRuleCard";
import { ENGINE_LABEL, downloadRule } from "../athar/labels";
import { countPlan, type EngineCounts, type RuleCount, type RuleItem } from "./model";

const ORIGIN_LABEL: Record<CaseRule["origin"], string> = {
  code_analysis: "from a code analysis",
  cluster: "from a cluster",
  analyst: "brought by the analyst",
  migrated: "migrated signature",
};

const when = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

/** Every engine's queries as text to paste elsewhere: `Engine: query`, one per line. */
function allQueries(engines: Partial<Record<AtharEngine, AtharEngineView>>): string {
  return ATHAR_ENGINES.flatMap((engine) =>
    (engines[engine]?.queries ?? []).map((q) => `${ENGINE_LABEL[engine]}: ${q}`),
  ).join("\n");
}

function PaneLabel({
  children,
  actions,
}: {
  children: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-1.5 flex min-h-7 items-center gap-1">
      <h4 className="text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
        {children}
      </h4>
      <span className="ml-auto flex items-center gap-0.5">{actions}</span>
    </div>
  );
}

function useRefresh(caseId: string) {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: ["rules", caseId] });
}

/**
 * One rule in full (T2.32): its Athar text as an editor shows it, next to every engine's query.
 * A proposal is validated, edited or dismissed here; a validated rule is counted, edited or
 * withdrawn. Rule text may hold third-party values: plain text only, never HTML.
 */
export function RuleDetail({
  caseId,
  item,
  count,
  engineCounts,
  countOn,
  onCount,
  onSelect,
}: {
  caseId: string;
  item: RuleItem;
  count: RuleCount | null;
  /** Counts asked on other engines than Shodan (T2.33). */
  engineCounts: EngineCounts;
  /** The engine picked under "Count on" when it is not Shodan: its cost is said first. */
  countOn: CountEngineInfo | null;
  /** Count the rule on the picked engine (a proposal's count is kept in memory). */
  onCount: (item: RuleItem, confirmed: boolean) => Promise<void>;
  /** Move the selection (a validated proposal becomes a rule with a new id). */
  onSelect: (uid: string | null) => void;
}) {
  const refresh = useRefresh(caseId);
  const [editing, setEditing] = useState(false);
  const [showProposed, setShowProposed] = useState(false);
  const rule = item.rule;
  const proposal = item.proposal;

  const validate = useMutation({
    mutationFn: (yaml?: string) =>
      rulesApi.validate(caseId, { proposal_key: proposal?.key, ...(yaml ? { yaml } : {}) }),
    onSuccess: async (saved) => {
      setEditing(false);
      await refresh();
      onSelect(`v:${saved.id}`);
    },
  });
  const dismiss = useMutation({
    mutationFn: () => rulesApi.dismiss(caseId, proposal?.key ?? ""),
    onSuccess: async () => {
      await refresh();
      onSelect(null);
    },
  });
  const update = useMutation({
    mutationFn: (yaml: string) => rulesApi.update(rule?.id ?? "", { yaml }),
    onSuccess: async () => {
      setEditing(false);
      await refresh();
    },
  });
  const withdraw = useMutation({
    mutationFn: () => rulesApi.withdraw(rule?.id ?? ""),
    onSuccess: async () => {
      await refresh();
      onSelect(rule?.proposal_key ? `p:${rule.proposal_key}` : null);
    },
  });
  const counting = useMutation({ mutationFn: (confirmed: boolean) => onCount(item, confirmed) });
  const countEngine: CountEngine = countOn?.name ?? "shodan";
  const plan = countPlan(item, countEngine, countOn?.counts_superset ?? true);
  const boundNote = plan.upperBound
    ? ` The ${ENGINE_LABEL[countEngine]} query is broader than the rule (superset): the count is an upper bound.`
    : "";
  // Modat and Censys spend a monthly quota: the cost is confirmed in words before the count.
  const [confirmFor, setConfirmFor] = useState<CountEngine | null>(null);
  const confirming = countOn !== null && confirmFor === countOn.name;
  const queryWord = plan.requests === 1 ? "query" : "queries";
  const busy = validate.isPending || dismiss.isPending || update.isPending || withdraw.isPending;
  const error =
    validate.error ?? dismiss.error ?? update.error ?? withdraw.error ?? counting.error ?? null;
  const tests = rule?.verify ? `${rule.verify.tests_passed}/${rule.verify.tests} tests` : null;
  const shodan = item.engines.shodan;
  const engines: Partial<Record<AtharEngine, AtharEngineView>> =
    shodan && count
      ? { ...item.engines, shodan: { ...shodan, counts: count.totals } }
      : item.engines;
  const queries = allQueries(item.engines);

  return (
    <article aria-label={item.title} className="flex min-h-full flex-col">
      <header className="border-b border-seam bg-panel px-4 py-3">
        <div className="flex flex-wrap items-start gap-x-4 gap-y-2">
          <div className="min-w-0 flex-1 basis-64">
            <h3 className="text-sm leading-snug font-semibold [overflow-wrap:anywhere]">
              {item.title}
            </h3>
            <p className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-muted">
              {rule ? (
                <>
                  <span className="inline-flex items-center gap-1 text-ok">
                    <Check size={12} aria-hidden /> validated
                  </span>
                  <span>
                    · {ORIGIN_LABEL[rule.origin]}
                    {rule.migrated_from && ` (${rule.migrated_from})`}
                  </span>
                  <span>· version {rule.version}</span>
                  {rule.edited && (
                    <span className="text-warn">· edited from PivotHunter&apos;s proposal</span>
                  )}
                  {rule.validated_at && <span>· {when(rule.validated_at)}</span>}
                </>
              ) : (
                <>
                  <span className="text-ink">Proposed by PivotHunter</span>
                  {proposal && <span>· {proposal.source}</span>}
                  {item.context?.kind === "cluster" && (
                    <span>
                      · {item.context.hosts} {item.context.hosts === 1 ? "host" : "hosts"} in the
                      cluster
                    </span>
                  )}
                </>
              )}
              <span
                className={item.verified ? "text-ok" : "text-danger"}
                title="athar verify: the rule's own checks and tests"
              >
                · {item.verified ? "passes the Athar checks" : "does not pass the Athar checks"}
                {tests && ` (${tests})`}
              </span>
              {count?.at && <span>· counted {when(count.at)}</span>}
            </p>
          </div>
          {!editing && (
            <div className="flex flex-wrap items-center gap-1">
              {proposal && (
                <Button
                  size="sm"
                  variant="primary"
                  disabled={busy}
                  onClick={() => validate.mutate(undefined)}
                  title="Validate this rule as proposed"
                >
                  <ShieldCheck size={13} aria-hidden /> Validate
                </Button>
              )}
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => setEditing(true)}
                title={
                  proposal
                    ? "Edit the rule, then validate your version"
                    : "Edit: a new version of the rule"
                }
              >
                <Pencil size={12} aria-hidden /> Edit
              </Button>
              <Button
                size="sm"
                variant="quiet"
                disabled={counting.isPending || plan.refused !== null || confirming}
                onClick={() =>
                  countOn?.confirm ? setConfirmFor(countOn.name) : counting.mutate(false)
                }
                title={
                  plan.refused !== null
                    ? `Not counted on ${ENGINE_LABEL[countEngine]}: ${plan.refused}`
                    : countOn
                      ? `${plan.requests} ${queryWord} on ${ENGINE_LABEL[countEngine]}: ${countOn.cost} each.${boundNote}`
                      : "Free Shodan count of each Shodan query (no credit)"
                }
              >
                <Hash size={12} aria-hidden />{" "}
                {counting.isPending
                  ? "Counting…"
                  : countOn
                    ? `Count on ${ENGINE_LABEL[countEngine]}`
                    : "Count"}
              </Button>
              {proposal && (
                <Button
                  size="sm"
                  variant="quiet"
                  disabled={busy}
                  onClick={() => dismiss.mutate()}
                  title="Dismiss: it leaves the list (restore it from Dismissed)"
                >
                  <X size={12} aria-hidden /> Dismiss
                </Button>
              )}
              {rule && (
                <Button
                  size="sm"
                  variant="quiet"
                  disabled={busy}
                  onClick={() => withdraw.mutate()}
                  title={
                    rule.origin === "analyst" || rule.origin === "migrated"
                      ? "Withdraw: delete this rule"
                      : "Withdraw the validation: the proposal comes back"
                  }
                >
                  <Undo2 size={12} aria-hidden /> Withdraw
                </Button>
              )}
            </div>
          )}
        </div>
        {rule && (rule.also_proposed?.length ?? 0) > 0 && (
          <p className="mt-1.5 text-[0.6875rem] text-faint">
            Also proposed by PivotHunter (same queries on every engine):{" "}
            {rule.also_proposed?.join("; ")}.
          </p>
        )}
        {rule?.verify && !rule.verify.ok && (
          <p className="mt-1.5 text-xs text-danger">
            This rule no longer passes the Athar checks: edit it.
          </p>
        )}
        {rule && (rule.untrusted_fields?.length ?? 0) > 0 && (
          <p className="mt-1.5 text-xs text-warn">
            Text fields that look like instructions: {rule.untrusted_fields?.join(", ")}.
          </p>
        )}
        {confirming && countOn && (
          <div
            role="group"
            aria-label={`Confirm the count on ${ENGINE_LABEL[countEngine]}`}
            className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs"
          >
            <span>
              Counting this rule on {ENGINE_LABEL[countEngine]} sends {plan.requests} {queryWord}:{" "}
              {countOn.cost} each.{boundNote}
            </span>
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                setConfirmFor(null);
                counting.mutate(true);
              }}
            >
              Count on {ENGINE_LABEL[countEngine]}
            </Button>
            <Button size="sm" variant="quiet" onClick={() => setConfirmFor(null)}>
              Cancel
            </Button>
          </div>
        )}
        {error && (
          <p role="alert" className="mt-1.5 text-xs text-danger">
            {error.message}
          </p>
        )}
      </header>

      {editing ? (
        <RuleEditor
          key={item.uid}
          caseId={caseId}
          initial={item.yaml}
          saveLabel={proposal ? "Validate my version" : "Save a new version"}
          pending={validate.isPending || update.isPending}
          onSave={(yaml) => (proposal ? validate.mutate(yaml) : update.mutate(yaml))}
          onCancel={() => setEditing(false)}
        />
      ) : (
        <div className="@container p-4">
          <div className="grid gap-x-5 gap-y-5 @4xl:grid-cols-2">
            <section aria-label="Athar rule" className="min-w-0">
              <PaneLabel
                actions={
                  <>
                    <CopyButton text={item.yaml} label="Copy the Athar rule (YAML)">
                      Copy
                    </CopyButton>
                    <Button
                      size="sm"
                      variant="quiet"
                      onClick={() =>
                        downloadRule({ id: rule?.id ?? proposal?.id ?? "rule", yaml: item.yaml })
                      }
                      title="Download the Athar rule (.yml)"
                    >
                      <Download size={12} aria-hidden /> .yml
                    </Button>
                  </>
                }
              >
                Athar rule
              </PaneLabel>
              <YamlView key={item.uid} text={item.yaml} label="Athar rule (YAML)" />
              {rule?.edited && rule.proposed_yaml && (
                <div className="mt-2">
                  <button
                    type="button"
                    className="inline-flex items-center gap-1 text-xs text-muted hover:text-ink"
                    aria-expanded={showProposed}
                    onClick={() => setShowProposed((v) => !v)}
                  >
                    <ChevronDown
                      size={12}
                      aria-hidden
                      className={cn("transition-transform", showProposed ? "" : "-rotate-90")}
                    />
                    PivotHunter&apos;s proposal, before your edit
                  </button>
                  {showProposed && (
                    <YamlView
                      text={rule.proposed_yaml}
                      label="PivotHunter's proposal (YAML)"
                      className="mt-1.5"
                    />
                  )}
                </div>
              )}
            </section>
            <section aria-label="Queries per engine" className="@container min-w-0">
              <PaneLabel
                actions={
                  queries && (
                    <CopyButton text={queries} label="Copy every engine's query, one per line">
                      Copy all
                    </CopyButton>
                  )
                }
              >
                Queries per engine
              </PaneLabel>
              <EngineQueries engines={engines} breadth={count?.breadth} counted={engineCounts} />
              <p className="mt-3 text-[0.6875rem] leading-relaxed text-faint">
                PivotHunter never runs a rule: copy a query into its engine. The fidelity says how
                close the engine&apos;s query is to the rule; a count is indicative, and each engine
                counts what it indexes.
              </p>
            </section>
          </div>
        </div>
      )}
    </article>
  );
}

/** The rule's text in an editor: check it (and count it, free) before it is saved. */
export function RuleEditor({
  caseId,
  initial,
  saveLabel,
  pending,
  onSave,
  onCancel,
}: {
  caseId: string;
  initial: string;
  saveLabel: string;
  pending: boolean;
  onSave: (yaml: string) => void;
  onCancel?: () => void;
}) {
  const id = useId();
  const [text, setText] = useState(initial);
  const check = useMutation({
    mutationFn: (count: boolean) => rulesApi.preview(caseId, text, count),
  });
  const preview: RulePreview | undefined = check.data;
  const empty = !text.trim();
  const shodan = preview?.engines.shodan;
  const engines =
    preview && shodan && preview.counts
      ? { ...preview.engines, shodan: { ...shodan, counts: preview.counts } }
      : preview?.engines;
  return (
    <div className="@container p-4">
      <div className="grid gap-x-5 gap-y-5 @4xl:grid-cols-2">
        <section aria-label="Rule editor" className="min-w-0">
          <PaneLabel>Athar rule, your version</PaneLabel>
          <YamlEditor
            id={id}
            label="Athar rule (YAML)"
            value={text}
            placeholder="Paste or write an Athar rule (YAML)"
            onChange={(next) => {
              setText(next);
              check.reset();
            }}
          />
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              variant="primary"
              disabled={empty || pending}
              title={empty ? "Write or paste a rule first" : undefined}
              onClick={() => onSave(text)}
            >
              <ShieldCheck size={13} aria-hidden /> {saveLabel}
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={empty || check.isPending}
              onClick={() => check.mutate(false)}
              title="Check the rule and render its queries, without saving"
            >
              <Check size={12} aria-hidden /> Check
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={empty || check.isPending}
              onClick={() => check.mutate(true)}
              title="Check, and count each Shodan query for free"
            >
              <Hash size={12} aria-hidden /> Check and count
            </Button>
            {onCancel && (
              <Button size="sm" variant="quiet" onClick={onCancel}>
                Cancel
              </Button>
            )}
          </div>
          {check.isError && (
            <p role="alert" className="mt-2 text-xs text-danger">
              {check.error.message}
            </p>
          )}
        </section>
        <section aria-label="Queries of your version" className="@container min-w-0">
          <PaneLabel>Queries of your version</PaneLabel>
          {check.isPending && <p className="text-xs text-muted">Checking the rule…</p>}
          {!preview && !check.isPending && (
            <p className="text-xs leading-relaxed text-muted">
              Check the rule to see whether it passes the Athar checks and what each engine would
              search. Nothing is saved until you {saveLabel.toLowerCase()}; saving checks it too.
            </p>
          )}
          {preview && engines && (
            <div className="space-y-2">
              <p className={cn("text-xs", preview.verify.ok ? "text-ok" : "text-danger")}>
                {preview.verify.ok ? "Passes the Athar checks" : "Does not pass the Athar checks"} ·{" "}
                {preview.verify.tests_passed}/{preview.verify.tests} tests
              </p>
              {preview.verify.problems.length > 0 && (
                <ul className="list-disc pl-4 text-xs text-warn">
                  {preview.verify.problems.map((p, i) => (
                    <li key={i}>
                      {p.severity}: {p.message}
                    </li>
                  ))}
                </ul>
              )}
              {preview.untrusted_fields.length > 0 && (
                <p className="text-xs text-warn">
                  Text fields that look like instructions: {preview.untrusted_fields.join(", ")}.
                </p>
              )}
              {preview.counts === null && (
                <p className="text-xs text-muted">Shodan is not configured: no free count.</p>
              )}
              <EngineQueries engines={engines} breadth={preview.breadth} />
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
