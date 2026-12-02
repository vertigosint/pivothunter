import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Hash, Plus, RotateCcw } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  ATHAR_ENGINES,
  rulesApi,
  type AtharFidelity,
  type CaseKind,
  type CaseRules,
  type CountEngine,
  type EngineCount,
} from "../../api/client";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import { Select } from "../cases/fields";
import {
  BREADTH_LABEL,
  BREADTH_STYLE,
  ENGINE_CODE,
  ENGINE_LABEL,
  countUnit,
} from "../athar/labels";
import { RuleDetail, RuleEditor } from "./RuleDetail";
import {
  ORDER_HELP,
  ORDER_LABEL,
  buildItems,
  conditionKey,
  conditionName,
  conditionUse,
  conditionValue,
  conditionsOf,
  countOf,
  countPlan,
  countReading,
  engineCountsOf,
  engineTotal,
  isCounted,
  isUpperBound,
  sortItems,
  type ProposalCounts,
  type RuleCount,
  type RuleItem,
  type RuleOrder,
} from "./model";

/** A rule to open, asked from another tab: a proposal key or a validated rule's id. */
export type RuleFocus = { target: string; nonce: number };

const NEW = "new";
const SHOWN_CONDITIONS = 3;

/** Counts of proposals live in the query cache: they survive a tab change, not a reload. */
function useProposalCounts(caseId: string) {
  const queryClient = useQueryClient();
  const queryKey = useMemo(() => ["rule-proposal-counts", caseId], [caseId]);
  const counts = useQuery<ProposalCounts>({
    queryKey,
    queryFn: () => ({}),
    initialData: {},
    staleTime: Infinity,
    gcTime: Infinity,
  }).data;
  // A count is added to the ones already made for the same text; a new text starts over.
  const put = (uid: string, yaml: string, made: { shodan?: RuleCount; engine?: EngineCount }) =>
    queryClient.setQueryData<ProposalCounts>(queryKey, (prev) => {
      const kept = prev?.[uid];
      const base = kept && kept.yaml === yaml ? kept : { yaml, shodan: null, engines: {} };
      return {
        ...prev,
        [uid]: {
          yaml,
          shodan: made.shodan ?? base.shodan,
          engines: made.engine
            ? { ...base.engines, [made.engine.engine]: made.engine }
            : base.engines,
        },
      };
    });
  return [counts, put] as const;
}

/**
 * The case's rules (T2.29, ADR-0017; laid out by T2.32): what TIA proposes, built by code from
 * the case's code analyses or clusters, and what the analyst validated. The list tells the rules
 * apart by what each one matches; the detail shows the rule's text and every engine's query.
 * TIA never runs a rule. Rule text may hold third-party values: plain text only.
 */
export function RulesPanel({
  caseId,
  kind,
  focus,
}: {
  caseId: string;
  kind: CaseKind;
  focus?: RuleFocus | null;
}) {
  const queryClient = useQueryClient();
  const rules = useQuery({ queryKey: ["rules", caseId], queryFn: () => rulesApi.list(caseId) });
  const data = rules.data;
  const [counts, putCount] = useProposalCounts(caseId);
  const [order, setOrder] = useState<RuleOrder>("suggested");
  const [selected, setSelected] = useState<string | null>(null);
  const [progress, setProgress] = useState<string | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  // T2.33: where "Count" counts. Shodan (free) until the analyst picks another engine; the
  // preferred provider of the settings is named in the list, never picked for them.
  const [countOn, setCountOn] = useState<CountEngine>("shodan");
  const [confirm, setConfirm] = useState<RuleItem[] | null>(null);
  const countEngines = useMemo(() => data?.count_engines ?? [], [data]);
  const pickable = countEngines.filter((e) => e.enabled);
  const picked = pickable.find((e) => e.name === countOn) ?? null;
  const paid = picked && !picked.free ? picked : null;
  // Read from the state, not from `paid`: the picked engine is that one by construction.
  const on: CountEngine = paid ? countOn : "shodan";
  const left =
    paid && paid.daily_limit !== null && paid.used_today !== null
      ? Math.max(0, paid.daily_limit - paid.used_today)
      : null;

  const items = useMemo(() => (data ? buildItems(data) : []), [data]);
  const use = useMemo(() => conditionUse(items), [items]);
  const validated = useMemo(
    () =>
      sortItems(
        items.filter((i) => i.state === "validated"),
        order,
        counts,
        on,
      ),
    [items, order, counts, on],
  );
  const proposed = useMemo(
    () =>
      sortItems(
        items.filter((i) => i.state === "proposed"),
        order,
        counts,
        on,
      ),
    [items, order, counts, on],
  );

  // Another tab asked for one rule: open it once the list holds it.
  const [seen, setSeen] = useState(0);
  if (focus && focus.nonce !== seen && items.length > 0) {
    setSeen(focus.nonce);
    const hit = items.find((i) => i.proposal?.key === focus.target || i.rule?.id === focus.target);
    if (hit) setSelected(hit.uid);
  }

  const visible = [...validated, ...proposed];
  const current =
    selected === NEW ? null : (visible.find((i) => i.uid === selected) ?? visible.at(0) ?? null);

  const currentUid = current?.uid ?? null;
  useEffect(() => {
    if (!currentUid) return;
    const row = listRef.current?.querySelector(`[data-uid="${CSS.escape(currentUid)}"]`);
    row?.scrollIntoView({ block: "nearest" });
  }, [currentUid]);

  const refresh = () => queryClient.invalidateQueries({ queryKey: ["rules", caseId] });
  /** One count on the picked engine; true when the listing must be read again. */
  const countOne = async (item: RuleItem, confirmed: boolean): Promise<boolean> => {
    if (paid) {
      const asked = { engine: paid.name, confirm_credits: confirmed };
      if (item.rule) {
        await rulesApi.count(item.rule.id, asked);
      } else {
        const preview = await rulesApi.preview(caseId, item.yaml, true, asked);
        if (preview.engine_counts) {
          putCount(item.uid, item.yaml, { engine: preview.engine_counts });
        }
      }
      return true; // the listing says what is left of today's cap
    }
    if (item.rule) {
      await rulesApi.count(item.rule.id);
      return true;
    }
    const preview = await rulesApi.preview(caseId, item.yaml, true);
    if (!preview.counts) throw new Error("Shodan is not configured: no free count.");
    putCount(item.uid, item.yaml, {
      shodan: {
        totals: preview.counts,
        breadth: preview.breadth ?? null,
        at: new Date().toISOString(),
      },
    });
    return false;
  };
  const countItem = async (item: RuleItem, confirmed = false) => {
    try {
      if (await countOne(item, confirmed)) await refresh();
    } catch (error) {
      if (paid) await refresh(); // a refused count may still have spent a request
      throw error;
    }
  };
  const countsSuperset = paid?.counts_superset ?? true;
  const countable = visible.filter((i) => countPlan(i, on, countsSuperset).refused === null);
  const uncounted = countable.filter((i) => !isCounted(i, counts, on));
  const requests = (targets: RuleItem[]) =>
    targets.reduce((sum, i) => sum + countPlan(i, on, countsSuperset).requests, 0);
  const bounds = (targets: RuleItem[]) =>
    targets.filter((i) => countPlan(i, on, countsSuperset).upperBound).length;
  const countAll = useMutation({
    mutationFn: async ({ targets, confirmed }: { targets: RuleItem[]; confirmed: boolean }) => {
      let stale = false;
      try {
        for (const [index, item] of targets.entries()) {
          setProgress(`${index + 1}/${targets.length}`);
          stale = (await countOne(item, confirmed)) || stale;
        }
      } finally {
        if (stale || paid) await refresh();
      }
    },
    onSettled: () => setProgress(null),
  });
  const countAllButton = (
    <Button
      size="sm"
      variant="outline"
      disabled={countAll.isPending || uncounted.length === 0 || confirm !== null}
      // A paid engine is confirmed with its cost in words first; Shodan's count is free.
      onClick={() =>
        paid ? setConfirm(uncounted) : countAll.mutate({ targets: uncounted, confirmed: false })
      }
      title={
        countable.length === 0
          ? `No listed rule has a query to count on ${ENGINE_LABEL[on]}`
          : uncounted.length === 0
            ? `Every rule that can be counted on ${ENGINE_LABEL[on]} is counted`
            : paid
              ? `Count ${uncounted.length} rule(s) on ${ENGINE_LABEL[on]}: ${requests(uncounted)} queries, ${paid.cost} each (asks you to confirm)`
              : `Free Shodan count of ${uncounted.length} rule(s): no credit, about a second per query`
      }
    >
      <Hash size={12} aria-hidden />
      {progress ? `Counting ${progress}` : "Count all"}
    </Button>
  );

  const onKeyDown = (event: React.KeyboardEvent) => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    const rows = [...(listRef.current?.querySelectorAll<HTMLElement>("[data-uid]") ?? [])];
    const at = rows.findIndex((r) => r === document.activeElement);
    if (at === -1) return;
    const next = rows[at + (event.key === "ArrowDown" ? 1 : -1)] as HTMLElement | undefined;
    if (!next) return;
    event.preventDefault();
    next.focus();
    setSelected(next.dataset.uid ?? null);
  };

  return (
    <div className="@container flex min-h-0 flex-1 flex-col">
      <div className="min-h-0 flex-1 overflow-y-auto @3xl:grid @3xl:grid-cols-[minmax(17rem,22rem)_minmax(0,1fr)] @3xl:grid-rows-[minmax(0,1fr)] @3xl:overflow-hidden">
        <aside
          aria-label="Rules of this case"
          className="flex max-h-[26rem] min-h-0 flex-col border-b border-seam bg-panel @3xl:max-h-none @3xl:border-r @3xl:border-b-0"
        >
          <div className="space-y-2 border-b border-seam px-3 py-2.5">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold">Rules</h2>
              {data && (
                <span className="font-mono text-[0.6875rem] text-muted">
                  {data.validated.length} validated · {data.proposed.length} proposed
                </span>
              )}
              <Button
                size="sm"
                variant="quiet"
                className="ml-auto"
                aria-pressed={selected === NEW}
                onClick={() => setSelected(NEW)}
                title="Paste or write your own Athar rule"
              >
                <Plus size={13} aria-hidden /> Bring a rule
              </Button>
            </div>
            <p className="text-[0.6875rem] leading-relaxed text-muted">
              Athar rules written by code from{" "}
              {kind === "framework" ? "this case's code analyses" : "this case's clusters"}; the
              ones you validate are what the case produces
              {kind === "framework" ? ", and what trends cases read" : ""}. PivotHunter never runs a
              rule.
            </p>
            {visible.length > 1 && (
              <div className="flex items-center gap-1.5">
                <label className="sr-only" htmlFor={`rules-order-${caseId}`}>
                  Order of the rules
                </label>
                <Select
                  id={`rules-order-${caseId}`}
                  value={order}
                  onChange={(e) => setOrder(e.target.value as RuleOrder)}
                  title={ORDER_HELP[order]}
                  className="h-7 min-w-0 flex-1 text-[0.8125rem]"
                >
                  {(Object.keys(ORDER_LABEL) as RuleOrder[]).map((o) => (
                    <option key={o} value={o}>
                      {o === "count" ? `${ORDER_LABEL.count} ${ENGINE_LABEL[on]}` : ORDER_LABEL[o]}
                    </option>
                  ))}
                </Select>
                {pickable.length < 2 && countAllButton}
              </div>
            )}
            {pickable.length > 1 && visible.length > 0 && (
              <div className="flex items-center gap-1.5">
                <label
                  htmlFor={`rules-count-on-${caseId}`}
                  className="shrink-0 text-[0.6875rem] text-muted"
                >
                  Count on
                </label>
                <Select
                  id={`rules-count-on-${caseId}`}
                  value={on}
                  disabled={countAll.isPending}
                  onChange={(e) => {
                    setCountOn(e.target.value as CountEngine);
                    setConfirm(null);
                  }}
                  title="Where Count and Count all count. Shodan's count is free; another engine is asked only when you pick it here, never by itself."
                  className="h-7 min-w-0 flex-1 text-[0.8125rem]"
                >
                  {countEngines.map((e) => (
                    <option key={e.name} value={e.name} disabled={!e.enabled}>
                      {ENGINE_LABEL[e.name]}
                      {e.free ? " (free)" : ""}
                      {e.preferred ? ", preferred provider" : ""}
                      {e.enabled ? "" : " (no API key)"}
                    </option>
                  ))}
                </Select>
                {visible.length > 1 && countAllButton}
              </div>
            )}
            {paid && (
              <p className="text-[0.6875rem] leading-relaxed text-muted">
                On {ENGINE_LABEL[on]} each query costs {paid.cost}
                {left !== null && paid.daily_limit !== null
                  ? `; ${left} of ${paid.daily_limit} requests left today (UTC)`
                  : ""}
                . It counts {paid.unit}, only when you ask.
              </p>
            )}
            {confirm && paid && (
              <div
                role="group"
                aria-label={`Confirm the count on ${ENGINE_LABEL[on]}`}
                className="rounded-[3px] border border-seam-strong px-2 py-1.5 text-[0.6875rem] leading-relaxed"
              >
                <p>
                  Count {confirm.length} {confirm.length === 1 ? "rule" : "rules"} on{" "}
                  {ENGINE_LABEL[on]}: {requests(confirm)}{" "}
                  {requests(confirm) === 1 ? "query" : "queries"}, {paid.cost} each.
                  {bounds(confirm) > 0 &&
                    ` For ${bounds(confirm)} of them the ${ENGINE_LABEL[on]} query is broader than the rule (superset): that count is an upper bound.`}
                </p>
                <div className="mt-1 flex gap-1.5">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      setConfirm(null);
                      countAll.mutate({ targets: confirm, confirmed: true });
                    }}
                  >
                    Count on {ENGINE_LABEL[on]}
                  </Button>
                  <Button size="sm" variant="quiet" onClick={() => setConfirm(null)}>
                    Cancel
                  </Button>
                </div>
              </div>
            )}
            {countAll.isError && (
              <p role="alert" className="text-[0.6875rem] text-danger">
                {countAll.error.message}
              </p>
            )}
          </div>
          <div
            ref={listRef}
            className="min-h-0 flex-1 overflow-y-auto"
            role="presentation"
            onKeyDown={onKeyDown}
          >
            {rules.isPending && <p className="px-3 py-3 text-sm text-muted">Loading the rules…</p>}
            {rules.isError && (
              <p role="alert" className="px-3 py-3 text-sm text-danger">
                {rules.error.message}
              </p>
            )}
            {data && (
              <>
                <Group
                  title="Validated"
                  items={validated}
                  empty="No rule validated yet. Validate a proposal, or bring your own rule."
                  render={(item) => (
                    <Row
                      key={item.uid}
                      item={item}
                      current={current?.uid === item.uid}
                      use={use}
                      alone={items.length < 2}
                      count={countOf(item, counts)}
                      engineCount={paid ? engineCountsOf(item, counts)[paid.name] : undefined}
                      onSelect={setSelected}
                    />
                  )}
                />
                <Group
                  title="Proposed by PivotHunter"
                  items={proposed}
                  empty={emptyProposals(data, kind)}
                  render={(item) => (
                    <Row
                      key={item.uid}
                      item={item}
                      current={current?.uid === item.uid}
                      use={use}
                      alone={items.length < 2}
                      count={countOf(item, counts)}
                      engineCount={paid ? engineCountsOf(item, counts)[paid.name] : undefined}
                      onSelect={setSelected}
                    />
                  )}
                />
                {(data.too_broad?.length ?? 0) > 0 && <TooBroad items={data.too_broad ?? []} />}
                {data.dismissed.length > 0 && <Dismissed caseId={caseId} items={data.dismissed} />}
              </>
            )}
          </div>
        </aside>
        <div className="min-h-0 @3xl:overflow-y-auto">
          {selected === NEW ? (
            <BringYourOwn caseId={caseId} onSaved={(id) => setSelected(`v:${id}`)} />
          ) : current ? (
            <RuleDetail
              key={current.uid}
              caseId={caseId}
              item={current}
              count={countOf(current, counts)}
              engineCounts={engineCountsOf(current, counts)}
              countOn={paid}
              onCount={countItem}
              onSelect={setSelected}
            />
          ) : data ? (
            <div className="max-w-[65ch] p-6">
              <h3 className="text-sm font-semibold">No rule in this case yet</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-muted">
                {kind === "framework"
                  ? "Analyse a repository in the Frameworks tab: PivotHunter writes one family rule and its variants from the values it can point to in the code. They appear here to review, edit and validate."
                  : "Rules come from clusters: pivot from the seeds until strong links group servers. PivotHunter then writes one rule per service the cluster's hosts share, and it appears here to review, edit and validate."}{" "}
                You can also bring a rule of your own.
              </p>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

/** T2.25.j: cluster rules TIA does not propose, with the free Shodan counts that say why. */
function TooBroad({ items }: { items: NonNullable<CaseRules["too_broad"]> }) {
  return (
    <section aria-label="Not proposed: too broad">
      <GroupTitle count={items.length}>Not proposed: too broad</GroupTitle>
      <ul>
        {items.map((item) => {
          const totals = (item.counts ?? []).filter((t): t is number => typeof t === "number");
          return (
            <li
              key={item.key}
              className="border-b border-seam px-3 py-2 text-xs leading-relaxed text-muted"
            >
              <span className="text-ink">{item.title}</span>
              <br />
              {totals.length > 0
                ? `${totals.map((t) => t.toLocaleString("en")).join(" / ")} hosts on Shodan (free count): a shared template, not one operator.`
                : "Above the prevalence threshold on Shodan: a shared template, not one operator."}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** Why "Proposed by TIA" is empty: only what the backend counted, never a guess. */
function emptyProposals(data: CaseRules, kind: CaseKind): string {
  const hidden = data.hidden_duplicates ?? 0;
  const dismissed = data.dismissed.length;
  if (hidden > 0 && dismissed > 0) {
    return "The remaining proposals are already validated (named on those rules) or dismissed (see below).";
  }
  if (hidden > 0) {
    return "Every rule PivotHunter proposes is already validated (named on those rules).";
  }
  if ((data.too_broad?.length ?? 0) > 0) {
    return "No open proposal: the cluster rules PivotHunter wrote match too many hosts (listed below).";
  }
  if (dismissed > 0) {
    return "No open proposal: the others were validated or dismissed (see below).";
  }
  return kind === "framework"
    ? "No proposal: analyse a repository in the Frameworks tab (a repository judged not offensive proposes none)."
    : "No proposal: rules come from clusters. Pivot from the seeds until strong links form one.";
}

function GroupTitle({ children, count }: { children: React.ReactNode; count: number }) {
  return (
    <h3 className="border-b border-seam bg-ground px-3 py-1 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
      {children} <span className="font-mono font-normal">{count}</span>
    </h3>
  );
}

function Group({
  title,
  items,
  empty,
  render,
}: {
  title: string;
  items: RuleItem[];
  empty: string;
  render: (item: RuleItem) => React.ReactNode;
}) {
  return (
    <section aria-label={title}>
      <GroupTitle count={items.length}>{title}</GroupTitle>
      {items.length === 0 ? (
        <p className="border-b border-seam px-3 py-2.5 text-xs leading-relaxed text-muted">
          {empty}
        </p>
      ) : (
        <ul>{items.map(render)}</ul>
      )}
    </section>
  );
}

// Beyond its hue each fidelity has a form of its own: weight for exact, a strike for none.
const STRIP: Record<AtharFidelity, string> = {
  exact: "font-bold text-ok",
  approximate: "text-ink",
  superset: "text-warn",
  partial: "text-warn",
  unsupported: "text-faint line-through",
};

function EngineStrip({ item }: { item: RuleItem }) {
  const engines = ATHAR_ENGINES.filter((e) => item.engines[e] !== undefined);
  if (engines.length === 0) return null;
  const words = engines
    .map((e) => `${ENGINE_LABEL[e]} ${item.engines[e]?.fidelity ?? "unsupported"}`)
    .join(", ");
  return (
    <span
      role="img"
      aria-label={`Engine fidelity: ${words}`}
      title={`Engine fidelity: ${words}`}
      className="flex shrink-0 gap-1 font-mono text-[0.625rem]"
    >
      {engines.map((e) => (
        <span key={e} aria-hidden className={STRIP[item.engines[e]?.fidelity ?? "unsupported"]}>
          {ENGINE_CODE[e]}
        </span>
      ))}
    </span>
  );
}

const KIND_LABEL = { family: "family rule", variant: "variant", service: "one service" } as const;

function Row({
  item,
  current,
  use,
  alone,
  count,
  engineCount,
  onSelect,
}: {
  item: RuleItem;
  current: boolean;
  /** In how many listed rules each condition appears. */
  use: Map<string, number>;
  /** The only rule listed: nothing to tell it apart from. */
  alone: boolean;
  count: RuleCount | null;
  /** The count on the engine picked under "Count on", when it is not Shodan. */
  engineCount?: EngineCount;
  onSelect: (uid: string) => void;
}) {
  const conditions = conditionsOf(item.summary);
  const onEngine = engineCount ? engineTotal(engineCount) : null;
  const atMost = engineCount ? isUpperBound(engineCount) : false;
  const shared = (key: string) => !alone && (use.get(key) ?? 1) > 1;
  // What sets this rule apart first: a condition no other listed rule holds.
  const ordered = [
    ...conditions.filter((c) => !shared(conditionKey(c))),
    ...conditions.filter((c) => shared(conditionKey(c))),
  ];
  const total = item.summary?.condition_count ?? conditions.length;
  const more = total - Math.min(ordered.length, SHOWN_CONDITIONS);
  const reading = count ? countReading(count) : null;
  const context = item.context;
  return (
    <li>
      <button
        type="button"
        data-uid={item.uid}
        aria-current={current ? "true" : undefined}
        onClick={() => onSelect(item.uid)}
        className={cn(
          "block w-full border-b border-seam px-3 py-2 text-left transition-colors hover:bg-raised",
          current && "bg-trace-soft shadow-[inset_1px_0_0_var(--trace)]",
        )}
      >
        <span className="flex items-baseline gap-2">
          <span className="min-w-0 flex-1 truncate text-[0.8125rem] font-medium" title={item.title}>
            {context?.kind === "cluster" && (
              <span className="font-mono text-muted">{context.cluster_id} · </span>
            )}
            {item.short}
          </span>
          {reading?.breadth && (
            <span
              className={cn(
                "shrink-0 rounded-[2px] border px-1 text-[0.6875rem]",
                BREADTH_STYLE[reading.breadth],
              )}
              title={`Free Shodan count${reading.queries > 1 ? `, summed over ${reading.queries} queries (a host may count twice); the reading is the broadest query's` : ""}`}
            >
              {reading.total !== null && reading.total > 0 && (
                <span className="font-mono">{reading.total.toLocaleString()} </span>
              )}
              {BREADTH_LABEL[reading.breadth]}
            </span>
          )}
        </span>
        {item.summary && (
          <span className="mt-1 block space-y-px font-mono text-[0.6875rem] leading-snug">
            {item.summary.selection_count > 1 && (
              <span className="block font-sans text-faint">
                any of {item.summary.selection_count} alternatives
              </span>
            )}
            {ordered.slice(0, SHOWN_CONDITIONS).map((c) => {
              const key = conditionKey(c);
              const others = (use.get(key) ?? 1) - 1;
              return (
                <span key={key} className="flex gap-1.5">
                  <span className="shrink-0 text-muted">{conditionName(c)}</span>
                  <span
                    className={cn("min-w-0 truncate", shared(key) ? "text-faint" : "text-ink")}
                    title={
                      shared(key)
                        ? `${conditionValue(c)} (also in ${others} other ${others === 1 ? "rule" : "rules"})`
                        : conditionValue(c)
                    }
                  >
                    {conditionValue(c)}
                  </span>
                </span>
              );
            })}
            {more > 0 && (
              <span className="block font-sans text-faint">
                +{more} more {more === 1 ? "condition" : "conditions"}
              </span>
            )}
          </span>
        )}
        <span className="mt-1.5 flex items-center gap-2 text-[0.6875rem] text-muted">
          <span className="flex min-w-0 flex-1 flex-wrap items-center gap-x-1.5">
            {context?.kind === "cluster" && (
              <span title="The cluster's confidence is computed by the scoring rules (indicative)">
                {context.confidence} confidence · {context.hosts}{" "}
                {context.hosts === 1 ? "host" : "hosts"}
              </span>
            )}
            {context?.kind === "code_analysis" && item.kind && <span>{KIND_LABEL[item.kind]}</span>}
            {!context && item.rule && <span>version {item.rule.version}</span>}
            {engineCount && (
              <span
                title={`Asked on this engine; indicative. The sum of the rule's alternatives.${atMost ? " At most: the engine's query is broader than the rule (superset)." : ""}`}
              >
                {ENGINE_LABEL[engineCount.engine]}:{" "}
                {onEngine === null ? (
                  "no answer"
                ) : (
                  <>
                    {atMost && "at most "}
                    <span className="font-mono text-ink">{onEngine.toLocaleString()}</span>{" "}
                    {countUnit(onEngine, engineCount.unit)}
                  </>
                )}
              </span>
            )}
            {item.rule?.edited && <span className="text-warn">edited</span>}
            {!item.verified && <span className="text-danger">does not verify</span>}
          </span>
          <EngineStrip item={item} />
        </span>
      </button>
    </li>
  );
}

function BringYourOwn({ caseId, onSaved }: { caseId: string; onSaved: (id: string) => void }) {
  const queryClient = useQueryClient();
  const save = useMutation({
    mutationFn: (yaml: string) => rulesApi.validate(caseId, { yaml }),
    onSuccess: async (saved) => {
      await queryClient.invalidateQueries({ queryKey: ["rules", caseId] });
      onSaved(saved.id);
    },
  });
  return (
    <article aria-label="Bring your own rule" className="flex min-h-full flex-col">
      <header className="border-b border-seam bg-panel px-4 py-3">
        <h3 className="text-sm font-semibold">Bring your own rule</h3>
        <p className="mt-1 max-w-[75ch] text-xs leading-relaxed text-muted">
          Paste or write an Athar rule. It is checked like PivotHunter&apos;s own rules, then
          validated in this case.
        </p>
        {save.isError && (
          <p role="alert" className="mt-1.5 text-xs text-danger">
            {save.error.message}
          </p>
        )}
      </header>
      <RuleEditor
        caseId={caseId}
        initial=""
        saveLabel="Validate"
        pending={save.isPending}
        onSave={(yaml) => save.mutate(yaml)}
      />
    </article>
  );
}

function Dismissed({ caseId, items }: { caseId: string; items: { id: string; name: string }[] }) {
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const restore = useMutation({
    mutationFn: (id: string) => rulesApi.withdraw(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["rules", caseId] }),
  });
  return (
    <section aria-label="Dismissed proposals">
      <button
        type="button"
        className="flex w-full items-center gap-1 border-b border-seam bg-ground px-3 py-1 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase hover:text-ink"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        <ChevronDown
          size={12}
          aria-hidden
          className={cn("transition-transform", open ? "" : "-rotate-90")}
        />
        Dismissed <span className="font-mono font-normal">{items.length}</span>
      </button>
      {open && (
        <ul>
          {items.map((d) => (
            <li
              key={d.id}
              className="flex items-center gap-2 border-b border-seam px-3 py-1 text-xs"
            >
              <span className="min-w-0 flex-1 truncate text-muted" title={d.name}>
                {d.name}
              </span>
              <Button
                size="sm"
                variant="quiet"
                disabled={restore.isPending}
                onClick={() => restore.mutate(d.id)}
                title="Restore: the proposal comes back (if PivotHunter still proposes it)"
              >
                <RotateCcw size={12} aria-hidden /> Restore
              </Button>
            </li>
          ))}
          {restore.isError && (
            <li role="alert" className="px-3 py-1 text-xs text-danger">
              {restore.error.message}
            </li>
          )}
        </ul>
      )}
    </section>
  );
}
