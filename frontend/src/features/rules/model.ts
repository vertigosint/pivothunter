import {
  ATHAR_ENGINES,
  type AtharEngine,
  type AtharEngineView,
  type AtharRule,
  type CaseRule,
  type CaseRules,
  type CountEngine,
  type EngineCount,
  type ProposedRule,
  type RuleBreadth,
  type RuleCondition,
  type RuleContext,
  type RuleSummary,
} from "../../api/client";

/**
 * One row of the Rules tab (T2.32): a proposal or a validated rule under one shape, so the list
 * compares them with the same facts. Everything here is read from what the server sent; the
 * only judgement is the suggested order below.
 */
export type RuleItem = {
  /** Stable in the list: `p:<proposal key>` or `v:<rule id>`. */
  uid: string;
  state: "validated" | "proposed";
  title: string;
  /** The title without the prefix its siblings share (code-written), or the title. */
  short: string;
  yaml: string;
  verified: boolean;
  kind: AtharRule["kind"] | null;
  engines: Partial<Record<AtharEngine, AtharEngineView>>;
  summary: RuleSummary | null;
  context: RuleContext | null;
  proposal: ProposedRule | null;
  rule: CaseRule | null;
  /** Position in the server's answer: the tie-break of every order. */
  order: number;
};

/** A free Shodan count: kept on a validated rule, in memory for a proposal. */
export type RuleCount = {
  totals: (number | null)[];
  breadth: RuleBreadth[] | null;
  at: string | null;
};

/** Counts asked on other engines than Shodan (T2.33), by engine. */
export type EngineCounts = Partial<Record<CountEngine, EngineCount>>;

/** Counts of proposals, by row uid; `yaml` ties them to the text they were made for. */
export type ProposalCounts = Record<
  string,
  { yaml: string; shodan: RuleCount | null; engines: EngineCounts }
>;

export function buildItems(data: CaseRules): RuleItem[] {
  const validated = data.validated.map((rule, order): RuleItem => ({
    uid: `v:${rule.id}`,
    state: "validated",
    title: rule.name,
    // Still the proposal's title: the same short form as its siblings. A renamed rule keeps
    // the analyst's name.
    short:
      rule.context?.short && rule.name.endsWith(rule.context.short)
        ? rule.context.short
        : rule.name,
    yaml: rule.yaml ?? "",
    verified: rule.verify?.ok ?? false,
    kind: null,
    engines: rule.engines ?? {},
    summary: rule.summary ?? null,
    context: rule.context ?? null,
    proposal: null,
    rule,
    order,
  }));
  const proposed = data.proposed.map((proposal, order): RuleItem => ({
    uid: `p:${proposal.key}`,
    state: "proposed",
    title: proposal.title,
    short: proposal.context?.short || proposal.title,
    yaml: proposal.yaml,
    verified: proposal.verified,
    kind: proposal.kind,
    engines: proposal.engines,
    summary: proposal.summary ?? null,
    context: proposal.context ?? null,
    proposal,
    rule: null,
    order,
  }));
  return [...validated, ...proposed];
}

export function countOf(item: RuleItem, counts: ProposalCounts): RuleCount | null {
  if (item.rule) {
    const totals = item.rule.counts.totals;
    if (!totals || totals.length === 0) return null;
    return { totals, breadth: item.rule.counts.breadth ?? null, at: item.rule.counts.at ?? null };
  }
  const kept = counts[item.uid];
  return kept && kept.yaml === item.yaml ? kept.shodan : null;
}

/** The rule's counts on the other engines: kept on a validated rule, in memory for a proposal. */
export function engineCountsOf(item: RuleItem, counts: ProposalCounts): EngineCounts {
  if (item.rule) return item.rule.counts.engines ?? {};
  const kept = counts[item.uid];
  return kept && kept.yaml === item.yaml ? kept.engines : {};
}

/** A rule's total on one engine: its alternatives summed (a record may count twice). */
export function engineTotal(count: EngineCount): number | null {
  const known = count.rows.map((r) => r.total).filter((t): t is number => typeof t === "number");
  return known.length > 0 ? known.reduce((a, b) => a + b, 0) : null;
}

// The server sends at most this many alternatives per count (`MAX_BRANCHES`).
const MAX_COUNT_QUERIES = 8;

/**
 * Whether the rule can be counted on this engine, with how many requests, and whether the count
 * can only be an upper bound (a superset render). `countsSuperset` is the server's policy: when
 * it is off, a superset render is not counted at all.
 */
export function countPlan(
  item: RuleItem,
  engine: CountEngine,
  countsSuperset = true,
): { requests: number; refused: string | null; upperBound: boolean } {
  const view = item.engines[engine];
  if (!view || view.queries.length === 0) {
    return { requests: 0, refused: "no query on this engine", upperBound: false };
  }
  if (engine === "shodan") {
    return { requests: view.queries.length, refused: null, upperBound: false };
  }
  const upperBound = view.upper_bound === true;
  if (upperBound && !countsSuperset) {
    return {
      requests: 0,
      refused:
        "its query on this engine is a superset of the rule: the count would be larger than the rule's",
      upperBound,
    };
  }
  return {
    requests: Math.min(view.alternatives ?? view.queries.length, MAX_COUNT_QUERIES),
    refused: null,
    upperBound,
  };
}

/** A count that holds an upper bound: one of its alternatives was counted on a superset. */
export function isUpperBound(count: EngineCount): boolean {
  return count.rows.some((r) => r.upper_bound === true);
}

export function isCounted(item: RuleItem, counts: ProposalCounts, engine: CountEngine): boolean {
  return engine === "shodan"
    ? countOf(item, counts) !== null
    : engineCountsOf(item, counts)[engine] !== undefined;
}

// From broadest to "nothing indexed": the reading of a rule with several Shodan queries is its
// broadest one (the rule matches the union).
const BROADEST: RuleBreadth["breadth"][] = ["too_broad", "wide", "huntable", "none", "unknown"];

/** A rule's count on one line: the hosts over its Shodan queries and its broadest reading. */
export function countReading(count: RuleCount): {
  total: number | null;
  queries: number;
  breadth: RuleBreadth["breadth"] | null;
} {
  const known = count.totals.filter((t): t is number => typeof t === "number");
  const breadth = count.breadth
    ? (BROADEST.find((b) => count.breadth?.some((r) => r.breadth === b)) ?? null)
    : null;
  return {
    total: known.length > 0 ? known.reduce((a, b) => a + b, 0) : null,
    queries: count.totals.length,
    breadth,
  };
}

/** Every condition of a rule, flat, without repeats. */
export function conditionsOf(summary: RuleSummary | null): RuleCondition[] {
  if (!summary) return [];
  const seen = new Set<string>();
  const out: RuleCondition[] = [];
  for (const selection of summary.selections) {
    for (const alternative of selection.alternatives) {
      for (const condition of alternative) {
        const key = conditionKey(condition);
        if (!seen.has(key)) {
          seen.add(key);
          out.push(condition);
        }
      }
    }
  }
  return out;
}

export function conditionKey(c: RuleCondition): string {
  return JSON.stringify([c.field, c.modifiers, c.values, c.more]);
}

/** `http.title|contains`, as the rule writes it. */
export function conditionName(c: RuleCondition): string {
  return [c.field, ...c.modifiers].join("|");
}

export function conditionValue(c: RuleCondition): string {
  return c.values.join(", ") + (c.more > 0 ? `, +${c.more} more` : "");
}

/** In how many of the listed rules each condition appears: 1 means it sets its rule apart. */
export function conditionUse(items: RuleItem[]): Map<string, number> {
  const use = new Map<string, number>();
  for (const item of items) {
    for (const condition of conditionsOf(item.summary)) {
      const key = conditionKey(condition);
      use.set(key, (use.get(key) ?? 0) + 1);
    }
  }
  return use;
}

export function engineCoverage(item: RuleItem): { withQuery: number; exact: number } {
  let withQuery = 0;
  let exact = 0;
  for (const engine of ATHAR_ENGINES) {
    const view = item.engines[engine];
    if (view && view.queries.length > 0) withQuery++;
    if (view?.fidelity === "exact") exact++;
  }
  return { withQuery, exact };
}

export type RuleOrder = "suggested" | "count" | "conditions" | "engines" | "origin";

export const ORDER_LABEL: Record<RuleOrder, string> = {
  suggested: "Suggested order",
  // Completed with the engine picked under "Count on" (T2.33).
  count: "Narrowest on",
  conditions: "Most conditions",
  engines: "Best engine coverage",
  origin: "As produced",
};

export const ORDER_HELP: Record<RuleOrder, string> = {
  suggested:
    "Rules that pass the Athar checks first; then by Shodan breadth once counted (huntable, then wide, not counted, no host, too broad); then by the computed confidence and size of their cluster. Facts only: indicative, not a verdict. It reads Shodan's free count whatever engine you count on.",
  count:
    'By the count on the engine picked under "Count on", fewest first; rules with nothing indexed or no count come last.',
  conditions: "By the number of field conditions the rule holds.",
  engines: "By the number of engines the rule converts to, exact renders first.",
  origin: "The order PivotHunter produced them in: cluster by cluster, service by service.",
};

// (ANALYST TUNING, review queue #90) What the suggested order prefers. A count that fits one
// page is the strongest fact a rule can show; a rule matching nothing today, or everything, is
// the weakest; a rule not counted yet sits between them.
const BREADTH_RANK: Record<RuleBreadth["breadth"] | "uncounted", number> = {
  huntable: 0,
  wide: 1,
  uncounted: 2,
  unknown: 2,
  none: 3,
  too_broad: 4,
};
const CONFIDENCE_RANK = { high: 0, moderate: 1, low: 2 } as const;

function breadthRank(item: RuleItem, counts: ProposalCounts): number {
  const count = countOf(item, counts);
  const breadth = count ? countReading(count).breadth : null;
  return BREADTH_RANK[breadth ?? "uncounted"];
}

function confidenceRank(context: RuleContext | null): number {
  return context?.kind === "cluster" ? CONFIDENCE_RANK[context.confidence] : 1;
}

function hosts(context: RuleContext | null): number {
  return context?.kind === "cluster" ? context.hosts : 0;
}

function countKey(item: RuleItem, counts: ProposalCounts, engine: CountEngine): number {
  let total: number | null;
  if (engine === "shodan") {
    const count = countOf(item, counts);
    total = count ? countReading(count).total : null;
  } else {
    const count = engineCountsOf(item, counts)[engine];
    total = count ? engineTotal(count) : null;
  }
  if (total === null) return Number.POSITIVE_INFINITY;
  return total === 0 ? Number.MAX_SAFE_INTEGER : total;
}

export function sortItems(
  items: RuleItem[],
  order: RuleOrder,
  counts: ProposalCounts,
  engine: CountEngine = "shodan",
): RuleItem[] {
  const by: Record<RuleOrder, (a: RuleItem, b: RuleItem) => number> = {
    origin: () => 0,
    suggested: (a, b) =>
      Number(b.verified) - Number(a.verified) ||
      breadthRank(a, counts) - breadthRank(b, counts) ||
      confidenceRank(a.context) - confidenceRank(b.context) ||
      hosts(b.context) - hosts(a.context),
    count: (a, b) => {
      const [x, y] = [countKey(a, counts, engine), countKey(b, counts, engine)];
      return x === y ? 0 : x < y ? -1 : 1;
    },
    conditions: (a, b) => (b.summary?.condition_count ?? 0) - (a.summary?.condition_count ?? 0),
    engines: (a, b) => {
      const [x, y] = [engineCoverage(a), engineCoverage(b)];
      return y.withQuery - x.withQuery || y.exact - x.exact;
    },
  };
  return [...items].sort((a, b) => by[order](a, b) || a.order - b.order);
}
