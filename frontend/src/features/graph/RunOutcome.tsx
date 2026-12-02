import { useMutation, useQuery } from "@tanstack/react-query";
import { Check, Copy, Hash, Target } from "lucide-react";
import { useState } from "react";
import {
  outcomeApi,
  queryApi,
  type Confidence,
  type OutcomeCluster,
  type ToolRule,
} from "../../api/client";
import { Button } from "../../components/ui/button";
import { abbreviate } from "../../lib/entities";
import { AtharRules, FidelityBadge } from "../athar/AtharRuleCard";
import { BREADTH_LABEL, BREADTH_STYLE } from "../athar/labels";
import { RuleFeedback, RunReview } from "../feedback/Feedback";
import { cn } from "../../lib/utils";

const TOOL_LABEL: Record<ToolRule["tool"], string> = {
  shodan: "Shodan",
  censys: "Censys",
  modat: "Modat",
  netlas: "Netlas",
  zoomeye: "ZoomEye",
  fofa: "FOFA",
  virustotal: "VirusTotal",
  urlscan: "urlscan",
};

const CONFIDENCE_STYLE: Record<Confidence, string> = {
  high: "text-ok border-ok/40",
  moderate: "text-trace border-trace/40",
  low: "text-muted border-seam-strong",
};

const TRAIT_LABEL: Record<string, string> = {
  banner_hash: "banner hash",
  http_body_hash: "page hash",
  http_headers_fp: "headers hash",
  favicon_mmh3: "favicon",
  cert_cn: "certificate CN",
  http_header: "header",
  cert_org: "certificate O",
  cert_ou: "certificate OU",
  jarm: "JARM",
  x509_certificate: "certificate",
};

/**
 * Run outcome statement (T1.30): what a finished run concluded, i.e. the clusters the scoring
 * engine found and a candidate hunting rule per tool. Every string is plain text (never HTML);
 * clusters and confidence come from the rules, never from an LLM.
 */
export function RunOutcomeCard({ caseId, runId }: { caseId: string; runId: string }) {
  const outcome = useQuery({
    queryKey: ["outcome", caseId, runId],
    queryFn: () => outcomeApi.get(caseId, runId),
  });
  if (outcome.isPending)
    return <p className="px-4 pb-2 text-xs text-muted">Reading the outcome…</p>;
  if (outcome.isError)
    return (
      <p role="alert" className="px-4 pb-2 text-xs text-danger">
        {outcome.error.message}
      </p>
    );
  const clusters = outcome.data.clusters;
  return (
    <section
      aria-label="Run outcome"
      className="mx-4 mb-2 max-h-[45vh] overflow-y-auto rounded-[3px] border border-seam px-2.5 py-2"
    >
      <h4 className="flex items-center gap-1.5 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
        <Target size={12} aria-hidden /> Outcome
      </h4>
      {clusters.length === 0 ? (
        <p className="mt-1 text-xs text-muted">
          No cluster yet: the links found so far are not strong enough to group servers.
        </p>
      ) : (
        clusters.map((c) => (
          <ClusterOutcome key={c.key} caseId={caseId} runId={runId} cluster={c} />
        ))
      )}
      {/* T1.35: the analyst's verdict; the decisive trait is picked among the clusters' traits. */}
      <RunReview
        caseId={caseId}
        runId={runId}
        decisiveOptions={clusters.flatMap((c) =>
          c.traits.map((t) => ({
            id: t.entity_id,
            label: `${c.cluster_id} · ${TRAIT_LABEL[t.type] ?? t.type} ${abbreviate(t.value, 40)}`,
          })),
        )}
      />
    </section>
  );
}

function ClusterOutcome({
  caseId,
  runId,
  cluster,
}: {
  caseId: string;
  runId: string;
  cluster: OutcomeCluster;
}) {
  const traits = cluster.traits.map((t) => TRAIT_LABEL[t.type] ?? t.type);
  // The Shodan count speaks for every tool's rule: they are built from the same traits.
  const breadth = cluster.rules.find((r) => r.tool === "shodan")?.count;
  const repeats = cluster.repeats.join(", ");
  return (
    <div className="mt-2 border-t border-seam pt-2 first-of-type:border-t-0 first-of-type:pt-0">
      <p className="flex flex-wrap items-baseline gap-1.5 text-xs">
        <span className="font-mono font-semibold">{cluster.cluster_id}</span>
        <span
          className={cn(
            "rounded-[2px] border px-1 text-[0.6875rem]",
            CONFIDENCE_STYLE[cluster.confidence],
          )}
        >
          {cluster.confidence}
        </span>
        <span>
          Cluster identified: {cluster.hosts} {cluster.hosts === 1 ? "host" : "hosts"},{" "}
          {cluster.members} members
          {cluster.new_members !== null && ` (${cluster.new_members} new in this run)`}.
        </span>
      </p>
      {cluster.rules.length === 0 && repeats ? (
        <p className="mt-1 text-xs text-muted">
          Same hunting rule as {repeats}: its hosts share the same fingerprints.
        </p>
      ) : cluster.rules.length === 0 ? (
        <p className="mt-1 text-xs text-muted">
          No hunting rule: its hosts share no fingerprint that a search engine indexes.
        </p>
      ) : (
        <>
          <p className="mt-1 text-xs text-muted">
            Potential hunting rule from the traits its hosts share: {traits.slice(0, 3).join(", ")}
            {traits.length > 3 && ` (+${traits.length - 3} more)`}.
          </p>
          {breadth && (
            <p className="mt-1 flex flex-wrap items-baseline gap-1.5 text-xs">
              <span
                className={cn(
                  "rounded-[2px] border px-1 text-[0.6875rem]",
                  BREADTH_STYLE[breadth.breadth],
                )}
              >
                {BREADTH_LABEL[breadth.breadth]}
              </span>
              <span className={breadth.breadth === "too_broad" ? "text-danger" : "text-muted"}>
                Shodan count (free): {breadth.note}
              </span>
            </p>
          )}
          {repeats && (
            <p className="mt-1 text-xs text-muted">
              The other tools' rules are the same as {repeats}'s.
            </p>
          )}
          <AtharRules rules={cluster.athar} />
          {cluster.athar && cluster.athar.length > 0 && (
            <p className="mt-1 text-[0.6875rem] text-faint">
              Validate or edit these rules in the case&apos;s Rules tab.
            </p>
          )}
          {cluster.athar && cluster.athar.length > 0 && (
            <p className="mt-1.5 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
              Rules per engine
            </p>
          )}
          <ul className="mt-1 space-y-1.5">
            {cluster.rules.map((rule) => (
              <RuleRow
                key={rule.tool}
                caseId={caseId}
                rule={rule}
                footer={
                  rule.query !== null ? (
                    <RuleFeedback
                      caseId={caseId}
                      runId={runId}
                      rule={{ tool: rule.tool, query: rule.query, clauses: rule.clauses }}
                    />
                  ) : null
                }
              />
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

/** What a rule row needs: run outcomes and code analyses both provide it. */
export type RowRule = Pick<
  ToolRule,
  "tool" | "query" | "clauses" | "missing" | "coverage" | "note" | "fidelity" | "same_service"
>;

/** One tool's rule: copy and free Shodan count. Rules are validated in the Rules tab (T2.29). */
export function RuleRow({
  caseId,
  rule,
  detail,
  footer,
}: {
  caseId: string;
  rule: RowRule;
  /** T1.35: the analyst's rating of this rule (run outcomes only). */
  footer?: React.ReactNode;
  /** Plain-text context under the tool's name (e.g. the file a code-analysis rule comes from). */
  detail?: string | null;
}) {
  const [copied, setCopied] = useState(false);
  const count = useMutation({
    mutationFn: () =>
      queryApi.preview(caseId, {
        query: { source: "shodan", clauses: rule.clauses, facets: [] },
      }),
  });
  return (
    <li className="text-xs">
      <div className="flex items-baseline gap-1.5">
        <span className="w-16 shrink-0 font-semibold">{TOOL_LABEL[rule.tool]}</span>
        {rule.query !== null && rule.fidelity && <FidelityBadge fidelity={rule.fidelity} />}
        {rule.coverage === "partial" && (
          <span
            className="text-[0.6875rem] text-warn"
            title={`No ${TOOL_LABEL[rule.tool]} field for: ${rule.missing.join(", ")}`}
          >
            partial
          </span>
        )}
        {rule.query !== null && (
          <span className="ml-auto flex items-center gap-0.5">
            {rule.tool === "shodan" && (
              <Button
                size="sm"
                variant="quiet"
                disabled={count.isPending}
                onClick={() => count.mutate()}
                title="Free Shodan count (no credit)"
              >
                <Hash size={12} aria-hidden />
                {count.data ? (count.data.total ?? "?") : "Count"}
              </Button>
            )}
            <Button
              size="sm"
              variant="quiet"
              aria-label={`Copy the ${TOOL_LABEL[rule.tool]} rule`}
              onClick={() =>
                void navigator.clipboard?.writeText(rule.query ?? "").then(() => {
                  setCopied(true);
                  window.setTimeout(() => setCopied(false), 1200);
                })
              }
            >
              {copied ? <Check size={12} aria-hidden /> : <Copy size={12} aria-hidden />}
            </Button>
          </span>
        )}
      </div>
      {detail && <p className="mt-0.5 font-mono text-[0.6875rem] break-all text-faint">{detail}</p>}
      {rule.query !== null ? (
        <code className="mt-0.5 block rounded-[2px] bg-raised px-1.5 py-1 font-mono text-[0.6875rem] break-all">
          {rule.query}
        </code>
      ) : (
        <p className="text-muted">{rule.note || "No field for these fingerprints."}</p>
      )}
      {rule.query !== null && rule.note && (
        <p className="mt-0.5 text-[0.6875rem] text-faint">{rule.note}</p>
      )}
      {count.isError && (
        <p role="alert" className="mt-0.5 text-[0.6875rem] text-danger">
          {count.error.message}
        </p>
      )}
      {count.data && <p className="mt-0.5 text-[0.6875rem] text-muted">{count.data.reason}</p>}
      {footer}
    </li>
  );
}
