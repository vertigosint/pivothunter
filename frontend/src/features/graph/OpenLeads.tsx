import { useQuery } from "@tanstack/react-query";
import { ListTodo } from "lucide-react";
import { graphApi, type OpenLead, type OpenLeads } from "../../api/client";
import { abbreviate } from "../../lib/entities";
import { cn } from "../../lib/utils";

const CLASS_STYLE: Record<OpenLead["class"], string> = {
  free: "text-ok border-ok/40",
  needs_credit: "text-trace border-trace/40",
  analyst_only: "text-warn border-warn/40",
  no_key: "text-muted border-seam-strong",
};

const CLASS_SHORT: Record<OpenLead["class"], string> = {
  free: "free",
  needs_credit: "needs a credit",
  analyst_only: "analyst only",
  no_key: "no key",
};

const CLASSES = ["free", "needs_credit", "analyst_only", "no_key"] as const;

/** The `open_leads` of a run's closing event, when it is the shape the engine writes. */
function readOpenLeads(value: unknown): OpenLeads | null {
  if (typeof value !== "object" || value === null) return null;
  const data = value as Partial<OpenLeads>;
  if (typeof data.total !== "number" || !Array.isArray(data.leads)) return null;
  return data as OpenLeads;
}

/**
 * Open leads of a finished agent run (T2.31.b): the pivots nobody ran, counted by the engine's
 * rules from the graph. Every string is plain text (never HTML), including the reason the
 * planner gave when it declined a lead. Renders nothing for a run that recorded none.
 */
export function OpenLeadsCard({
  runId,
  onHighlight,
}: {
  runId: string;
  onHighlight: (ids: string[]) => void;
}) {
  // Same key as the replay: a run's events are fetched once.
  const events = useQuery({
    queryKey: ["run-events", runId],
    queryFn: () => graphApi.runEvents(runId),
  });
  const closing = (events.data ?? []).findLast((e) => e.event_type === "run_completed");
  const leads = readOpenLeads(closing?.data.open_leads);
  if (!leads) return null;
  const counts = CLASSES.filter((name) => (leads.by_class[name] ?? 0) > 0);
  return (
    <section
      aria-label="Open leads"
      className="mx-4 mb-2 max-h-[30vh] overflow-y-auto rounded-[3px] border border-seam px-2.5 py-2"
    >
      <h4 className="flex items-center gap-1.5 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
        <ListTodo size={12} aria-hidden /> Open leads ({leads.total})
      </h4>
      {leads.total === 0 ? (
        <p className="mt-1 text-xs text-muted">
          Nothing left untried: every recommended pivot, small count and seed lookup ran.
        </p>
      ) : (
        <>
          <p className="mt-1 text-xs text-muted">
            Pivots nobody ran yet, counted by rules (a list of what is left, not a judgment):{" "}
            {counts.map((name) => `${leads.by_class[name]} ${CLASS_SHORT[name]}`).join(", ")}.
          </p>
          <ul className="mt-1.5 space-y-1.5">
            {leads.leads.map((lead) => (
              <li
                key={`${lead.transform_id}:${lead.entity_id}`}
                onMouseEnter={() => onHighlight([lead.entity_id])}
                onMouseLeave={() => onHighlight([])}
                className="rounded-[2px] text-xs leading-snug hover:bg-raised"
              >
                <div className="flex flex-wrap items-baseline gap-x-1.5">
                  <span
                    className={cn(
                      "rounded-[2px] border px-1 font-mono text-[0.625rem] uppercase",
                      CLASS_STYLE[lead.class] ?? CLASS_STYLE.no_key,
                    )}
                  >
                    {CLASS_SHORT[lead.class] ?? lead.class_label}
                  </span>
                  <span className="font-mono text-[0.6875rem]">{lead.transform_id}</span>
                  <span className="text-muted">on {lead.entity_type}</span>
                  <span className="min-w-0 font-mono text-[0.6875rem] break-all" title={lead.value}>
                    {abbreviate(lead.value, 48)}
                  </span>
                </div>
                <p className="text-muted">
                  {lead.kind_label}
                  {lead.shodan_hosts !== null &&
                    `: on ${lead.shodan_hosts} host(s) at Shodan, ${lead.case_hosts ?? 0} in the case`}
                </p>
                {lead.declined && (
                  <p className="text-muted">
                    <span className="text-ink">The agent declined it:</span> {lead.declined}
                  </p>
                )}
              </li>
            ))}
          </ul>
          {leads.truncated > 0 && (
            <p className="mt-1 text-xs text-muted">
              {leads.truncated} more are in the full report.
            </p>
          )}
        </>
      )}
    </section>
  );
}
