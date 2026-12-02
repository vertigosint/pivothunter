import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Check, Copy, LockOpen, Pin, Route, ShieldAlert } from "lucide-react";
import { useState } from "react";
import {
  agentApi,
  graphApi,
  warningHits,
  warninglistLift,
  type GraphEntity,
  type PivotStep,
  type TransformInfo,
} from "../../api/client";
import { TypeCode } from "../../components/ui/badges";
import { Button } from "../../components/ui/button";
import { entityMeta } from "../../lib/entities";
import { EntityFeedback } from "../feedback/Feedback";
import { TransformList } from "./TransformList";

const when = new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "short" });

type Props = {
  caseId: string;
  entity: GraphEntity;
  entitiesById: Map<string, GraphEntity>;
  pending: boolean;
  onRun: (t: TransformInfo) => void;
  onSelect: (id: string) => void;
  onPath: (ids: string[]) => void;
  /** The case's pivot log: which pivots started from this node and what they found. */
  pivots: PivotStep[];
  onHighlight: (ids: string[]) => void;
  /** The case's active agent run, if any: enables pin / exclude (T1.20). */
  agentRunId?: string | null;
  /** False in a framework case (T1.37): no transform is offered. */
  canPivot?: boolean;
};

/** Entity detail: value, noise tags, pivot stats, provenance and "how we got here". */
export function Inspector(props: Props) {
  const { entity } = props;
  const meta = entityMeta(entity.type);
  const prov = useQuery({
    queryKey: ["provenance", props.caseId, entity.id],
    queryFn: () => graphApi.provenance(props.caseId, entity.id),
  });
  const attrs = entity.attributes;
  const allNoise = Array.isArray(attrs.noise)
    ? (attrs.noise as { category: string; provider?: string; reason: string }[])
    : [];
  // MISP warning lists (T1.46) get their own section, with the analyst's lift.
  const noise = allNoise.filter((n) => n.category !== "warninglist");
  const blockingLists = allNoise.filter((n) => n.category === "warninglist");
  const flags = Array.isArray(attrs.injection_flags) ? (attrs.injection_flags as string[]) : [];
  const stats = attrs.pivot_stats as
    { transform_id?: string; total?: number; reason?: string } | undefined;

  return (
    <div className="flex min-h-0 flex-col">
      <div className="space-y-2 border-b border-seam px-4 py-3">
        <div className="flex items-center gap-2">
          <TypeCode type={entity.type} />
          <span className="text-xs text-muted">{meta.label}</span>
          {attrs.seed === true && (
            <span className="ml-auto text-[0.6875rem] font-semibold tracking-[0.08em] text-trace uppercase">
              seed
            </span>
          )}
        </div>
        <CopyValue value={entity.value} />
        {entity.cluster && (
          <p className="text-xs text-muted">
            Member of cluster <span className="font-mono text-ink">{entity.cluster}</span> (strong,
            time-coherent links; see Clusters)
          </p>
        )}
        {noise.map((n) => (
          <p key={n.category + n.reason} className="text-xs text-warn">
            Noise · {n.category}: {n.reason}
          </p>
        ))}
        {flags.length > 0 && (
          <p className="text-xs text-danger">
            Possible LLM-targeted text in {flags.join(", ")} (quarantined, never sent to the planner
            raw)
          </p>
        )}
        {entity.type === "cluster" && (
          <p className="text-xs text-muted">
            {String(attrs.count)} {String(attrs.member_type)} not expanded (above the fan-out
            threshold of {String(attrs.threshold)} for {String(attrs.transform_id)}).
          </p>
        )}
        {stats?.reason && (
          <p className="text-xs text-muted">
            Last pivot {stats.transform_id}:{" "}
            {typeof stats.total === "number"
              ? `${stats.total} results, ${stats.reason}`
              : stats.reason === "lookup"
                ? "a lookup of this value (no result count)"
                : stats.reason}
          </p>
        )}
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">
        <WarningLists caseId={props.caseId} entity={entity} blocking={blockingLists} />
        {props.agentRunId && <AgentSteer runId={props.agentRunId} entityId={entity.id} />}
        <Section title="How we got here">
          {prov.isPending && <p className="text-xs text-muted">Tracing…</p>}
          {prov.data?.pivot_chain && prov.data.pivot_chain.length > 0 && (
            <ol className="mb-2 space-y-1">
              {prov.data.pivot_chain.map((hop) => {
                const from = props.entitiesById.get(hop.from_entity_id);
                const to = props.entitiesById.get(hop.entity_id);
                return (
                  <li key={`${hop.run_id}:${hop.entity_id}`} className="text-xs leading-snug">
                    <button
                      type="button"
                      className="font-mono hover:text-trace"
                      onClick={() => props.onSelect(hop.from_entity_id)}
                    >
                      {from ? `${entityMeta(from.type).code} ${from.value}` : "?"}
                    </button>
                    <span className="text-muted"> → </span>
                    <span className="font-mono">
                      {to ? `${entityMeta(to.type).code} ${to.value}` : "?"}
                    </span>
                    <span className="block text-faint">found by {hop.transform_id}</span>
                  </li>
                );
              })}
            </ol>
          )}
          {prov.data?.pivot_chain && prov.data.pivot_chain.length > 0 && (
            <Button
              size="sm"
              variant="quiet"
              className="mb-2"
              onClick={() =>
                props.onPath(
                  prov.data.pivot_chain!.flatMap((hop) => [hop.from_entity_id, hop.entity_id]),
                )
              }
            >
              <Route size={13} aria-hidden />
              Highlight discovery chain
            </Button>
          )}
          {prov.data?.is_seed && (
            <p className="text-xs text-muted">Seed indicator imported by the analyst.</p>
          )}
          {prov.data && !prov.data.is_seed && !prov.data.pivot_chain && prov.data.path === null && (
            <p className="text-xs text-muted">Not connected to any seed.</p>
          )}
          {prov.data?.path && prov.data.path.length > 0 && (
            <>
              <ol className="space-y-1">
                {prov.data.path.map((step) => {
                  const src = props.entitiesById.get(step.src);
                  const dst = props.entitiesById.get(step.dst);
                  return (
                    <li key={step.relationship_id} className="text-xs leading-snug">
                      <button
                        type="button"
                        className="font-mono hover:text-trace"
                        onClick={() => props.onSelect(step.src)}
                      >
                        {src ? `${entityMeta(src.type).code} ${src.value}` : "?"}
                      </button>
                      <span className="text-muted"> —{step.type}→ </span>
                      <button
                        type="button"
                        className="font-mono hover:text-trace"
                        onClick={() => props.onSelect(step.dst)}
                      >
                        {dst ? `${entityMeta(dst.type).code} ${dst.value}` : "?"}
                      </button>
                      <span className="block text-faint">
                        via {step.transforms.join(", ") || "unknown"}
                      </span>
                    </li>
                  );
                })}
              </ol>
              <Button
                size="sm"
                variant="quiet"
                className="mt-1"
                onClick={() =>
                  props.onPath(prov.data.path!.flatMap((s) => [s.relationship_id, s.src, s.dst]))
                }
              >
                <Route size={13} aria-hidden />
                Highlight path
              </Button>
            </>
          )}
        </Section>

        <Section title="Your verdict">
          <EntityFeedback caseId={props.caseId} entityId={entity.id} />
        </Section>

        <PivotsFrom
          steps={props.pivots.filter((p) => p.entity_id === entity.id)}
          onHighlight={props.onHighlight}
        />

        {props.canPivot !== false && (
          <Section title="Pivots">
            <div className="-mx-3">
              <TransformList
                caseId={props.caseId}
                entityId={entity.id}
                pending={props.pending}
                onRun={props.onRun}
                dense
              />
            </div>
          </Section>
        )}

        <Section title="Observations">
          {prov.data?.observations.length === 0 && (
            <p className="text-xs text-muted">None recorded.</p>
          )}
          <ul className="space-y-1.5">
            {prov.data?.observations.map((o, i) => (
              <li key={i} className="text-xs">
                <span className="font-mono">{o.transform_id ?? o.source}</span>
                <span className="text-muted">
                  {" "}
                  · {o.source}
                  {o.reliability && (
                    <span title="Admiralty source rating (A best, F cannot be judged)">
                      {" "}
                      ({o.reliability})
                    </span>
                  )}
                  {o.retrieved_at && ` · ${when.format(new Date(o.retrieved_at))}`}
                </span>
              </li>
            ))}
          </ul>
        </Section>
      </div>
    </div>
  );
}

/** The pivots that started from this node, newest first; hover lights what each one found. */
function PivotsFrom({
  steps,
  onHighlight,
}: {
  steps: PivotStep[];
  onHighlight: (ids: string[]) => void;
}) {
  const ordered = [...steps].reverse();
  return (
    <Section title={`Pivots run from this node${steps.length ? ` (${steps.length})` : ""}`}>
      {ordered.length === 0 && (
        <p className="text-xs text-muted">No pivot started from this node yet.</p>
      )}
      <ul className="space-y-1">
        {ordered.map((p, i) => {
          const found = p.new_entity_ids.length;
          return (
            <li
              key={`${p.run_id}:${p.transform_id}:${i}`}
              onMouseEnter={() => onHighlight([...p.new_entity_ids, ...p.new_relationship_ids])}
              onMouseLeave={() => onHighlight([])}
              className="rounded-[2px] px-1 py-0.5 text-xs leading-snug hover:bg-raised"
            >
              <span className="font-mono">{p.transform_id}</span>
              <span className="block text-faint">
                {p.outcome === "skipped"
                  ? "skipped"
                  : `${found} new ${found === 1 ? "entity" : "entities"}`}
                {p.wave !== null && ` · wave ${p.wave}`}
                {p.credits > 0 && ` · ${p.credits} cr`}
                {` · ${when.format(new Date(p.at))}`}
              </span>
            </li>
          );
        })}
      </ul>
    </Section>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="border-b border-seam px-4 py-3">
      <h3 className="mb-2 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
        {title}
      </h3>
      {children}
    </section>
  );
}

function CopyValue({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-start gap-2">
      <span className="min-w-0 flex-1 font-mono text-[0.8125rem] break-all">{value}</span>
      <Button
        size="sm"
        variant="quiet"
        aria-label="Copy value"
        onClick={() =>
          void navigator.clipboard?.writeText(value).then(() => {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1200);
          })
        }
      >
        {copied ? <Check size={13} aria-hidden /> : <Copy size={13} aria-hidden />}
      </Button>
    </div>
  );
}

/** Warning lists the value is on (MISP, T1.46, ADR-0014; TIA sandbox telemetry, ADR-0015), and the analyst's "force majeure":
 * lift the block on this one entity with a reason (audited), or put it back. */
function WarningLists({
  caseId,
  entity,
  blocking,
}: {
  caseId: string;
  entity: GraphEntity;
  blocking: { provider?: string; reason: string }[];
}) {
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [reason, setReason] = useState("");
  const hits = warningHits(entity.attributes);
  const lift = warninglistLift(entity.attributes);
  const refresh = async () => {
    setEditing(false);
    setReason("");
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["graph", caseId] }),
      queryClient.invalidateQueries({ queryKey: ["entities", caseId] }),
      queryClient.invalidateQueries({ queryKey: ["entity-transforms", caseId, entity.id] }),
    ]);
  };
  const change = useMutation({
    mutationFn: (action: "lift" | "restore") =>
      action === "lift"
        ? graphApi.liftWarninglist(caseId, entity.id, reason.trim())
        : graphApi.restoreWarninglist(caseId, entity.id),
    onSuccess: refresh,
  });
  // Blocking lists come from the stored tags; warnings only from the seed's own hits.
  const blockNames = blocking.map((b) => b.reason.replace(/ \(MISP warning list\)$/, ""));
  const warnNames = hits
    .filter((h) => h.effect === "warn")
    .map((h) => (h.note ? `${h.name} (${h.note})` : h.name));
  if (blockNames.length === 0 && warnNames.length === 0) return null;
  const reasonId = `lift-reason-${entity.id}`;
  return (
    <Section title="Warning lists">
      {blockNames.length > 0 && (
        <div
          className={lift ? "text-xs text-muted" : "text-xs text-danger"}
          role={lift ? undefined : "status"}
        >
          <p className="flex items-center gap-1.5 font-medium">
            <ShieldAlert size={13} aria-hidden />
            {lift ? "Block lifted by the analyst" : "Not an indicator: every pivot is blocked"}
          </p>
          <ul className="mt-1 space-y-0.5 pl-5">
            {blockNames.map((name) => (
              <li key={name} className="list-disc">
                {name}
              </li>
            ))}
          </ul>
        </div>
      )}
      {warnNames.length > 0 && (
        <div className="mt-2 text-xs text-warn">
          <p className="font-medium">Warning (pivots allowed)</p>
          <ul className="mt-1 space-y-0.5 pl-5">
            {warnNames.map((name) => (
              <li key={name} className="list-disc">
                {name}
              </li>
            ))}
          </ul>
        </div>
      )}
      {lift && (
        <p className="mt-2 text-xs break-words text-ink">
          <span className="text-muted">Reason: </span>
          {lift.reason}
          {lift.at && <span className="block text-faint">{when.format(new Date(lift.at))}</span>}
        </p>
      )}
      {blockNames.length > 0 && !editing && (
        <Button
          size="sm"
          variant="outline"
          className="mt-2"
          disabled={change.isPending}
          onClick={() => (lift ? change.mutate("restore") : setEditing(true))}
        >
          {lift ? (
            <>
              <ShieldAlert size={11} aria-hidden /> Restore the block
            </>
          ) : (
            <>
              <LockOpen size={11} aria-hidden /> Lift the block…
            </>
          )}
        </Button>
      )}
      {editing && (
        <form
          className="mt-2 space-y-1.5"
          onSubmit={(e) => {
            e.preventDefault();
            if (reason.trim().length >= 3) change.mutate("lift");
          }}
        >
          <label htmlFor={reasonId} className="block text-xs text-muted">
            Why is this value an indicator despite the list? (kept and audited)
          </label>
          <textarea
            id={reasonId}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            maxLength={500}
            rows={3}
            required
            className="block w-full resize-y rounded-[2px] border border-seam bg-ground px-2 py-1.5 text-xs outline-none focus:border-trace"
          />
          <div className="flex gap-1.5">
            <Button
              size="sm"
              variant="primary"
              type="submit"
              disabled={change.isPending || reason.trim().length < 3}
            >
              <LockOpen size={11} aria-hidden /> Lift for this entity
            </Button>
            <Button size="sm" variant="quiet" type="button" onClick={() => setEditing(false)}>
              Cancel
            </Button>
          </div>
        </form>
      )}
      {change.isError && (
        <p role="alert" className="mt-1 text-xs text-danger">
          {change.error.message}
        </p>
      )}
    </Section>
  );
}

/** Pin (must explore) or exclude (never pivot on) this node for the running agent. */
function AgentSteer({ runId, entityId }: { runId: string; entityId: string }) {
  const queryClient = useQueryClient();
  const steering = useQuery({
    queryKey: ["steering", runId],
    queryFn: () => agentApi.steering(runId),
  });
  const steer = useMutation({
    mutationFn: (action: "pin" | "unpin" | "exclude" | "include") =>
      agentApi.steer(runId, { action, entity_id: entityId }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["steering", runId] }),
  });
  const pinned = steering.data?.pinned.includes(entityId) ?? false;
  const excluded = steering.data?.excluded_ids.includes(entityId) ?? false;
  return (
    <Section title="Agent">
      <div className="flex flex-wrap gap-1.5">
        <Button
          size="sm"
          variant={pinned ? "primary" : "outline"}
          disabled={steer.isPending || excluded}
          aria-pressed={pinned}
          onClick={() => steer.mutate(pinned ? "unpin" : "pin")}
          title="The planner must explore this node in its next wave"
        >
          <Pin size={11} aria-hidden /> {pinned ? "Pinned" : "Pin"}
        </Button>
        <Button
          size="sm"
          variant={excluded ? "danger" : "outline"}
          disabled={steer.isPending}
          aria-pressed={excluded}
          onClick={() => steer.mutate(excluded ? "include" : "exclude")}
          title="The agent never pivots on this node (e.g. a known shared host)"
        >
          <Ban size={11} aria-hidden /> {excluded ? "Excluded" : "Exclude"}
        </Button>
      </div>
      {steer.isError && (
        <p role="alert" className="mt-1 text-xs text-danger">
          {steer.error.message}
        </p>
      )}
    </Section>
  );
}
