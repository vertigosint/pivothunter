import { useQuery } from "@tanstack/react-query";
import { Ban, KeyRound, Zap } from "lucide-react";
import { graphApi, type TransformInfo } from "../../api/client";
import { cn } from "../../lib/utils";

const STRENGTH = { high: "strong", medium: "medium", low: "weak" } as const;

/** Transforms for one entity: shared by the context menu and the inspector (keyboard path). */
export function TransformList(props: {
  caseId: string;
  entityId: string;
  onRun: (t: TransformInfo) => void;
  pending: boolean;
  dense?: boolean;
}) {
  const transforms = useQuery({
    queryKey: ["entity-transforms", props.caseId, props.entityId],
    queryFn: () => graphApi.entityTransforms(props.caseId, props.entityId),
  });

  if (transforms.isPending) return <p className="px-3 py-2 text-xs text-muted">Loading pivots…</p>;
  if (transforms.isError)
    return (
      <p role="alert" className="px-3 py-2 text-xs text-danger">
        {transforms.error.message}
      </p>
    );
  if (transforms.data.length === 0)
    return <p className="px-3 py-2 text-xs text-muted">No pivot accepts this entity type yet.</p>;

  return (
    <ul role="menu" className="py-1">
      {transforms.data.map((t) => {
        const disabled = !t.available || t.blocked_reason !== null || props.pending;
        const why = !t.available
          ? (t.unavailable_reason ?? `No API key for ${t.source}`)
          : (t.blocked_reason ?? `${t.description} (${STRENGTH[t.pivot_strength_prior]} pivot)`);
        return (
          <li key={t.id} role="none">
            <button
              type="button"
              role="menuitem"
              disabled={disabled}
              title={why}
              onClick={() => props.onRun(t)}
              className={cn(
                "flex w-full items-center gap-2 px-3 text-left text-[0.8125rem] transition-colors",
                props.dense ? "py-1" : "py-1.5",
                "hover:bg-raised focus-visible:bg-raised disabled:cursor-not-allowed disabled:opacity-50",
              )}
            >
              {!t.available ? (
                <KeyRound size={13} aria-hidden className="shrink-0 text-faint" />
              ) : t.blocked_reason ? (
                <Ban size={13} aria-hidden className="shrink-0 text-warn" />
              ) : (
                <Zap size={13} aria-hidden className="shrink-0 text-trace" />
              )}
              <span className="min-w-0 flex-1 truncate font-mono text-xs">{t.id}</span>
              <span
                className={cn(
                  "font-mono text-[0.6875rem]",
                  t.credits ? "text-warn" : t.quota_requests ? "text-muted" : "text-faint",
                )}
              >
                {costLabel(t)}
              </span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

/** Paid credits, requests from the key's quota (VirusTotal), free, or an active transform. */
function costLabel(t: TransformInfo): string {
  if (t.credits) return `${t.credits} cr`;
  if (t.quota_requests) return `${t.quota_requests} quota req`;
  return t.opsec === "active" ? "active" : "free";
}
