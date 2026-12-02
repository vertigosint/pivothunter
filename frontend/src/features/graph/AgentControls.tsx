import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Ban, Bot, Check, Pause, Play, Send, Square } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { agentApi, graphApi, type RunInfo, type SteerCommand } from "../../api/client";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import { TextInput } from "../cases/fields";
import { type FeedItem } from "./RunsPanel";
import { eventText } from "./runEvents";

const started = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });

// Events that settle a planned pivot: once one follows it, the veto window is over.
const SETTLES = new Set([
  "pivot_executing",
  "pivot_result",
  "pivot_skipped",
  "run_paused",
  "run_completed",
]);

type Props = {
  run: RunInfo;
  /** Live events of this run, newest first. */
  feed: FeedItem[];
  onResume: (run: RunInfo) => void;
};

/** Steering of one agent run (T1.20, spec §6.4.1): pause/resume/stop, veto or approve the
 * pivot waiting in its window, a hint for the next wave, quick budget changes. */
export function AgentControls({ run, feed, onResume }: Props) {
  const queryClient = useQueryClient();
  const paused = run.status === "paused";
  const steering = useQuery({
    queryKey: ["steering", run.id],
    queryFn: () => agentApi.steering(run.id),
    refetchInterval: 3000,
  });
  const refreshRuns = () => {
    void queryClient.invalidateQueries({ queryKey: ["runs", run.case_id] });
    void queryClient.invalidateQueries({ queryKey: ["steering", run.id] });
  };
  const steer = useMutation({
    mutationFn: (command: SteerCommand) => agentApi.steer(run.id, command),
    onSuccess: (updated, command) => {
      refreshRuns();
      if (command.action === "resume") onResume(updated);
    },
  });
  const stop = useMutation({ mutationFn: () => graphApi.stopRun(run.id), onSuccess: refreshRuns });

  const budget = { ...run.budget, ...(steering.data?.budget ?? {}) } as Record<string, number>;
  const pauseRequested = steering.data?.pause_requested === true && !paused;
  const reason = paused ? pausedReason(feed) : null;
  const pending = pendingPivot(feed);

  return (
    <div
      data-run-id={run.id}
      aria-label={`Agent run started ${started.format(new Date(run.created_at))}`}
      className="mx-4 mb-2 min-w-0 space-y-2 border border-seam bg-raised px-3 py-2 text-xs"
    >
      <div className="flex flex-wrap items-center gap-2">
        <Bot size={13} aria-hidden className="text-trace" />
        <span className="font-semibold">Agent</span>
        <span className="font-mono text-faint" title={run.id}>
          {started.format(new Date(run.created_at))} · {run.id.slice(0, 8)}
        </span>
        <span className="font-mono text-muted">
          {pauseRequested ? "pausing…" : run.status}
          {reason ? ` · ${reason}` : ""}
        </span>
        <span className="ml-auto flex gap-1.5">
          {paused ? (
            <Button
              size="sm"
              variant="primary"
              disabled={steer.isPending}
              onClick={() => steer.mutate({ action: "resume" })}
              title="Continue from where the run paused (raise the budget first if it ran out)"
            >
              <Play size={11} aria-hidden /> Resume
            </Button>
          ) : (
            <Button
              size="sm"
              variant="outline"
              disabled={steer.isPending || pauseRequested}
              onClick={() => steer.mutate({ action: "pause" })}
              title="Pause before the next pivot; nothing is lost"
            >
              <Pause size={11} aria-hidden /> Pause
            </Button>
          )}
          <Button
            size="sm"
            variant="outline"
            disabled={stop.isPending || run.checkpoints.stop_requested === true}
            onClick={() => stop.mutate()}
            title="End the run before the next query is sent"
          >
            <Square size={11} aria-hidden /> Stop
          </Button>
        </span>
      </div>

      {pending && !paused && (
        <PendingPivot
          step={pending.step}
          label={pending.label}
          windowS={pending.windowS}
          needsApproval={pending.needsApproval}
          receivedAt={pending.receivedAt}
          vetoed={steering.data?.vetoed.includes(pending.step) ?? false}
          busy={steer.isPending}
          onVeto={() => steer.mutate({ action: "veto", step: pending.step })}
          onApprove={() => steer.mutate({ action: "approve", step: pending.step })}
        />
      )}

      <HintForm busy={steer.isPending} onSend={(text) => steer.mutate({ action: "hint", text })} />

      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-muted">Budget</span>
        <BudgetBump
          label={`waves ${budget.max_waves ?? "?"}`}
          busy={steer.isPending}
          onClick={() =>
            steer.mutate({
              action: "budget",
              budget: { max_waves: Math.min(10, (budget.max_waves ?? 3) + 1) },
            })
          }
        />
        <BudgetBump
          label={`credits ${budget.max_api_credits ?? "?"}`}
          busy={steer.isPending}
          onClick={() =>
            steer.mutate({
              action: "budget",
              budget: { max_api_credits: Math.min(20, (budget.max_api_credits ?? 0) + 1) },
            })
          }
        />
        <BudgetBump
          label={`LLM $${Number(budget.max_llm_cost_usd ?? 0).toFixed(2)}`}
          busy={steer.isPending}
          onClick={() =>
            steer.mutate({
              action: "budget",
              budget: {
                max_llm_cost_usd: Math.min(
                  5,
                  Math.round(((budget.max_llm_cost_usd ?? 0) + 0.1) * 100) / 100,
                ),
              },
            })
          }
        />
      </div>

      {(steer.isError || stop.isError) && (
        <p role="alert" className="text-danger">
          {(steer.error ?? stop.error)?.message}
        </p>
      )}
      {steering.data &&
        (steering.data.pinned.length > 0 ||
          steering.data.excluded_ids.length + steering.data.excluded_values.length > 0) && (
          <p className="text-muted">
            {steering.data.pinned.length} pinned ·{" "}
            {steering.data.excluded_ids.length + steering.data.excluded_values.length} excluded
            (from the node details)
          </p>
        )}
    </div>
  );
}

function BudgetBump(props: { label: string; busy: boolean; onClick: () => void }) {
  return (
    <Button
      size="sm"
      variant="outline"
      disabled={props.busy}
      onClick={props.onClick}
      title="Raise by one step"
    >
      <span className="font-mono">{props.label}</span> +
    </Button>
  );
}

function HintForm({ busy, onSend }: { busy: boolean; onSend: (text: string) => void }) {
  const [text, setText] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const value = text.trim();
    if (!value) return;
    onSend(value);
    setText("");
  };
  return (
    <form onSubmit={submit} className="flex items-center gap-1.5">
      <TextInput
        aria-label="Hint for the planner's next wave"
        placeholder="Hint for the next wave (e.g. focus on the certificate reuse)"
        value={text}
        maxLength={1000}
        onChange={(e) => setText(e.target.value)}
        className="h-7 min-w-0 flex-1 text-xs"
      />
      <Button size="sm" variant="outline" type="submit" disabled={busy || !text.trim()}>
        <Send size={11} aria-hidden /> Send
      </Button>
    </form>
  );
}

function PendingPivot(props: {
  step: string;
  label: string;
  windowS: number;
  needsApproval: boolean;
  receivedAt: number;
  vetoed: boolean;
  busy: boolean;
  onVeto: () => void;
  onApprove: () => void;
}) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 250);
    return () => window.clearInterval(id);
  }, []);
  const left = Math.max(0, Math.ceil(props.windowS - (now - props.receivedAt) / 1000));
  return (
    <div
      role="status"
      className={cn(
        "min-w-0 space-y-1.5 border px-2 py-1.5",
        props.needsApproval ? "border-warn" : "border-seam-strong",
      )}
    >
      <p>
        <span className="font-mono font-semibold">{props.step}</span>{" "}
        {props.needsApproval ? "needs your approval" : "runs in"}{" "}
        <span className="font-mono">{left}s</span>
        {props.needsApproval ? " (then skipped)" : ""}
      </p>
      <p className="truncate text-muted" title={props.label}>
        {props.label}
      </p>
      <div className="flex gap-1.5">
        <Button
          size="sm"
          variant="danger"
          disabled={props.busy || props.vetoed}
          onClick={props.onVeto}
        >
          <Ban size={11} aria-hidden /> {props.vetoed ? "Vetoed" : "Veto"}
        </Button>
        <Button
          size="sm"
          variant="primary"
          disabled={props.busy || props.vetoed}
          onClick={props.onApprove}
        >
          <Check size={11} aria-hidden /> {props.needsApproval ? "Approve" : "Run now"}
        </Button>
      </div>
    </div>
  );
}

/** The newest planned pivot still inside its veto window, if any. */
function pendingPivot(feed: FeedItem[]) {
  for (const e of feed) {
    if (SETTLES.has(e.event_type)) return null; // newest first: the last pivot already settled
    if (e.event_type !== "pivot_planned") continue;
    const windowS = Number(e.data.veto_window_s ?? 0);
    const step = eventText(e.data.step);
    if (!windowS || !step) return null;
    return {
      step,
      label: eventText(e.data.message),
      windowS,
      needsApproval: e.data.needs_approval === true,
      receivedAt: e.receivedAt ?? Date.now(),
    };
  }
  return null;
}

function pausedReason(feed: FeedItem[]): string | null {
  const paused = feed.find((e) => e.event_type === "run_paused");
  return paused ? eventText(paused.data.reason) || null : null;
}
