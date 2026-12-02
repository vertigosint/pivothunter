import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Maximize2, Minimize2, Pause, Play, SkipBack, SkipForward, Square } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { graphApi, type RunEventMessage, type RunInfo } from "../../api/client";
import { Button } from "../../components/ui/button";
import { cn, cssVar } from "../../lib/utils";
import { Select } from "../cases/fields";
import { AgentControls } from "./AgentControls";
import { OpenLeadsCard } from "./OpenLeads";
import { RunOutcomeCard } from "./RunOutcome";
import { eventEntities, eventInput, eventOutputs, eventText } from "./runEvents";

export type FeedItem = RunEventMessage & { runId: string; receivedAt?: number };

const VERB: Record<string, string> = {
  wave_started: "WAVE",
  hypothesis_updated: "HYPO",
  pivot_planned: "PLAN",
  pivot_executing: "EXEC",
  pivot_result: "RESULT",
  pivot_skipped: "SKIP",
  skill_consulted: "SKILL",
  injection_flagged: "FLAG",
  budget_update: "BUDGET",
  run_paused: "PAUSE",
  run_completed: "DONE",
};

const FINISHED = new Set(["completed", "failed", "cancelled"]);

const time = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

type Props = {
  caseId: string;
  live: FeedItem[];
  active: number;
  focusEntity: string | null;
  onHighlight: (ids: string[]) => void;
  /** The pivot inputs to ring on the graph (hovered step, or every step reached in a replay). */
  onPivotInputs: (ids: string[]) => void;
  /** A paused agent run was resumed: follow it live again. */
  onResume: (run: RunInfo) => void;
  /** Runs focus: the panel is widened and the feed gets most of its height. */
  wide: boolean;
  onToggleWide: () => void;
};

/** Live run panel (T1.26): live feed, run list, step-by-step replay, budget, hypothesis, stop. */
export function RunsPanel({
  caseId,
  live,
  active,
  focusEntity,
  onHighlight,
  onPivotInputs,
  onResume,
  wide,
  onToggleWide,
}: Props) {
  const queryClient = useQueryClient();
  const runs = useQuery({
    queryKey: ["runs", caseId],
    queryFn: () => graphApi.runs(caseId),
    // Paused agent runs wait for the analyst: keep their status fresh too.
    refetchInterval: (q) =>
      active > 0 || (q.state.data ?? []).some((r) => r.status === "paused") ? 2000 : false,
  });
  const [selected, setSelected] = useState<string>("live");
  const stop = useMutation({
    mutationFn: graphApi.stopRun,
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["runs", caseId] }),
  });

  // Any change in the live count, including the last run ending (0), refreshes the statuses.
  useEffect(() => {
    void queryClient.invalidateQueries({ queryKey: ["runs", caseId] });
  }, [active, caseId, queryClient]);

  const running = (runs.data ?? []).filter(
    (r) =>
      r.mode !== "agentic" &&
      r.mode !== "playbook" &&
      (r.status === "queued" || r.status === "running"),
  );
  const lastDone = live.find((i) => i.event_type === "run_completed");
  const picked = (runs.data ?? []).find((r) => r.id === selected);
  // "Live" shows the run that just ended; after a reload (empty feed) it falls back to the
  // case's latest finished run, so the outcome and its hunting rules are always one look away.
  const latestDone = (runs.data ?? []).find((r) => FINISHED.has(r.status));
  const outcomeRun =
    selected === "live"
      ? (lastDone?.runId ?? latestDone?.id ?? null)
      : picked && FINISHED.has(picked.status)
        ? picked.id
        : null;
  const agents = (runs.data ?? []).filter(
    (r) =>
      (r.mode === "agentic" || r.mode === "playbook") &&
      ["queued", "running", "paused"].includes(r.status),
  );

  return (
    <section
      aria-labelledby="runs-title"
      className="flex min-h-0 flex-col overflow-y-auto border-t border-seam"
    >
      <div className="sticky top-0 z-10 flex items-center gap-2 bg-panel px-4 py-2">
        <h3
          id="runs-title"
          className="text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase"
        >
          Runs
        </h3>
        <label className="sr-only" htmlFor="run-pick">
          Run to show
        </label>
        <Select
          id="run-pick"
          value={selected}
          onChange={(e) => setSelected(e.target.value)}
          className={cn("ml-auto h-7 text-xs", wide ? "max-w-80" : "max-w-48")}
        >
          <option value="live">Live ({active} running)</option>
          {(runs.data ?? []).map((r) => (
            <option key={r.id} value={r.id}>
              {runLabel(r)}
            </option>
          ))}
        </Select>
        <Button
          size="sm"
          variant="quiet"
          aria-pressed={wide}
          aria-label={wide ? "Shrink the runs panel" : "Enlarge the runs panel"}
          title={wide ? "Shrink the runs panel" : "Enlarge the runs panel to follow the run"}
          onClick={onToggleWide}
        >
          {wide ? <Minimize2 size={13} aria-hidden /> : <Maximize2 size={13} aria-hidden />}
        </Button>
      </div>
      {running.length > 0 && (
        <div className="flex flex-wrap gap-1.5 px-4 pb-2">
          {running.map((r) => (
            <Button
              key={r.id}
              size="sm"
              variant="outline"
              disabled={stop.isPending || r.checkpoints.stop_requested === true}
              onClick={() => stop.mutate(r.id)}
              title="Stop before the next query is sent"
            >
              <Square size={11} aria-hidden />
              {r.checkpoints.stop_requested === true
                ? "Stopping…"
                : `Stop ${eventText(r.checkpoints.transform_id) || "run"}`}
            </Button>
          ))}
        </div>
      )}
      {agents.map((r) => (
        <AgentControls
          key={r.id}
          run={r}
          feed={live.filter((f) => f.runId === r.id)}
          onResume={onResume}
        />
      ))}
      {/* T1.30: what the last finished run (live) or the picked run concluded. */}
      {outcomeRun && <RunOutcomeCard key={outcomeRun} caseId={caseId} runId={outcomeRun} />}
      {/* T2.31.b: what that run left untried (agent runs only; nothing for the others). */}
      {outcomeRun && (
        <OpenLeadsCard key={`leads:${outcomeRun}`} runId={outcomeRun} onHighlight={onHighlight} />
      )}
      {selected === "live" ? (
        <EventList
          items={live}
          focusEntity={focusEntity}
          onHighlight={onHighlight}
          onPivotInputs={onPivotInputs}
          wide={wide}
          empty="Right-click a node and pick a pivot. Each step appears here live."
        />
      ) : (
        <Replay
          key={selected}
          runId={selected}
          focusEntity={focusEntity}
          onHighlight={onHighlight}
          onPivotInputs={onPivotInputs}
          wide={wide}
        />
      )}
    </section>
  );
}

function runLabel(r: RunInfo): string {
  const transform =
    typeof r.checkpoints.transform_id === "string" ? r.checkpoints.transform_id : r.mode;
  return `${time.format(new Date(r.created_at))} ${transform} · ${r.status}`;
}

function Replay({
  runId,
  focusEntity,
  onHighlight,
  onPivotInputs,
  wide,
}: {
  runId: string;
  focusEntity: string | null;
  onHighlight: (ids: string[]) => void;
  onPivotInputs: (ids: string[]) => void;
  wide: boolean;
}) {
  const events = useQuery({
    queryKey: ["run-events", runId],
    queryFn: () => graphApi.runEvents(runId),
  });
  const total = events.data?.length ?? 0;
  // null = show everything (a finished run opens at its last event).
  const [position, setPosition] = useState<number | null>(null);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const cursor = position ?? total;

  useEffect(() => {
    if (!playing) return;
    const id = window.setTimeout(() => {
      if (cursor >= total) setPlaying(false);
      else setPosition(cursor + 1);
    }, 700 / speed);
    return () => window.clearTimeout(id);
  }, [playing, cursor, total, speed]);

  const shown = useMemo(
    () =>
      (events.data ?? [])
        .slice(0, cursor)
        .map((e) => ({ seq: e.seq, event_type: e.event_type, data: e.data, runId }))
        .reverse(),
    [events.data, cursor, runId],
  );

  // The graph lights up everything the run had produced at this point of the replay.
  // ... and rings every indicator a pivot started from so far.
  useEffect(() => {
    onHighlight(shown.flatMap((e) => [...eventEntities(e), ...eventOutputs(e)]));
    onPivotInputs([
      ...new Set(
        shown
          .filter((e) => e.event_type === "pivot_result")
          .map(eventInput)
          .filter((id): id is string => id !== null),
      ),
    ]);
  }, [shown, onHighlight, onPivotInputs]);

  // Leaving the replay (back to Live, other run) clears its highlight.
  useEffect(
    () => () => {
      onHighlight([]);
      onPivotInputs([]);
    },
    [onHighlight, onPivotInputs],
  );

  if (events.isPending) return <p className="px-4 text-xs text-muted">Loading events…</p>;
  if (events.isError)
    return (
      <p role="alert" className="px-4 text-xs text-danger">
        {events.error.message}
      </p>
    );

  return (
    <>
      <div className="flex items-center gap-1 px-4 pb-1">
        <Button
          size="sm"
          variant="quiet"
          aria-label="Restart"
          onClick={() => {
            setPlaying(false);
            setPosition(0);
          }}
        >
          <SkipBack size={13} aria-hidden />
        </Button>
        <Button
          size="sm"
          variant="quiet"
          aria-label={playing ? "Pause replay" : "Play replay"}
          onClick={() => {
            if (cursor >= total) setPosition(0);
            setPlaying((p) => !p);
          }}
        >
          {playing ? <Pause size={13} aria-hidden /> : <Play size={13} aria-hidden />}
        </Button>
        <Button
          size="sm"
          variant="quiet"
          aria-label="Next step"
          onClick={() => setPosition(Math.min(total, cursor + 1))}
        >
          <SkipForward size={13} aria-hidden />
        </Button>
        <span className="font-mono text-[0.6875rem] text-muted">
          {cursor}/{total}
        </span>
        <button
          type="button"
          onClick={() => setSpeed((s) => (s === 1 ? 4 : 1))}
          className="ml-auto rounded-[2px] px-1.5 font-mono text-[0.6875rem] text-muted hover:bg-raised hover:text-ink"
          aria-label="Replay speed"
        >
          {speed}×
        </button>
      </div>
      <EventList
        items={shown}
        focusEntity={focusEntity}
        onHighlight={onHighlight}
        onPivotInputs={onPivotInputs}
        wide={wide}
        empty="Press play to replay this run."
      />
    </>
  );
}

function EventList({
  items: all,
  focusEntity,
  onHighlight,
  onPivotInputs,
  wide,
  empty,
}: {
  items: FeedItem[];
  focusEntity: string | null;
  onHighlight: (ids: string[]) => void;
  onPivotInputs: (ids: string[]) => void;
  wide: boolean;
  empty: string;
}) {
  const [fullHypothesis, setFullHypothesis] = useState(false);
  // Graph -> feed: a selected node narrows the feed to the events about it.
  const [showAll, setShowAll] = useState(false);
  const focused =
    focusEntity && !showAll ? all.filter((i) => eventEntities(i).includes(focusEntity)) : all;
  const items = focused.length > 0 || !focusEntity ? focused : all;
  const filtering = items !== all;
  const budget = items.find((i) => i.event_type === "budget_update");
  const hypothesis = items.find((i) => i.event_type === "hypothesis_updated");
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {hypothesis && (
        <div className="mx-4 mb-2 rounded-[3px] border border-seam px-2.5 py-1.5">
          <p className="text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
            Hypothesis
          </p>
          <p className={cn("text-xs", !wide && !fullHypothesis && "line-clamp-3")}>
            {eventText(hypothesis.data.hypothesis) || eventText(hypothesis.data.message)}
          </p>
          {!wide && (
            <button
              type="button"
              onClick={() => setFullHypothesis((v) => !v)}
              className="text-[0.6875rem] text-muted underline-offset-2 hover:text-ink hover:underline"
            >
              {fullHypothesis ? "Less" : "More"}
            </button>
          )}
        </div>
      )}
      {budget && <BudgetGauge data={budget.data} />}
      {focusEntity && (filtering || showAll) && (
        <button
          type="button"
          onClick={() => setShowAll((v) => !v)}
          className="mx-4 mb-1 self-start text-[0.6875rem] text-muted underline-offset-2 hover:text-ink hover:underline"
        >
          {showAll
            ? "Only events about the selected node"
            : "Events about the selected node · show all"}
        </button>
      )}
      {/* Never squeezed to nothing: the feed keeps a readable height and the panel scrolls. */}
      <ol
        className="min-h-48 flex-1 overflow-y-auto px-4 pb-3"
        aria-live="polite"
        aria-label="Run steps"
      >
        {items.length === 0 && <li className="text-xs text-muted">{empty}</li>}
        {items.map((item) => (
          <li
            key={`${item.runId}:${item.seq}`}
            onMouseEnter={() => {
              // The pivot's input gets a ring, its results the highlight.
              onHighlight([...eventEntities(item), ...eventOutputs(item)]);
              const input = eventInput(item);
              onPivotInputs(input ? [input] : []);
            }}
            onMouseLeave={() => {
              onHighlight([]);
              onPivotInputs([]);
            }}
            className="settle flex gap-2 rounded-[2px] py-0.5 text-xs leading-snug hover:bg-raised"
          >
            <span
              className={cn(
                "w-12 shrink-0 font-mono text-[0.6875rem] text-faint",
                item.event_type === "pivot_skipped" && "text-warn",
                item.event_type === "injection_flagged" && "text-danger",
                item.event_type === "pivot_result" && "text-trace",
                item.event_type === "run_completed" &&
                  item.data.status === "failed" &&
                  "text-danger",
              )}
            >
              {VERB[item.event_type] ?? item.event_type}
            </span>
            <span className="min-w-0 flex-1 break-words">
              {eventText(item.data.message) || item.event_type}
            </span>
            {wide && item.receivedAt !== undefined && (
              <span className="shrink-0 font-mono text-[0.6875rem] text-faint">
                {time.format(new Date(item.receivedAt))}
              </span>
            )}
          </li>
        ))}
      </ol>
    </div>
  );
}

function BudgetGauge({ data }: { data: RunEventMessage["data"] }) {
  const used = Number(data.api_credits_used ?? 0);
  const limit = Number(data.api_credits_limit ?? 0);
  const llm = typeof data.llm_cost_usd === "number" ? data.llm_cost_usd : null;
  const ratio = limit > 0 ? Math.min(1, used / limit) : 0;
  const tone = ratio >= 1 ? "bg-danger" : ratio >= 0.8 ? "bg-warn" : "bg-trace";
  return (
    <div className="mx-4 mb-2 space-y-1">
      <div className="flex items-baseline justify-between font-mono text-[0.6875rem] text-muted">
        <span>API credits</span>
        <span className="text-ink">
          {used} / {limit}
        </span>
      </div>
      <div
        className="h-1 w-full overflow-hidden rounded-[1px] bg-seam"
        role="meter"
        aria-label="API credits used"
        aria-valuemin={0}
        aria-valuemax={limit}
        aria-valuenow={used}
      >
        <div className={cn("h-full w-(--w)", tone)} style={cssVar("--w", `${ratio * 100}%`)} />
      </div>
      {llm !== null && (
        <p className="font-mono text-[0.6875rem] text-muted">LLM ${llm.toFixed(4)}</p>
      )}
    </div>
  );
}
