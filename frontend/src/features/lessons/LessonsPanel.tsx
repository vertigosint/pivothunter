import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, X } from "lucide-react";
import { useState } from "react";
import { api, ApiError, type Lesson, type LessonStatus } from "../../api/client";
import { Button } from "../../components/ui/button";

const TABS: { status: LessonStatus; label: string }[] = [
  { status: "draft", label: "To review" },
  { status: "approved", label: "Approved" },
  { status: "rejected", label: "Rejected" },
];

function LessonCard({
  lesson,
  busy,
  onApprove,
  onReject,
}: {
  lesson: Lesson;
  busy: boolean;
  onApprove: () => void;
  onReject: () => void;
}) {
  return (
    <article className="border border-seam bg-panel p-4">
      <header className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-sm font-medium text-ink">{lesson.title}</h2>
        <span className="font-mono text-xs text-muted">
          {lesson.kind} · {lesson.created_at.slice(0, 10)}
          {lesson.model ? ` · ${lesson.model}` : ""}
        </span>
      </header>
      {/* LLM output: plain text, never HTML. */}
      <p className="mt-2 text-sm leading-relaxed text-ink">{lesson.text}</p>
      {lesson.note && (
        <p className="mt-2 text-sm leading-relaxed text-muted">Analyst note: {lesson.note}</p>
      )}
      {lesson.transforms.length > 0 && (
        <p className="mt-2 break-all font-mono text-xs text-muted">
          {lesson.transforms.join(", ")}
        </p>
      )}
      {Object.keys(lesson.stats).length > 0 && (
        <details className="mt-2 text-xs text-muted">
          <summary className="cursor-pointer">What the run showed</summary>
          <ul className="mt-1 space-y-0.5 font-mono">
            {Object.entries(lesson.stats).map(([row, text]) => (
              <li key={row} className="break-words">
                {row}: {text}
              </li>
            ))}
          </ul>
        </details>
      )}
      {lesson.status !== "rejected" && (
        <div className="mt-3 flex justify-end gap-1">
          {lesson.status === "draft" && (
            <Button variant="primary" size="sm" disabled={busy} onClick={onApprove}>
              <Check size={14} aria-hidden /> Approve
            </Button>
          )}
          <Button variant="quiet" size="sm" disabled={busy} onClick={onReject}>
            <X size={14} aria-hidden /> {lesson.status === "approved" ? "Withdraw" : "Reject"}
          </Button>
        </div>
      )}
    </article>
  );
}

export function LessonsPanel() {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<LessonStatus>("draft");
  const lessons = useQuery({
    queryKey: ["lessons", status],
    queryFn: () => api.listLessons(status),
  });
  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ["lessons"] });
  const approve = useMutation({ mutationFn: api.approveLesson, onSuccess: invalidate });
  const reject = useMutation({ mutationFn: api.rejectLesson, onSuccess: invalidate });

  const actionError = approve.error ?? reject.error;
  const items = lessons.data?.items ?? [];

  return (
    <main className="min-h-0 min-w-0 overflow-y-auto p-6">
      <div className="mx-auto max-w-3xl space-y-4">
        <header>
          <h1 className="text-base font-semibold text-ink">Lessons</h1>
          <p className="mt-1 text-sm leading-relaxed text-muted">
            A finished agent run proposes what it learned, from its counts alone. Nothing here
            reaches an agent until you approve it; an approved lesson then applies to every case,
            and withdrawing it takes effect on the next agent turn.
          </p>
          <p className="mt-1 text-sm leading-relaxed text-muted">
            Your own reviews add to the library: an <span className="font-mono">example</span> when
            a run went right, a <span className="font-mono">correction</span> when it did not. They
            are approved as you save them and listed under Approved; a run reads the ones whose
            trigger its case holds.
          </p>
        </header>

        <div role="group" aria-label="Filter lessons by status" className="flex gap-1">
          {TABS.map((tab) => (
            <Button
              key={tab.status}
              variant={status === tab.status ? "outline" : "quiet"}
              size="sm"
              aria-pressed={status === tab.status}
              onClick={() => setStatus(tab.status)}
            >
              {tab.label}
            </Button>
          ))}
        </div>

        {actionError && (
          <p role="alert" className="text-sm text-danger">
            {actionError instanceof ApiError ? actionError.message : actionError.message}
          </p>
        )}
        {lessons.isPending && <p className="text-sm text-muted">Loading lessons…</p>}
        {lessons.isError && (
          <p role="alert" className="text-sm text-danger">
            {lessons.error.message}
          </p>
        )}
        {lessons.isSuccess && items.length === 0 && (
          <p className="text-sm text-muted">
            {status === "draft"
              ? "Nothing to review. Agent runs on the LangGraph engine propose lessons when they end."
              : `No ${status} lesson yet.`}
          </p>
        )}
        {items.map((lesson) => (
          <LessonCard
            key={lesson.id}
            lesson={lesson}
            busy={approve.isPending || reject.isPending}
            onApprove={() => approve.mutate(lesson.id)}
            onReject={() => reject.mutate(lesson.id)}
          />
        ))}
      </div>
    </main>
  );
}
