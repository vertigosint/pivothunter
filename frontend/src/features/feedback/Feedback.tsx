import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BookOpen, Check, ThumbsDown, ThumbsUp } from "lucide-react";
import { useState } from "react";
import {
  feedbackApi,
  type FeedbackBody,
  type FeedbackReason,
  type LibraryEntry,
  type RunVerdict,
} from "../../api/client";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import { Select, TextInput } from "../cases/fields";

/**
 * T1.35 (ADR-0010): the analyst's feedback. Every verdict is typed (the reasons the analyst
 * approved on 2026-11-15); a bad verdict with a reason becomes a library correction the next
 * runs read, a validated run an example. Text is plain text, never HTML.
 */

const REASON_LABEL: Record<FeedbackReason, string> = {
  generic_trait: "Generic trait",
  wrong_field: "Wrong field",
  too_broad: "Too broad",
  missed_pivot: "Missed pivot",
  useless_pivot: "Useless pivot",
  wrong_assessment: "Wrong assessment",
};
const REASON_HINT: Record<FeedbackReason, string> = {
  generic_trait: "Shared by unrelated hosts (a framework, a hoster, a default): never used again",
  wrong_field: "This field does not fit the trait: dropped from this tool's rules",
  too_broad: "Matches far more than one operator's hosts",
  missed_pivot: "The run should have taken a pivot it did not",
  useless_pivot: "A pivot that brought nothing useful",
  wrong_assessment: "The cluster's assessment was wrong",
};
const RULE_REASONS: FeedbackReason[] = ["generic_trait", "wrong_field", "too_broad"];
const RUN_REASONS: FeedbackReason[] = ["missed_pivot", "useless_pivot", "wrong_assessment"];
const VERDICT_LABEL: Record<RunVerdict, string> = {
  complete: "Complete",
  partial: "Partial",
  wrong: "Wrong",
};
const NOTE_MAX = 1500;

function useCaseFeedback(caseId: string) {
  return useQuery({ queryKey: ["feedback", caseId], queryFn: () => feedbackApi.list(caseId) });
}

function useInvalidate(caseId: string) {
  const queryClient = useQueryClient();
  return () => {
    void queryClient.invalidateQueries({ queryKey: ["feedback", caseId] });
    // Corrections change the rules and the graph's pivot options.
    void queryClient.invalidateQueries({ queryKey: ["outcome", caseId] });
    void queryClient.invalidateQueries({ queryKey: ["entity-transforms", caseId] });
  };
}

function Saved({ library }: { library: LibraryEntry[] }) {
  if (library.length === 0) return <span className="text-ok">Saved.</span>;
  return (
    <span className="text-ok">
      Saved · added to the library as{" "}
      {library.map((l) => (l.kind === "example" ? "an example" : "a correction")).join(" and ")}:
      the next runs read it.
    </span>
  );
}

function NoteField({
  id,
  value,
  onChange,
  placeholder,
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
}) {
  return (
    <>
      <label htmlFor={id} className="sr-only">
        Note
      </label>
      <textarea
        id={id}
        value={value}
        maxLength={NOTE_MAX}
        rows={2}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="w-full rounded-[3px] border border-seam-strong bg-ground px-2 py-1 text-xs outline-none focus:border-trace"
      />
    </>
  );
}

/** Rate one hunting rule of a run's outcome: good, or bad with what was wrong. */
export function RuleFeedback({
  caseId,
  runId,
  rule,
}: {
  caseId: string;
  runId: string;
  rule: { tool: string; query: string; clauses: { field: string }[] };
}) {
  const feedback = useCaseFeedback(caseId);
  const invalidate = useInvalidate(caseId);
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState<FeedbackReason>("generic_trait");
  const [field, setField] = useState(rule.clauses[0]?.field ?? "");
  const [note, setNote] = useState("");
  const send = useMutation({
    mutationFn: (body: FeedbackBody) => feedbackApi.add(caseId, body),
    onSuccess: () => {
      setOpen(false);
      setNote("");
      invalidate();
    },
  });
  const latest = feedback.data?.items.find(
    (i) => i.target === "rule" && i.tool === rule.tool && i.query === rule.query,
  );
  const needsField =
    (reason === "generic_trait" || reason === "wrong_field") && rule.clauses.length > 1;
  const base = { target: "rule" as const, run_id: runId, tool: rule.tool, query: rule.query };
  return (
    <div className="mt-0.5">
      <div className="flex items-center gap-1 text-[0.6875rem]">
        <span className="text-faint">Your verdict:</span>
        <Button
          size="sm"
          variant="quiet"
          aria-pressed={latest?.rating === "good"}
          aria-label={`The ${rule.tool} rule is good`}
          title="Good rule: it is kept as a validated rule of this run"
          disabled={send.isPending}
          onClick={() => send.mutate({ ...base, rating: "good" })}
          className={cn("h-6 px-1.5", latest?.rating === "good" && "text-ok")}
        >
          <ThumbsUp size={12} aria-hidden />
        </Button>
        <Button
          size="sm"
          variant="quiet"
          aria-pressed={latest?.rating === "bad"}
          aria-expanded={open}
          aria-label={`The ${rule.tool} rule is not good`}
          title="Not good: say what was wrong"
          onClick={() => setOpen((v) => !v)}
          className={cn("h-6 px-1.5", latest?.rating === "bad" && "text-danger")}
        >
          <ThumbsDown size={12} aria-hidden />
        </Button>
        {latest?.rating === "bad" && latest.reason && (
          <span className="text-danger">{REASON_LABEL[latest.reason]}</span>
        )}
        {send.isSuccess && <Saved library={send.data.library ? [send.data.library] : []} />}
      </div>
      {open && (
        <form
          className="mt-1 space-y-1 rounded-[3px] border border-seam p-1.5"
          onSubmit={(e) => {
            e.preventDefault();
            send.mutate({
              ...base,
              rating: "bad",
              reason,
              field: needsField ? field : undefined,
              note: note.trim() || undefined,
            });
          }}
        >
          <div className="flex flex-wrap gap-1">
            <label className="sr-only" htmlFor={`reason-${rule.tool}`}>
              What was wrong
            </label>
            <Select
              id={`reason-${rule.tool}`}
              value={reason}
              onChange={(e) => setReason(e.target.value as FeedbackReason)}
              className="h-7 text-xs"
              title={REASON_HINT[reason]}
            >
              {RULE_REASONS.map((r) => (
                <option key={r} value={r}>
                  {REASON_LABEL[r]}
                </option>
              ))}
            </Select>
            {needsField && (
              <>
                <label className="sr-only" htmlFor={`field-${rule.tool}`}>
                  Which clause
                </label>
                <Select
                  id={`field-${rule.tool}`}
                  value={field}
                  onChange={(e) => setField(e.target.value)}
                  className="h-7 font-mono text-xs"
                >
                  {rule.clauses.map((c) => (
                    <option key={c.field} value={c.field}>
                      {c.field}
                    </option>
                  ))}
                </Select>
              </>
            )}
          </div>
          <p className="text-[0.6875rem] text-faint">{REASON_HINT[reason]}</p>
          <NoteField
            id={`note-${rule.tool}`}
            value={note}
            onChange={setNote}
            placeholder="Optional: what the agent should do instead (read by the next runs)"
          />
          <Button size="sm" type="submit" variant="primary" disabled={send.isPending}>
            Send
          </Button>
        </form>
      )}
      {send.isError && (
        <p role="alert" className="text-[0.6875rem] text-danger">
          {send.error.message}
        </p>
      )}
    </div>
  );
}

/** The analyst's verdict on a finished run, the indicator it missed, and the library. */
export function RunReview({
  caseId,
  runId,
  decisiveOptions,
}: {
  caseId: string;
  runId: string;
  decisiveOptions: { id: string; label: string }[];
}) {
  const feedback = useCaseFeedback(caseId);
  const invalidate = useInvalidate(caseId);
  const latest = feedback.data?.reviews.find((r) => r.run_id === runId);
  const [open, setOpen] = useState(false);
  const [verdict, setVerdict] = useState<RunVerdict>("complete");
  const [reason, setReason] = useState<FeedbackReason | "">("");
  const [decisive, setDecisive] = useState("");
  const [note, setNote] = useState("");
  const [library, setLibrary] = useState(true);
  const [missing, setMissing] = useState("");
  const [missingNote, setMissingNote] = useState("");
  const review = useMutation({
    mutationFn: () =>
      feedbackApi.review(runId, {
        verdict,
        reason: verdict === "complete" || reason === "" ? undefined : reason,
        decisive_entity_id: decisive || undefined,
        note: note.trim() || undefined,
        save_to_library: library,
      }),
    onSuccess: () => {
      setOpen(false);
      invalidate();
    },
  });
  const miss = useMutation({
    mutationFn: () =>
      feedbackApi.add(caseId, {
        target: "missing",
        run_id: runId,
        value: missing.trim(),
        note: missingNote.trim() || undefined,
      }),
    onSuccess: () => {
      setMissing("");
      setMissingNote("");
      invalidate();
    },
  });
  return (
    <div className="mt-2 border-t border-seam pt-2">
      <div className="flex flex-wrap items-baseline gap-1.5 text-xs">
        <span className="text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
          Review
        </span>
        {latest ? (
          <span>
            {VERDICT_LABEL[latest.verdict]}
            {latest.reason && ` · ${REASON_LABEL[latest.reason]}`}
            {latest.library_id && (
              <span className="text-ok">
                {" "}
                · <BookOpen size={11} aria-hidden className="inline" /> in the library
              </span>
            )}
          </span>
        ) : (
          <span className="text-muted">Not reviewed yet.</span>
        )}
        <Button
          size="sm"
          variant="quiet"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
          className="ml-auto h-6"
        >
          {latest ? "Review again" : "Review this run"}
        </Button>
      </div>
      {review.isSuccess && (
        <p className="text-[0.6875rem]">
          <Saved library={review.data.library} />
        </p>
      )}
      {open && (
        <form
          className="mt-1 space-y-1.5 rounded-[3px] border border-seam p-1.5 text-xs"
          onSubmit={(e) => {
            e.preventDefault();
            review.mutate();
          }}
        >
          <div role="radiogroup" aria-label="Verdict" className="flex gap-1">
            {(Object.keys(VERDICT_LABEL) as RunVerdict[]).map((v) => (
              <Button
                key={v}
                size="sm"
                role="radio"
                aria-checked={verdict === v}
                variant={verdict === v ? "primary" : "outline"}
                onClick={() => setVerdict(v)}
                className="h-6"
              >
                {VERDICT_LABEL[v]}
              </Button>
            ))}
          </div>
          {verdict !== "complete" && (
            <div>
              <label className="mb-0.5 block text-faint" htmlFor={`run-reason-${runId}`}>
                What went wrong (it becomes a correction)
              </label>
              <Select
                id={`run-reason-${runId}`}
                value={reason}
                onChange={(e) => setReason(e.target.value as FeedbackReason | "")}
                className="h-7 w-full text-xs"
              >
                <option value="">Nothing to correct</option>
                {RUN_REASONS.map((r) => (
                  <option key={r} value={r}>
                    {REASON_LABEL[r]} · {REASON_HINT[r]}
                  </option>
                ))}
              </Select>
            </div>
          )}
          {decisiveOptions.length > 0 && (
            <div>
              <label className="mb-0.5 block text-faint" htmlFor={`decisive-${runId}`}>
                Decisive trait (optional)
              </label>
              <Select
                id={`decisive-${runId}`}
                value={decisive}
                onChange={(e) => setDecisive(e.target.value)}
                className="h-7 w-full font-mono text-xs"
              >
                <option value="">None</option>
                {decisiveOptions.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.label}
                  </option>
                ))}
              </Select>
            </div>
          )}
          <NoteField
            id={`review-note-${runId}`}
            value={note}
            onChange={setNote}
            placeholder="Why, and what the agent should do in a case like this one"
          />
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={library}
              onChange={(e) => setLibrary(e.target.checked)}
              className="accent-(--trace)"
            />
            Save to the library (an example when it went right, a correction otherwise)
          </label>
          <Button size="sm" type="submit" variant="primary" disabled={review.isPending}>
            <Check size={12} aria-hidden /> Save the review
          </Button>
          {review.isError && (
            <p role="alert" className="text-danger">
              {review.error.message}
            </p>
          )}
        </form>
      )}
      <form
        className="mt-1.5 space-y-1 text-xs"
        onSubmit={(e) => {
          e.preventDefault();
          if (missing.trim()) miss.mutate();
        }}
      >
        <label className="block text-faint" htmlFor={`missing-${runId}`}>
          An indicator the run missed (it becomes a correction)
        </label>
        <div className="flex gap-1">
          <TextInput
            id={`missing-${runId}`}
            value={missing}
            onChange={(e) => setMissing(e.target.value)}
            placeholder="IP, domain, URL…"
            maxLength={500}
            className="h-7 min-w-0 flex-1 font-mono text-xs"
          />
          <Button size="sm" type="submit" disabled={miss.isPending || !missing.trim()}>
            Add
          </Button>
        </div>
        {missing.trim() && (
          <NoteField
            id={`missing-note-${runId}`}
            value={missingNote}
            onChange={setMissingNote}
            placeholder="Optional: the pivot that leads there"
          />
        )}
        {miss.isSuccess && (
          <p className="text-[0.6875rem]">
            <Saved library={miss.data.library ? [miss.data.library] : []} />
          </p>
        )}
        {miss.isError && (
          <p role="alert" className="text-danger">
            {miss.error.message}
          </p>
        )}
      </form>
    </div>
  );
}

/** Label an entity: confirmed actor infrastructure, unrelated, or a generic trait. */
export function EntityFeedback({ caseId, entityId }: { caseId: string; entityId: string }) {
  const feedback = useCaseFeedback(caseId);
  const invalidate = useInvalidate(caseId);
  const send = useMutation({
    mutationFn: (body: FeedbackBody) => feedbackApi.add(caseId, body),
    onSuccess: invalidate,
  });
  const latest = feedback.data?.items.find(
    (i) => i.target === "entity" && i.entity_id === entityId,
  );
  const current =
    latest?.rating === "unrelated" && latest.reason === "generic_trait"
      ? "generic"
      : (latest?.rating ?? null);
  const base = { target: "entity" as const, entity_id: entityId };
  const options: { key: string; label: string; title: string; body: FeedbackBody }[] = [
    {
      key: "confirmed",
      label: "Confirmed",
      title: "The operator's infrastructure",
      body: { ...base, rating: "confirmed" },
    },
    {
      key: "unrelated",
      label: "Unrelated",
      title: "Not the operator's: no more pivots from it in this case",
      body: { ...base, rating: "unrelated" },
    },
    {
      key: "generic",
      label: "Generic trait",
      title: "Shared by unrelated hosts: never pivoted on or used in a rule again, in any case",
      body: { ...base, rating: "unrelated", reason: "generic_trait" },
    },
  ];
  return (
    <div>
      <div role="group" aria-label="Your verdict on this node" className="flex flex-wrap gap-1">
        {options.map((o) => (
          <Button
            key={o.key}
            size="sm"
            variant={current === o.key ? "primary" : "outline"}
            aria-pressed={current === o.key}
            title={o.title}
            disabled={send.isPending}
            onClick={() => send.mutate(o.body)}
          >
            {o.label}
          </Button>
        ))}
      </div>
      {send.isSuccess && send.data.library && (
        <p className="mt-1 text-[0.6875rem]">
          <Saved library={[send.data.library]} />
        </p>
      )}
      {send.isError && (
        <p role="alert" className="mt-1 text-[0.6875rem] text-danger">
          {send.error.message}
        </p>
      )}
    </div>
  );
}
