import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Pencil, Trash2 } from "lucide-react";
import { type FormEvent, useState } from "react";
import { api, CASE_STATUSES, type Case, type CaseStatus, type CaseUpdate } from "../../api/client";
import { KindTag, StatusTag, TlpBadge } from "../../components/ui/badges";
import { Button } from "../../components/ui/button";
import { parseTags } from "../../lib/utils";
import { Select, TextInput, TlpEgressNotice, TlpSelect } from "./fields";

const stamp = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function CaseHeader({ data }: { data: Case }) {
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState<"title" | "tags" | null>(null);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const update = useMutation({
    mutationFn: (body: CaseUpdate) => api.updateCase(data.id, body),
    onSuccess: async (updated) => {
      queryClient.setQueryData(["case", data.id], updated);
      setEditing(null);
      await queryClient.invalidateQueries({ queryKey: ["cases"] });
    },
  });

  return (
    <header className="border-b border-seam bg-panel">
      <div className="flex flex-wrap items-start gap-4 px-5 pt-4 pb-3">
        <div className="min-w-[16rem] flex-1 space-y-2">
          {editing === "title" ? (
            <InlineEdit
              label="Case title"
              initial={data.title}
              pending={update.isPending}
              onCancel={() => setEditing(null)}
              onSave={(title) => update.mutate({ title })}
            />
          ) : (
            <h1 className="group flex items-center gap-2 text-xl leading-tight font-semibold">
              <span className="truncate">{data.title}</span>
              <Button
                size="sm"
                variant="quiet"
                aria-label="Rename case"
                className="opacity-0 group-hover:opacity-100 focus-visible:opacity-100"
                onClick={() => setEditing("title")}
              >
                <Pencil size={13} aria-hidden />
              </Button>
            </h1>
          )}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2 text-[0.8125rem]">
            <TlpBadge tlp={data.tlp} />
            <KindTag kind={data.kind} />
            <StatusTag status={data.status} />
            {editing === "tags" ? (
              <InlineEdit
                label="Tags, comma separated"
                initial={data.tags.join(", ")}
                pending={update.isPending}
                onCancel={() => setEditing(null)}
                onSave={(raw) => update.mutate({ tags: parseTags(raw) })}
                allowEmpty
              />
            ) : (
              <button
                type="button"
                onClick={() => setEditing("tags")}
                className="rounded-[2px] px-1 text-muted hover:bg-raised hover:text-ink"
              >
                {data.tags.length ? data.tags.join(" · ") : "Add tags"}
              </button>
            )}
            <span className="font-mono text-xs text-faint">
              opened {stamp.format(new Date(data.created_at))}
            </span>
          </div>
        </div>

        {/* Softkeys: case-level controls, always in the same place. */}
        <div className="flex shrink-0 items-start gap-2">
          <label className="sr-only" htmlFor="case-tlp">
            TLP
          </label>
          <TlpSelect
            id="case-tlp"
            value={data.tlp}
            disabled={update.isPending}
            onChange={(tlp) => update.mutate({ tlp })}
          />
          <label className="sr-only" htmlFor="case-status">
            Status
          </label>
          <Select
            id="case-status"
            value={data.status}
            disabled={update.isPending}
            onChange={(e) => update.mutate({ status: e.target.value as CaseStatus })}
            className="capitalize"
          >
            {CASE_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </Select>
          <Button
            size="md"
            variant="quiet"
            aria-label="Delete case"
            title="Delete case"
            aria-expanded={confirmingDelete}
            onClick={() => setConfirmingDelete(true)}
          >
            <Trash2 size={14} aria-hidden />
          </Button>
        </div>
      </div>
      <TlpEgressNotice tlp={data.tlp} className="mx-5 mb-3" />
      {confirmingDelete && <DeleteCase data={data} onCancel={() => setConfirmingDelete(false)} />}
      {update.isError && (
        <p role="alert" className="px-5 pb-3 text-[0.8125rem] text-danger">
          {update.error.message}
        </p>
      )}
    </header>
  );
}

function InlineEdit(props: {
  label: string;
  initial: string;
  pending: boolean;
  allowEmpty?: boolean;
  onSave: (value: string) => void;
  onCancel: () => void;
}) {
  const [value, setValue] = useState(props.initial);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (value.trim() || props.allowEmpty) props.onSave(value.trim());
  };
  return (
    <form
      onSubmit={submit}
      onKeyDown={(e) => e.key === "Escape" && props.onCancel()}
      className="flex min-w-0 flex-1 items-center gap-2"
    >
      <TextInput
        aria-label={props.label}
        value={value}
        autoFocus
        maxLength={500}
        onChange={(e) => setValue(e.target.value)}
        className="min-w-0 flex-1"
      />
      <Button size="sm" variant="primary" type="submit" disabled={props.pending}>
        Save
      </Button>
      <Button size="sm" variant="quiet" onClick={props.onCancel}>
        Cancel
      </Button>
    </form>
  );
}

/** Typed confirmation: deleting a case cannot be undone, so the analyst types its title. */
function DeleteCase({ data, onCancel }: { data: Case; onCancel: () => void }) {
  const queryClient = useQueryClient();
  const [typed, setTyped] = useState("");
  const remove = useMutation({
    mutationFn: () => api.deleteCase(data.id),
    onSuccess: async () => {
      queryClient.removeQueries({ queryKey: ["case", data.id] });
      queryClient.removeQueries({ queryKey: ["graph", data.id] });
      await queryClient.invalidateQueries({ queryKey: ["cases"] });
      window.location.hash = "/";
    },
  });
  const matches = typed.trim() === data.title;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (matches) remove.mutate();
  };
  return (
    <form
      onSubmit={submit}
      onKeyDown={(e) => e.key === "Escape" && onCancel()}
      aria-labelledby="delete-case-title"
      className="mx-5 mb-3 space-y-2 border border-danger/60 bg-raised px-3 py-2.5 text-[0.8125rem]"
    >
      <p id="delete-case-title" className="font-semibold text-danger">
        Delete this case permanently?
      </p>
      <p className="text-muted">
        Its graph, runs, assessments and reports are removed and cannot be restored. The audit trail
        and cost records are kept. Type the case title to confirm.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <TextInput
          aria-label={`Type "${data.title}" to confirm`}
          placeholder={data.title}
          value={typed}
          autoFocus
          autoComplete="off"
          onChange={(e) => setTyped(e.target.value)}
          className="min-w-[14rem] flex-1"
        />
        <Button size="sm" variant="danger" type="submit" disabled={!matches || remove.isPending}>
          <Trash2 size={13} aria-hidden />
          {remove.isPending ? "Deleting…" : "Delete case"}
        </Button>
        <Button size="sm" variant="quiet" onClick={onCancel}>
          Cancel
        </Button>
      </div>
      {remove.isError && (
        <p role="alert" className="text-danger">
          {remove.error.message}
        </p>
      )}
    </form>
  );
}
