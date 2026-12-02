import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Crosshair, FileCode2, type LucideIcon, Plus, TrendingUp, X } from "lucide-react";
import { type FormEvent, useState } from "react";
import {
  api,
  CASE_KIND_LABEL,
  CASE_KINDS,
  type Case,
  type CaseKind,
  type CaseStatus,
  type Tlp,
} from "../../api/client";
import { KindTag, TlpBadge } from "../../components/ui/badges";
import { Button } from "../../components/ui/button";
import { Dialog } from "../../components/ui/dialog";
import { cn, parseTags } from "../../lib/utils";
import { Select, TextInput, TlpEgressNotice, TlpSelect } from "./fields";

type Props = { selectedId: string | null; onSelect: (id: string) => void };

const FILTERS: { value: CaseStatus | "all"; label: string }[] = [
  { value: "open", label: "Open" },
  { value: "closed", label: "Closed" },
  { value: "archived", label: "Archived" },
  { value: "all", label: "All" },
];

const KIND_HELP: Record<CaseKind, string> = {
  pivot: "Start from indicators (IP, domain, hash, URL…) and pivot on their infrastructure.",
  framework: "Start from a public GitHub repository and derive hunting rules from its code.",
  trends: "Pick framework cases and see where their hosts live, together or one by one.",
};

const dateFmt = new Intl.DateTimeFormat(undefined, { day: "2-digit", month: "short" });

export function CaseIndex({ selectedId, onSelect }: Props) {
  const [filter, setFilter] = useState<CaseStatus | "all">("open");
  const [kindFilter, setKindFilter] = useState<CaseKind | "all">("all");
  const [creating, setCreating] = useState(false);
  const cases = useQuery({
    queryKey: ["cases", filter, kindFilter],
    queryFn: () =>
      api.listCases(
        filter === "all" ? undefined : filter,
        kindFilter === "all" ? undefined : kindFilter,
      ),
  });

  return (
    <nav
      aria-label="Cases"
      className="flex min-h-0 flex-col border-b border-seam bg-panel md:border-r md:border-b-0"
    >
      <div className="space-y-2 border-b border-seam px-3 py-2.5">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">
            Cases
            {cases.data && (
              <span className="ml-2 font-mono text-xs font-normal text-muted">
                {cases.data.total}
              </span>
            )}
          </h2>
          <Button
            size="sm"
            variant="primary"
            onClick={() => setCreating(true)}
            aria-haspopup="dialog"
            aria-expanded={creating}
          >
            <Plus size={14} aria-hidden />
            New case
          </Button>
        </div>
        <div className="grid grid-cols-2 gap-1.5">
          <label className="sr-only" htmlFor="case-filter">
            Filter by status
          </label>
          <Select
            id="case-filter"
            value={filter}
            onChange={(e) => setFilter(e.target.value as CaseStatus | "all")}
            className="h-7 min-w-0 text-[0.8125rem]"
          >
            {FILTERS.map((f) => (
              <option key={f.value} value={f.value}>
                {f.label}
              </option>
            ))}
          </Select>
          <label className="sr-only" htmlFor="case-kind-filter">
            Filter by kind
          </label>
          <Select
            id="case-kind-filter"
            value={kindFilter}
            onChange={(e) => setKindFilter(e.target.value as CaseKind | "all")}
            className="h-7 min-w-0 text-[0.8125rem]"
          >
            <option value="all">All kinds</option>
            <option value="pivot">Pivot</option>
            <option value="framework">Framework</option>
            <option value="trends">Trends</option>
          </Select>
        </div>
      </div>

      {creating && (
        <NewCaseDialog
          onDone={(created) => {
            setCreating(false);
            if (created) onSelect(created.id);
          }}
        />
      )}

      <div className="min-h-0 flex-1 overflow-y-auto">
        {cases.isPending && <IndexSkeleton />}
        {cases.isError && (
          <p role="alert" className="px-3 py-4 text-sm text-danger">
            {cases.error.message}
          </p>
        )}
        {cases.data?.items.length === 0 && (
          <div className="px-3 py-6 text-sm text-muted">
            <p className="font-medium text-ink">
              {filter === "open" ? "No open case" : `No ${filter} case`}
              {kindFilter === "all" ? "." : ` of kind ${kindFilter}.`}
            </p>
            <p className="mt-1">
              A pivot case holds the seed indicators, the pivot graph and the assessment for one
              investigation; a framework case, the analysis of a public repository and its rules.
              Start one with <span className="text-ink">New case</span>.
            </p>
          </div>
        )}
        <ul>
          {cases.data?.items.map((c) => (
            <li key={c.id}>
              <button
                type="button"
                onClick={() => onSelect(c.id)}
                aria-current={c.id === selectedId ? "true" : undefined}
                className={cn(
                  "grid w-full grid-cols-[1fr_auto] gap-x-2 gap-y-1 border-b border-seam px-3 py-2.5 text-left transition-colors",
                  "hover:bg-raised",
                  c.id === selectedId && "bg-trace-soft shadow-[inset_1px_0_0_var(--trace)]",
                )}
              >
                <span className="truncate text-sm font-medium">{c.title}</span>
                <span className="font-mono text-[0.6875rem] text-muted">
                  {dateFmt.format(new Date(c.created_at))}
                </span>
                <span className="flex min-w-0 items-center gap-1.5">
                  <TlpBadge tlp={c.tlp} />
                  <KindTag kind={c.kind} />
                  <span className="truncate text-xs text-muted">{c.tags.join(" · ")}</span>
                </span>
                {c.status !== "open" && (
                  <span className="text-[0.6875rem] tracking-[0.08em] text-faint uppercase">
                    {c.status}
                  </span>
                )}
              </button>
            </li>
          ))}
        </ul>
      </div>
    </nav>
  );
}

const KIND_ICON: Record<CaseKind, LucideIcon> = {
  pivot: Crosshair,
  framework: FileCode2,
  trends: TrendingUp,
};

function NewCaseDialog({ onDone }: { onDone: (created: Case | null) => void }) {
  const queryClient = useQueryClient();
  const [title, setTitle] = useState("");
  const [tlp, setTlp] = useState<Tlp>("AMBER");
  const [tags, setTags] = useState("");
  // No default: the analyst picks the kind on purpose, it cannot be changed afterwards.
  const [kind, setKind] = useState<CaseKind | null>(null);
  const create = useMutation({
    mutationFn: api.createCase,
    onSuccess: async (created) => {
      await queryClient.invalidateQueries({ queryKey: ["cases"] });
      onDone(created);
    },
  });
  const missing = !kind
    ? "Choose the kind of case"
    : !title.trim()
      ? "Give the case a title"
      : null;

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (title.trim() && kind)
      create.mutate({ title: title.trim(), tlp, tags: parseTags(tags), kind });
  };

  return (
    <Dialog labelledBy="new-case-title" onClose={() => onDone(null)} className="max-w-3xl">
      <form id="new-case" onSubmit={submit} aria-labelledby="new-case-title" className="contents">
        <div className="flex items-center gap-2 border-b border-seam px-5 py-3">
          <h2 id="new-case-title" className="text-sm font-semibold">
            New case
          </h2>
          <Button
            size="sm"
            variant="quiet"
            className="ml-auto"
            aria-label="Close without creating a case"
            onClick={() => onDone(null)}
          >
            <X size={14} aria-hidden />
          </Button>
        </div>

        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-5 py-4">
          <fieldset>
            <legend className="mb-0.5 text-sm font-medium text-ink">
              <span className="mr-1.5 font-mono text-xs text-muted">1</span>Kind of case
            </legend>
            <p className="mb-2.5 text-xs text-muted">
              It sets what the case can hold and cannot be changed later.
            </p>
            <div className="grid gap-2 sm:grid-cols-3">
              {CASE_KINDS.map((k, n) => {
                const Icon = KIND_ICON[k];
                return (
                  <label
                    key={k}
                    className={cn(
                      "relative flex cursor-pointer flex-col gap-1.5 rounded-[3px] border px-3 py-2.5 transition-colors",
                      "has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-trace",
                      kind === k
                        ? "border-trace bg-trace-soft"
                        : "border-seam-strong hover:border-muted hover:bg-raised",
                    )}
                  >
                    <input
                      type="radio"
                      name="case-kind"
                      value={k}
                      checked={kind === k}
                      onChange={() => setKind(k)}
                      autoFocus={n === 0}
                      className="sr-only"
                    />
                    <span className="flex items-center gap-2">
                      <Icon
                        size={16}
                        aria-hidden
                        className={kind === k ? "text-trace" : "text-muted"}
                      />
                      <span className="text-sm font-medium text-ink">{CASE_KIND_LABEL[k]}</span>
                      {kind === k && <Check size={14} aria-hidden className="ml-auto text-trace" />}
                    </span>
                    <span className="text-xs leading-relaxed text-muted">{KIND_HELP[k]}</span>
                  </label>
                );
              })}
            </div>
          </fieldset>

          <fieldset className="space-y-3">
            <legend className="mb-2 text-sm font-medium text-ink">
              <span className="mr-1.5 font-mono text-xs text-muted">2</span>Details
            </legend>
            <div className="space-y-1">
              <label htmlFor="new-case-name" className="block text-xs font-medium text-muted">
                Title
              </label>
              <TextInput
                id="new-case-name"
                placeholder="e.g. Phishing kit on bulletproof host"
                value={title}
                maxLength={500}
                required
                onChange={(e) => setTitle(e.target.value)}
                className="w-full"
              />
            </div>
            <div className="grid gap-3 sm:grid-cols-[12rem_1fr]">
              <div className="space-y-1">
                <label htmlFor="new-case-tlp" className="block text-xs font-medium text-muted">
                  TLP
                </label>
                <TlpSelect id="new-case-tlp" value={tlp} onChange={setTlp} className="w-full" />
              </div>
              <div className="space-y-1">
                <label htmlFor="new-case-tags" className="block text-xs font-medium text-muted">
                  Tags <span className="font-normal text-faint">(optional, comma separated)</span>
                </label>
                <TextInput
                  id="new-case-tags"
                  placeholder="e.g. phishing, apt"
                  value={tags}
                  onChange={(e) => setTags(e.target.value)}
                  className="w-full"
                />
              </div>
            </div>
            <TlpEgressNotice tlp={tlp} />
          </fieldset>

          {create.isError && (
            <p role="alert" className="text-[0.8125rem] text-danger">
              {create.error.message}
            </p>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-seam px-5 py-3">
          {missing && (
            <span className="mr-auto text-xs text-muted" aria-live="polite">
              {missing}.
            </span>
          )}
          <Button size="sm" variant="quiet" onClick={() => onDone(null)}>
            Cancel
          </Button>
          <Button
            size="sm"
            variant="primary"
            type="submit"
            disabled={missing !== null || create.isPending}
          >
            {create.isPending ? "Creating…" : "Create case"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function IndexSkeleton() {
  return (
    <div aria-hidden className="space-y-px">
      {[0, 1, 2, 3].map((i) => (
        <div key={i} className="space-y-2 border-b border-seam px-3 py-3">
          <div className="h-3 w-3/4 rounded-[2px] bg-raised" />
          <div className="h-3 w-1/3 rounded-[2px] bg-raised" />
        </div>
      ))}
    </div>
  );
}
