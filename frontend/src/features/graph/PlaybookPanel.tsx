import { useMutation, useQuery } from "@tanstack/react-query";
import { ListChecks, X } from "lucide-react";
import { useEffect, useState } from "react";
import { playbookApi, settingsApi, type PlaybookBudget, type RunInfo } from "../../api/client";
import { Button } from "../../components/ui/button";
import { NumberInput, Select } from "../cases/fields";

const DEFAULT_BUDGET: PlaybookBudget = { max_api_credits: 2, max_nodes: 300 };

/** Playbook launcher (T2.06): deterministic transforms in order, no LLM — estimate, then run. */
type PanelProps = {
  caseId: string;
  onRun: (run: RunInfo) => void;
  onClose: () => void;
};

export function PlaybookPanel(props: PanelProps) {
  const defaults = useQuery({ queryKey: ["run-defaults"], queryFn: settingsApi.runDefaults });
  if (defaults.isPending) return <p className="px-3 py-2 text-xs text-muted">Loading defaults…</p>;
  return <PlaybookForm {...props} initial={defaults.data?.playbook ?? DEFAULT_BUDGET} />;
}

function PlaybookForm(props: PanelProps & { initial: PlaybookBudget }) {
  const playbooks = useQuery({
    queryKey: ["playbooks"],
    queryFn: playbookApi.list,
    staleTime: Infinity,
  });
  const [playbookId, setPlaybookId] = useState<string>("");
  const [budget, setBudget] = useState<PlaybookBudget>(props.initial);
  const [debounced, setDebounced] = useState<PlaybookBudget>(props.initial);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(budget), 300);
    return () => window.clearTimeout(id);
  }, [budget]);

  const selected = playbooks.data?.find((p) => p.id === playbookId) ?? playbooks.data?.[0];
  const est = useQuery({
    queryKey: ["playbook-estimate", props.caseId, selected?.id, debounced],
    queryFn: () => playbookApi.estimate(props.caseId, selected!.id, debounced),
    enabled: Boolean(selected),
    retry: false,
  });
  const start = useMutation({
    mutationFn: () => playbookApi.start(props.caseId, selected!.id, budget),
    onSuccess: (run) => props.onRun(run),
  });

  return (
    <section
      aria-labelledby="playbook-title"
      className="border-b border-seam bg-panel px-3 py-2.5"
      onKeyDown={(ev) => ev.key === "Escape" && props.onClose()}
    >
      <div className="mb-2 flex items-center">
        <h3 id="playbook-title" className="flex items-center gap-2 text-sm font-semibold">
          <ListChecks size={15} aria-hidden /> Playbook run
          <span className="text-xs font-normal text-muted">
            deterministic transforms in order — no LLM, cheapest and repeatable
          </span>
        </h3>
        <Button
          size="sm"
          variant="quiet"
          className="ml-auto"
          aria-label="Close playbook panel"
          onClick={props.onClose}
        >
          <X size={13} aria-hidden />
        </Button>
      </div>

      <div className="flex flex-wrap items-end gap-x-4 gap-y-2">
        <label className="flex flex-col gap-1 text-xs text-muted">
          Playbook
          <Select
            value={selected?.id ?? ""}
            onChange={(ev) => setPlaybookId(ev.target.value)}
            aria-label="Playbook"
          >
            {(playbooks.data ?? []).map((p) => (
              <option key={p.id} value={p.id}>
                {p.title}
              </option>
            ))}
          </Select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted">
          API credits
          <NumberInput
            className="w-24 text-xs"
            min={0}
            max={20}
            value={budget.max_api_credits}
            onChange={(n) => n !== null && setBudget((b) => ({ ...b, max_api_credits: n }))}
            aria-label="Max API credits"
          />
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted">
          Max nodes
          <NumberInput
            className="w-28 text-xs"
            min={10}
            max={5000}
            step={50}
            value={budget.max_nodes}
            onChange={(n) => n !== null && setBudget((b) => ({ ...b, max_nodes: n }))}
            aria-label="Max nodes"
          />
        </label>
        <Button
          size="sm"
          disabled={!selected || start.isPending}
          onClick={() => start.mutate()}
          title="Run the playbook within these limits"
        >
          Run playbook
        </Button>
      </div>

      {selected && <p className="mt-1 text-xs text-muted">{selected.description}</p>}
      {est.data && (
        <p className="mt-1 text-xs text-muted" aria-live="polite">
          {est.data.steps.length} steps · worst case {est.data.max_api_credits_possible} credits,{" "}
          {est.data.max_quota_requests_possible} quota requests on current entities (the graph grows
          as steps run; hard caps are the budget above)
        </p>
      )}
      {selected && (
        <ol className="mt-1 max-h-28 space-y-0.5 overflow-auto text-xs text-muted">
          {selected.steps.map((s) => (
            <li key={s.transform} className="flex gap-2">
              <span className="font-mono">{s.transform}</span>
              <span>
                on {s.input} ·{" "}
                {s.api_credits > 0
                  ? `${s.api_credits} cr`
                  : s.quota_requests > 0
                    ? `${s.quota_requests} quota`
                    : "free"}
                {!s.available && " · no key"}
              </span>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
