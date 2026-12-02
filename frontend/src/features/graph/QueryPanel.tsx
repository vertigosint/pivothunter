import { useMutation, useQuery } from "@tanstack/react-query";
import { Crosshair, Plus, Search, Sigma, X } from "lucide-react";
import { useMemo, useState } from "react";
import {
  queryApi,
  type CompositeQuery,
  type GraphEntity,
  type QueryClause,
  type QueryPreview,
  type RunInfo,
} from "../../api/client";
import { TypeCode } from "../../components/ui/badges";
import { Button } from "../../components/ui/button";
import { abbreviate } from "../../lib/entities";
import { cn } from "../../lib/utils";
import { Select, TextInput } from "../cases/fields";

type Row = {
  id: number;
  field: string;
  op: "eq" | "neq" | "in";
  text: string;
  entity?: GraphEntity;
};

const MAX_CLAUSES = 8;
const FACETS = ["org:5", "asn:5", "country:5"];

function toClause(row: Row): QueryClause {
  if (row.entity)
    return { field: row.field, op: row.op === "in" ? "eq" : row.op, entity_id: row.entity.id };
  if (row.op === "in") {
    return {
      field: row.field,
      op: "in",
      values: row.text
        .split(",")
        .map((v) => v.trim())
        .filter(Boolean),
    };
  }
  return { field: row.field, op: row.op, value: row.text.trim() };
}

/** Analyst composite query (T1.17.a) + native Shodan syntax (T2.18.d): same parser gate server
side; count is free, a search costs 1 credit. */
export function QueryPanel(props: {
  caseId: string;
  selected: GraphEntity | null;
  onRun: (run: RunInfo) => void;
  onClose: () => void;
}) {
  const catalog = useQuery({
    queryKey: ["query-catalog"],
    queryFn: queryApi.catalog,
    staleTime: Infinity,
  });
  const [rows, setRows] = useState<Row[]>([{ id: 1, field: "http.title", op: "eq", text: "" }]);
  const [nextId, setNextId] = useState(2);
  const [preview, setPreview] = useState<QueryPreview | null>(null);
  // T2.18.d: the analyst can write the query in Shodan's own syntax; the server parses,
  // validates and re-renders it before anything reaches Shodan.
  const [mode, setMode] = useState<"clauses" | "native">("clauses");
  const [nativeText, setNativeText] = useState("");

  const fields = useMemo(() => catalog.data?.fields ?? [], [catalog.data]);
  const byName = useMemo(() => new Map(fields.map((f) => [f.name, f])), [fields]);
  const query: CompositeQuery = { source: "shodan", clauses: rows.map(toClause), facets: FACETS };
  const payload: { query: CompositeQuery } | { native: string } =
    mode === "native" ? { native: nativeText } : { query };
  const ready =
    mode === "native" ? nativeText.trim().length > 0 : rows.every((r) => r.entity || r.text.trim());

  const count = useMutation({
    mutationFn: () => queryApi.preview(props.caseId, payload),
    onSuccess: setPreview,
  });
  const search = useMutation({
    mutationFn: () => queryApi.search(props.caseId, payload, props.selected?.id ?? null),
    onSuccess: (run) => props.onRun(run),
  });

  const update = (id: number, patch: Partial<Row>) => {
    setPreview(null);
    setRows((all) => all.map((r) => (r.id === id ? { ...r, ...patch } : r)));
  };

  const fillFromSelected = (row: Row) => {
    const entity = props.selected;
    if (!entity) return;
    const fits = fields.filter((f) => f.entity_types.includes(entity.type));
    const field = fits.some((f) => f.name === row.field) ? row.field : fits[0]?.name;
    if (field) update(row.id, { field, entity, op: row.op === "in" ? "eq" : row.op });
  };

  if (catalog.data && !catalog.data.available) {
    return (
      <Shell onClose={props.onClose}>
        <p className="text-sm text-muted">
          Shodan is not configured: an admin adds the key in Settings, under API keys.
        </p>
      </Shell>
    );
  }

  return (
    <Shell onClose={props.onClose}>
      <div className="mb-2 flex items-center gap-1" role="tablist" aria-label="Query form">
        {(
          [
            ["clauses", "Clauses"],
            ["native", "Native"],
          ] as const
        ).map(([value, label]) => (
          <Button
            key={value}
            size="sm"
            variant={mode === value ? "outline" : "quiet"}
            role="tab"
            aria-selected={mode === value}
            onClick={() => {
              setMode(value);
              setPreview(null);
            }}
          >
            {label}
          </Button>
        ))}
        <span className="ml-1 text-[0.6875rem] text-muted">
          {mode === "native"
            ? "Shodan syntax, parsed and re-rendered server side (ADR-0006)"
            : "typed clauses only · count is free, a search costs 1 credit"}
        </span>
      </div>
      {mode === "native" ? (
        <TextInput
          aria-label="Native Shodan query"
          placeholder='ssl:"Mythic" port:7443  ·  "Server: NetDNA-cache/2.2"'
          value={nativeText}
          onChange={(e) => {
            setNativeText(e.target.value);
            setPreview(null);
          }}
          className="w-full font-mono text-xs"
          spellCheck={false}
        />
      ) : (
        <ol className="space-y-1.5">
          {rows.map((row) => {
            const info = byName.get(row.field);
            const selectedFits = props.selected && info?.entity_types.includes(props.selected.type);
            const anyFits =
              props.selected && fields.some((f) => f.entity_types.includes(props.selected!.type));
            return (
              <li key={row.id} className="flex flex-wrap items-center gap-1.5">
                <label className="sr-only" htmlFor={`field-${row.id}`}>
                  Field
                </label>
                <Select
                  id={`field-${row.id}`}
                  value={row.field}
                  onChange={(e) => update(row.id, { field: e.target.value, entity: undefined })}
                  className="h-8 w-48 font-mono text-xs"
                  title={info?.hint}
                >
                  {fields.map((f) => (
                    <option key={f.name} value={f.name}>
                      {f.name}
                    </option>
                  ))}
                </Select>
                <label className="sr-only" htmlFor={`op-${row.id}`}>
                  Operator
                </label>
                <Select
                  id={`op-${row.id}`}
                  value={row.op}
                  onChange={(e) => update(row.id, { op: e.target.value as Row["op"] })}
                  className="h-8 w-16 font-mono text-xs"
                >
                  <option value="eq">=</option>
                  <option value="neq">≠</option>
                  {info?.accepts_list && !row.entity && <option value="in">in</option>}
                </Select>
                {row.entity ? (
                  <span className="flex h-8 min-w-0 flex-1 items-center gap-2 rounded-[3px] border border-trace/60 px-2">
                    <TypeCode type={row.entity.type} />
                    <span className="truncate font-mono text-xs" title={row.entity.value}>
                      {abbreviate(row.entity.value, 40)}
                    </span>
                    <button
                      type="button"
                      aria-label="Use a typed value instead"
                      className="ml-auto text-muted hover:text-ink"
                      onClick={() => update(row.id, { entity: undefined })}
                    >
                      <X size={13} aria-hidden />
                    </button>
                  </span>
                ) : (
                  <TextInput
                    aria-label={`Value for ${row.field}`}
                    placeholder={info?.hint ?? "value"}
                    value={row.text}
                    onChange={(e) => update(row.id, { text: e.target.value })}
                    className="min-w-40 flex-1 font-mono text-xs"
                    spellCheck={false}
                  />
                )}
                <Button
                  size="sm"
                  variant="quiet"
                  disabled={!anyFits}
                  title={
                    props.selected
                      ? anyFits
                        ? `Fill from the selected ${props.selected.type}${selectedFits ? "" : " (switches the field)"}`
                        : `A ${props.selected.type} cannot fill a Shodan field`
                      : "Select a node in the graph first"
                  }
                  onClick={() => fillFromSelected(row)}
                >
                  <Crosshair size={13} aria-hidden /> Node
                </Button>
                <Button
                  size="sm"
                  variant="quiet"
                  aria-label="Remove clause"
                  disabled={rows.length === 1}
                  onClick={() => {
                    setPreview(null);
                    setRows((all) => all.filter((r) => r.id !== row.id));
                  }}
                >
                  <X size={13} aria-hidden />
                </Button>
              </li>
            );
          })}
        </ol>
      )}

      <div className="mt-2 flex flex-wrap items-center gap-2">
        {mode === "clauses" && (
          <Button
            size="sm"
            variant="quiet"
            disabled={rows.length >= MAX_CLAUSES}
            onClick={() => {
              setRows((all) => [...all, { id: nextId, field: "org", op: "neq", text: "" }]);
              setNextId((n) => n + 1);
              setPreview(null);
            }}
          >
            <Plus size={13} aria-hidden /> Clause
          </Button>
        )}
        <span className="ml-auto flex items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            disabled={!ready || count.isPending}
            onClick={() => count.mutate()}
          >
            <Sigma size={13} aria-hidden />
            {count.isPending ? "Counting…" : "Count (free)"}
          </Button>
          <Button
            size="sm"
            variant="primary"
            disabled={!preview?.search_allowed || search.isPending}
            onClick={() => search.mutate()}
            title={
              preview?.reason ?? "Count first: the search only runs when the result fits one page"
            }
          >
            <Search size={13} aria-hidden />
            {search.isPending ? "Starting…" : "Search (1 credit)"}
          </Button>
        </span>
      </div>

      {(count.isError || search.isError) && (
        <p role="alert" className="mt-2 text-xs text-danger">
          {(count.error ?? search.error)?.message}
        </p>
      )}
      {preview && (
        <div className="mt-3 space-y-2 border-t border-seam pt-2">
          <p className="font-mono text-xs break-all">{preview.query}</p>
          <p className={cn("text-xs", preview.search_allowed ? "text-ok" : "text-warn")}>
            {preview.total ?? "?"} hosts · {preview.reason}
          </p>
          <div className="grid grid-cols-3 gap-3">
            {Object.entries(preview.facets).map(([name, buckets]) => (
              <div key={name}>
                <p className="text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
                  {name}
                </p>
                <ul>
                  {buckets.map((b) => (
                    <li key={b.value} className="flex justify-between gap-2 text-xs">
                      <span className="truncate" title={b.value}>
                        {b.value}
                      </span>
                      <span className="font-mono text-muted">{b.count}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </div>
      )}
    </Shell>
  );
}

function Shell({ children, onClose }: { children: React.ReactNode; onClose: () => void }) {
  return (
    <section
      aria-labelledby="query-title"
      className="border-b border-seam bg-panel px-3 py-2.5"
      onKeyDown={(e) => e.key === "Escape" && onClose()}
    >
      <div className="mb-2 flex items-center">
        <h3 id="query-title" className="text-sm font-semibold">
          Shodan query
          <span className="ml-2 text-xs font-normal text-muted">
            clauses or native syntax · count is free, a search costs 1 credit
          </span>
        </h3>
        <Button
          size="sm"
          variant="quiet"
          className="ml-auto"
          aria-label="Close query panel"
          onClick={onClose}
        >
          <X size={13} aria-hidden />
        </Button>
      </div>
      {children}
    </section>
  );
}
