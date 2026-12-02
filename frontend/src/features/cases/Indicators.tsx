import { Check, Copy, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { type Entity } from "../../api/client";
import { TypeCode } from "../../components/ui/badges";
import { Button } from "../../components/ui/button";
import { abbreviate, entityMeta, typeColor } from "../../lib/entities";
import { cn, cssVar } from "../../lib/utils";

const added = new Intl.DateTimeFormat(undefined, {
  day: "2-digit",
  month: "short",
  hour: "2-digit",
  minute: "2-digit",
});

type Props = { entities: Entity[]; loading: boolean; error: string | null };

export function Indicators({ entities, loading, error }: Props) {
  const [query, setQuery] = useState("");
  const [type, setType] = useState<string | null>(null);

  const counts = useMemo(() => {
    const map = new Map<string, number>();
    for (const e of entities) map.set(e.type, (map.get(e.type) ?? 0) + 1);
    return [...map.entries()].sort((a, b) => b[1] - a[1]);
  }, [entities]);

  const needle = query.trim().toLowerCase();
  const visible = entities.filter(
    (e) => (!type || e.type === type) && (!needle || e.normalised_value.includes(needle)),
  );

  return (
    <section aria-labelledby="indicators-title" className="flex min-h-0 flex-col bg-panel">
      <div className="flex items-center justify-between gap-3 border-b border-seam px-4 py-2">
        <h2 id="indicators-title" className="text-sm font-semibold">
          Indicators
          <span className="ml-2 font-mono text-xs font-normal text-muted">
            {visible.length === entities.length
              ? entities.length
              : `${visible.length} / ${entities.length}`}
          </span>
        </h2>
        <label className="relative flex items-center">
          <span className="sr-only">Filter indicators</span>
          <Search
            size={13}
            aria-hidden
            className="pointer-events-none absolute left-2 text-faint"
          />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter"
            spellCheck={false}
            className="h-7 w-48 rounded-[3px] border border-seam-strong bg-ground pr-2 pl-7 font-mono text-xs outline-none focus:border-trace"
          />
        </label>
      </div>

      {counts.length > 0 && (
        <Spectrum counts={counts} total={entities.length} active={type} onPick={setType} />
      )}

      <div className="min-h-0 flex-1 overflow-y-auto">
        {loading && <p className="px-4 py-4 text-sm text-muted">Loading indicators…</p>}
        {error && (
          <p role="alert" className="px-4 py-4 text-sm text-danger">
            {error}
          </p>
        )}
        {!loading && !error && entities.length === 0 && (
          <div className="graticule flex h-full min-h-48 items-center justify-center px-8 text-center text-[0.8125rem] text-muted">
            <p className="max-w-sm">
              No indicator in this case yet. Paste the seeds from your report in{" "}
              <span className="text-ink">Seed intake</span>; pivots found by the agent will be
              listed here too, each with its source.
            </p>
          </div>
        )}
        {visible.length > 0 && (
          <table className="w-full border-collapse text-left">
            <thead className="sticky top-0 z-10 bg-panel text-[0.6875rem] tracking-[0.08em] text-muted uppercase">
              <tr className="border-b border-seam">
                <th scope="col" className="w-14 px-4 py-1.5 font-semibold">
                  Type
                </th>
                <th scope="col" className="px-2 py-1.5 font-semibold">
                  Value
                </th>
                <th scope="col" className="w-44 px-2 py-1.5 font-semibold">
                  Origin
                </th>
                <th scope="col" className="w-32 px-2 py-1.5 font-semibold">
                  Added
                </th>
                <th scope="col" className="w-10 px-2 py-1.5">
                  <span className="sr-only">Copy</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {visible.map((e) => (
                <Row key={e.id} entity={e} />
              ))}
            </tbody>
          </table>
        )}
        {entities.length > 0 && visible.length === 0 && (
          <p className="px-4 py-4 text-sm text-muted">No indicator matches this filter.</p>
        )}
      </div>
    </section>
  );
}

function Row({ entity }: { entity: Entity }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    void navigator.clipboard?.writeText(entity.value).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    });
  };
  return (
    <tr className="group border-b border-seam/60 hover:bg-raised">
      <td className="px-4 py-1">
        <TypeCode type={entity.type} />
      </td>
      <td className="max-w-0 px-2 py-1">
        <span className="block truncate font-mono text-[0.8125rem]" title={entity.value}>
          {abbreviate(entity.value, 80)}
        </span>
      </td>
      <td className="px-2 py-1 text-xs whitespace-nowrap text-muted">
        {entity.attributes.seed === true ? "seed" : "pivot"}
        {entity.attributes.non_routable === true && (
          <span className="ml-1.5 text-warn" title="Private, loopback or reserved range">
            · non-routable
          </span>
        )}
      </td>
      <td className="px-2 py-1 font-mono text-xs text-muted">
        {added.format(new Date(entity.created_at))}
      </td>
      <td className="px-2 py-1">
        <Button
          size="sm"
          variant="quiet"
          onClick={copy}
          aria-label={`Copy ${entity.value}`}
          className="opacity-0 group-hover:opacity-100 focus-visible:opacity-100"
        >
          {copied ? <Check size={13} aria-hidden /> : <Copy size={13} aria-hidden />}
        </Button>
      </td>
    </tr>
  );
}

/** Type spectrum: one line per entity type, height = share of the case. Click to filter. */
function Spectrum(props: {
  counts: [string, number][];
  total: number;
  active: string | null;
  onPick: (type: string | null) => void;
}) {
  const max = props.counts[0]?.[1] ?? 1;
  return (
    <div
      role="group"
      aria-label="Filter by type"
      className="graticule flex items-end gap-1 overflow-x-auto border-b border-seam px-4 pt-3 pb-2"
    >
      {props.counts.map(([type, n]) => {
        const meta = entityMeta(type);
        const active = props.active === type;
        return (
          <button
            key={type}
            type="button"
            aria-pressed={active}
            onClick={() => props.onPick(active ? null : type)}
            title={`${meta.label}: ${n}`}
            className={cn(
              "flex w-11 flex-col items-center gap-1 rounded-[2px] py-1 hover:bg-raised",
              props.active && !active && "opacity-45",
            )}
            style={cssVar("--c", typeColor(type))}
          >
            <span className="font-mono text-[0.6875rem] text-ink">{n}</span>
            <span className="flex h-8 items-end" aria-hidden>
              <span
                className={cn("w-0.5 bg-(--c)", active && "w-1")}
                style={{ height: `${Math.max(12, (n / max) * 100)}%` }}
              />
            </span>
            <span className="font-mono text-[0.6875rem] text-(--c)">{meta.code}</span>
          </button>
        );
      })}
      {props.active && (
        <Button size="sm" variant="quiet" className="mb-1 ml-2" onClick={() => props.onPick(null)}>
          Clear
        </Button>
      )}
    </div>
  );
}
