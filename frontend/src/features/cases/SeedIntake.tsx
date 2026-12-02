import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CornerDownLeft } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api, noiseApi, warningHits, type Entity, type SeedImportResult } from "../../api/client";
import { TypeCode } from "../../components/ui/badges";
import { Button } from "../../components/ui/button";
import { abbreviate } from "../../lib/entities";
import { cn } from "../../lib/utils";

const PLACEHOLDER = `Paste indicators or a report excerpt. Defanged values are fine:
hxxps://login-portal[.]example[.]com/auth
198.51.100[.]23, 2001:db8::7
AS64500   203.0.113.0/24
x509_certificate:<sha256>   jarm:<62 hex>`;

function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(value), ms);
    return () => window.clearTimeout(id);
  }, [value, ms]);
  return debounced;
}

export function SeedIntake({ caseId, entities }: { caseId: string; entities: Entity[] }) {
  const queryClient = useQueryClient();
  const [text, setText] = useState("");
  const [lastImport, setLastImport] = useState<SeedImportResult | null>(null);
  const debounced = useDebounced(text.trim(), 350);

  const preview = useQuery({
    queryKey: ["seed-preview", debounced],
    queryFn: () => api.previewSeeds(debounced),
    enabled: debounced.length > 0,
    placeholderData: keepPreviousData,
    staleTime: Infinity,
    retry: false,
  });

  const importer = useMutation({
    mutationFn: () => api.importSeeds(caseId, text),
    onSuccess: async (result) => {
      setLastImport(result);
      setText("");
      // Seeds are graph nodes too: refresh both views (the graph cache used to go stale).
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["entities", caseId] }),
        queryClient.invalidateQueries({ queryKey: ["graph", caseId] }),
      ]);
    },
  });

  const known = useMemo(
    () => new Set(entities.map((e) => `${e.type}\u0000${e.normalised_value}`)),
    [entities],
  );
  const result = debounced ? preview.data : undefined;
  const rows = (result?.seeds ?? []).map((s) => ({
    ...s,
    inCase: known.has(`${s.type}\u0000${s.value}`),
  }));
  const fresh = rows.filter((r) => !r.inCase).length;
  const stale = text.trim() !== debounced || preview.isFetching;

  return (
    <section aria-labelledby="intake-title" className="flex min-h-0 flex-col border-seam bg-panel">
      <div className="flex items-baseline justify-between border-b border-seam px-4 py-2">
        <h2 id="intake-title" className="text-sm font-semibold">
          Seed intake
        </h2>
        <span className="text-xs text-muted">
          Parsed locally by the API · checked against the MISP warning lists · nothing is fetched
        </span>
      </div>

      <label htmlFor="seed-text" className="sr-only">
        Indicators to add as seeds
      </label>
      <textarea
        id="seed-text"
        value={text}
        onChange={(e) => {
          setText(e.target.value);
          setLastImport(null);
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && fresh > 0 && !stale) {
            importer.mutate();
          }
        }}
        spellCheck={false}
        placeholder={PLACEHOLDER}
        rows={7}
        className="block w-full resize-y border-b border-seam bg-ground px-4 py-3 font-mono text-[0.8125rem] leading-relaxed outline-none focus:bg-[color-mix(in_srgb,var(--trace)_3%,var(--ground))]"
      />

      <Readout
        key={result ? `${debounced}` : "empty"}
        rows={rows}
        rejected={result?.rejected ?? []}
        duplicates={result?.duplicates ?? 0}
        truncated={result?.truncated ?? false}
        error={debounced && preview.isError ? preview.error.message : null}
        idle={!debounced}
        dim={stale}
      />

      <div className="flex items-center justify-between gap-3 border-t border-seam px-4 py-2.5">
        <p className="text-xs text-muted" aria-live="polite">
          {importer.isError ? (
            <span className="text-danger">{importer.error.message}</span>
          ) : lastImport ? (
            <span className="text-ok">
              Imported {lastImport.added.length} seed{lastImport.added.length === 1 ? "" : "s"}
              {lastImport.already_in_case.length > 0 &&
                ` · ${lastImport.already_in_case.length} already in case`}
            </span>
          ) : (
            <>
              <kbd className="font-mono">Ctrl</kbd>+<kbd className="font-mono">Enter</kbd> to import
            </>
          )}
        </p>
        <Button
          variant="primary"
          disabled={fresh === 0 || stale || importer.isPending}
          onClick={() => importer.mutate()}
        >
          <CornerDownLeft size={14} aria-hidden />
          {importer.isPending
            ? "Importing…"
            : fresh > 0
              ? `Import ${fresh} seed${fresh === 1 ? "" : "s"}`
              : "Import seeds"}
        </Button>
      </div>
    </section>
  );
}

type Row = { type: string; value: string; attributes: Record<string, unknown>; inCase: boolean };

function Readout(props: {
  rows: Row[];
  rejected: string[];
  duplicates: number;
  truncated: boolean;
  error: string | null;
  idle: boolean;
  dim: boolean;
}) {
  const { rows, rejected } = props;
  if (props.idle) {
    return (
      <div className="graticule flex min-h-40 flex-1 items-center justify-center px-6 py-8 text-center text-[0.8125rem] text-muted">
        Waiting for input. Detected indicators appear here with their type, and anything the parser
        refuses goes to quarantine.
      </div>
    );
  }
  if (props.error) {
    return (
      <p role="alert" className="flex-1 px-4 py-4 text-sm text-danger">
        {props.error}
      </p>
    );
  }
  return (
    <div
      className={cn(
        "graticule relative min-h-40 flex-1 overflow-x-hidden overflow-y-auto transition-opacity duration-150 [container-type:inline-size]",
        props.dim && "opacity-60",
      )}
    >
      <span
        aria-hidden
        className="sweep-line pointer-events-none absolute inset-y-0 left-0 z-10 w-px bg-trace [--sweep-distance:min(100cqw,60rem)]"
      />
      <dl className="flex flex-wrap gap-x-4 gap-y-1 border-b border-seam px-4 py-2 font-mono text-xs text-muted">
        <Stat label="detected" value={rows.length} strong />
        <Stat label="new" value={rows.filter((r) => !r.inCase).length} />
        <Stat label="in case" value={rows.filter((r) => r.inCase).length} />
        <Stat label="repeats" value={props.duplicates} />
        <Stat label="rejected" value={rejected.length} />
      </dl>
      {props.truncated && (
        <p className="border-b border-seam px-4 py-1.5 text-xs text-warn">
          Only the first 5,000 indicators are kept. Split the paste to import more.
        </p>
      )}
      <WarninglistCheck />
      <WarningSummary rows={rows} />
      <ul>
        {rows.map((row, i) => (
          <li
            key={`${row.type}:${row.value}`}
            className={cn(
              "settle flex items-center gap-2.5 border-b border-seam/60 px-4 py-1",
              row.inCase && "text-muted",
            )}
            style={{ animationDelay: `${Math.min(i, 20) * 12}ms` }}
          >
            <TypeCode type={row.type} />
            <span className="min-w-0 flex-1 truncate font-mono text-[0.8125rem]" title={row.value}>
              {abbreviate(row.value)}
            </span>
            {row.attributes.non_routable === true && (
              <span
                className="text-[0.6875rem] text-warn"
                title="Private, loopback or reserved range"
              >
                non-routable
              </span>
            )}
            <WarningBadge attributes={row.attributes} />
            {row.inCase && <span className="text-[0.6875rem] text-faint">in case</span>}
          </li>
        ))}
      </ul>
      {rejected.length > 0 && (
        <div className="px-4 py-2">
          <h3 className="text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
            Quarantine · not indicators
          </h3>
          <p className="mt-1 font-mono text-xs leading-relaxed break-all text-faint">
            {rejected.slice(0, 60).join("  ")}
            {rejected.length > 60 && `  … +${rejected.length - 60}`}
          </p>
        </div>
      )}
    </div>
  );
}

/** T1.46: a seed on a MISP warning list. `block`: imported, flagged, every pivot blocked. */
function WarningBadge({ attributes }: { attributes: Record<string, unknown> }) {
  const hits = warningHits(attributes);
  if (hits.length === 0) return null;
  const blocked = hits.some((h) => h.effect === "block");
  const names = hits.map((h) => `${h.name} (${h.effect})`).join("\n");
  return (
    <span
      className={cn("text-[0.6875rem] whitespace-nowrap", blocked ? "text-danger" : "text-warn")}
      title={`MISP warning lists:\n${names}`}
    >
      {blocked ? "MISP · pivots blocked" : "MISP · warning"}
    </span>
  );
}

/** T1.47: say so when the live MISP lists could not be read (seeds then get no warning). */
function WarninglistCheck() {
  const status = useQuery({
    queryKey: ["warninglists"],
    queryFn: noiseApi.warninglists,
    staleTime: 60_000,
  });
  const state = status.data?.state;
  if (state !== "unavailable" && state !== "stale") return null;
  return (
    <p className="border-b border-seam px-4 py-1.5 text-xs text-warn" role="status">
      {state === "unavailable"
        ? "MISP warning lists could not be read from GitHub yet: these seeds are not checked against them."
        : "MISP warning lists could not be refreshed from GitHub: seeds are checked against the last lists read."}{" "}
      See Settings › Warning lists.
    </p>
  );
}

function WarningSummary({ rows }: { rows: Row[] }) {
  const flagged = rows.filter((r) => !r.inCase && warningHits(r.attributes).length > 0);
  if (flagged.length === 0) return null;
  const blocked = flagged.filter((r) =>
    warningHits(r.attributes).some((h) => h.effect === "block"),
  ).length;
  return (
    <p className="border-b border-seam px-4 py-1.5 text-xs text-warn" role="status">
      {flagged.length} new seed{flagged.length === 1 ? " is" : "s are"} on a MISP warning list
      {blocked > 0 &&
        ` · ${blocked} likely not ${blocked === 1 ? "an indicator" : "indicators"}: imported, but no pivot runs from ${blocked === 1 ? "it" : "them"} (lift the block from the inspector if you must)`}
      . Hover a badge for the lists.
    </p>
  );
}

function Stat({ label, value, strong }: { label: string; value: number; strong?: boolean }) {
  return (
    <div className="flex items-baseline gap-1">
      <dt className="order-last">{label}</dt>
      <dd className={cn(strong ? "text-trace" : "text-ink")}>{value}</dd>
    </div>
  );
}
