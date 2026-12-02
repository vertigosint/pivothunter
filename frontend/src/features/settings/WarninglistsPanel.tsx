import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { noiseApi, type WarninglistStatus } from "../../api/client";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";

const SECTION_TITLE = "text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase";

const STATE_LABEL: Record<WarninglistStatus["state"], { text: string; tone: string }> = {
  fresh: { text: "up to date", tone: "text-ok" },
  stale: { text: "not refreshed", tone: "text-warn" },
  unavailable: { text: "not read yet", tone: "text-danger" },
  off: { text: "no list selected", tone: "text-faint" },
};

function when(iso: string | null): string {
  if (!iso) return "never";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "unknown" : date.toLocaleString();
}

/**
 * T1.47: the MISP warning lists the stack reads live from GitHub. Anyone sees which commit is
 * served and when it was checked; an admin can ask for a check now. The list choice itself is
 * config/noise/warninglists.yaml.
 */
export function WarninglistsPanel({ isAdmin }: { isAdmin: boolean }) {
  const queryClient = useQueryClient();
  const status = useQuery({ queryKey: ["warninglists"], queryFn: noiseApi.warninglists });
  const refresh = useMutation({
    mutationFn: noiseApi.refreshWarninglists,
    onSuccess: (data) => queryClient.setQueryData(["warninglists"], data),
  });
  const data = status.data;
  const label = data ? STATE_LABEL[data.state] : null;
  const blocking = data?.lists.filter((l) => l.effect === "block") ?? [];
  const warning = data?.lists.filter((l) => l.effect === "warn") ?? [];
  const pins = Object.entries(data?.missing_pins ?? {});
  return (
    <section aria-label="Warning lists" className="space-y-2">
      <h2 className={SECTION_TITLE}>Warning lists</h2>
      <p className="text-xs leading-relaxed text-muted">
        Seeds and pivot results are checked against the{" "}
        <a
          className="underline decoration-seam underline-offset-2 hover:text-ink"
          href="https://github.com/MISP/misp-warninglists"
          target="_blank"
          rel="noreferrer noopener"
        >
          MISP warning lists
        </a>
        , read live from GitHub
        {data ? ` every ${data.refresh_hours} h` : ""}. Only the lists are downloaded: no case value
        is ever sent.
      </p>
      {status.isPending && (
        <div className="h-9 animate-pulse rounded-[3px] bg-raised motion-reduce:animate-none" />
      )}
      {status.isError && (
        <p role="alert" className="text-xs text-danger">
          {status.error.message}
        </p>
      )}
      {data && label && (
        <div className="space-y-1.5 rounded-[3px] border border-seam px-3 py-2 text-xs">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className={cn("font-medium", label.tone)}>{label.text}</span>
            <span className="text-muted">
              commit{" "}
              {data.commit ? (
                <a
                  className="font-mono text-ink underline decoration-seam underline-offset-2"
                  href={`https://github.com/${data.repository}/tree/${data.commit}`}
                  target="_blank"
                  rel="noreferrer noopener"
                >
                  {data.commit.slice(0, 10)}
                </a>
              ) : (
                <span className="font-mono">-</span>
              )}
            </span>
            <span className="text-muted">checked {when(data.checked_at)}</span>
            <span className="text-muted">
              {data.lists.length}/{data.selected} lists · {blocking.length} block · {warning.length}{" "}
              warn
            </span>
            <span className="ml-auto">
              <Button
                variant="quiet"
                size="sm"
                disabled={!isAdmin || refresh.isPending}
                title={isAdmin ? "Check GitHub now" : "Admin account required"}
                onClick={() => refresh.mutate()}
              >
                <RefreshCw
                  aria-hidden
                  className={cn("size-3.5", refresh.isPending && "animate-spin")}
                />
                Check now
              </Button>
            </span>
          </div>
          {data.error && (
            <p role="alert" className="text-warn">
              Last check failed: {data.error}. The lists read before keep being used.
            </p>
          )}
          {data.missing_lists.length > 0 && (
            <p className="text-warn">Not loaded: {data.missing_lists.join(", ")}</p>
          )}
          {pins.map(([list, entries]) => (
            <p key={list} className="text-warn">
              {list}: pinned entries no longer on the list (they block nothing):{" "}
              <span className="font-mono">{entries.join(", ")}</span>
            </p>
          ))}
          {refresh.isError && (
            <p role="alert" className="text-danger">
              {refresh.error.message}
            </p>
          )}
          {data.lists.length > 0 && (
            <details>
              <summary className="cursor-pointer text-muted hover:text-ink">Lists</summary>
              <ul className="mt-1 grid gap-x-6 sm:grid-cols-2">
                {data.lists.map((l) => (
                  <li key={l.list} className="flex items-baseline gap-2 py-0.5" title={l.name}>
                    <span
                      className={cn(
                        "w-9 shrink-0",
                        l.effect === "block" ? "text-danger" : "text-warn",
                      )}
                    >
                      {l.effect}
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono text-ink">{l.list}</span>
                    <span className="text-faint tabular-nums">{l.entries.toLocaleString()}</span>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </div>
      )}
    </section>
  );
}
