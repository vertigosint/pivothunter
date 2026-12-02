import { CircleDashed, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import type { HuntVerdict as Verdict, VerdictKind } from "../../api/client";
import { cn } from "../../lib/utils";

/** Short tag per verdict: the call an analyst makes on the indicator (T2.27). */
const TAG: Record<VerdictKind, string> = {
  pending: "Not hunted",
  known_benign: "False positive",
  no_infrastructure: "Likely false positive",
  registration_only: "Weak indicator",
  // Infrastructure without a cluster at moderate confidence: real, operator still open.
  infrastructure: "Real indicator",
  clusters: "True positive",
};

const TONE: Record<Verdict["tone"], { box: string; text: string }> = {
  // A real indicator is adversary infrastructure: the alert colour.
  positive: { box: "border-danger/50 bg-danger/5", text: "text-danger" },
  weak: { box: "border-warn/50 bg-warn/5", text: "text-warn" },
  // Nothing behind the indicator: benign, nothing to act on.
  negative: { box: "border-ok/50 bg-ok/5", text: "text-ok" },
  neutral: { box: "border-seam-strong bg-panel", text: "text-muted" },
};

function Icon({ verdict }: { verdict: Verdict }) {
  const props = { size: 16, "aria-hidden": true, className: "shrink-0" } as const;
  if (verdict.tone === "positive") return <ShieldAlert {...props} />;
  if (verdict.tone === "negative") return <ShieldCheck {...props} />;
  if (verdict.tone === "weak") return <ShieldQuestion {...props} />;
  return <CircleDashed {...props} />;
}

function linked(counts: Record<string, number>): string {
  const parts = Object.entries(counts).map(([type, n]) => `${n} ${type.replace(/_/g, " ")}`);
  return parts.length ? parts.join(", ") : "nothing";
}

/** The hunt outcome of a pivot case, computed by code from what the sources returned. All text
 * is code-written or a validated value, shown as plain text. */
export function HuntVerdict({ verdict }: { verdict: Verdict }) {
  const tone = TONE[verdict.tone];
  const confidence =
    verdict.kind === "clusters" && verdict.top_confidence
      ? ` · ${verdict.clusters} cluster(s), highest computed confidence ${verdict.top_confidence}`
      : "";
  return (
    <section
      aria-label="Hunt outcome"
      role="status"
      className={cn("border-b px-3 py-2 text-xs", tone.box)}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className={cn("inline-flex items-center gap-1.5 font-semibold", tone.text)}>
          <Icon verdict={verdict} />
          {verdict.headline}
        </span>
        <span
          className={cn(
            "rounded-[2px] border px-1 font-mono text-[0.625rem] tracking-[0.06em] uppercase",
            tone.text,
            "border-current/40",
          )}
        >
          {TAG[verdict.kind]}
        </span>
        <span className="text-[0.6875rem] text-faint">
          computed from {verdict.lookups} lookup(s) on {verdict.seeds_total} seed(s)
          {verdict.seeds_unchecked > 0 ? `, ${verdict.seeds_unchecked} not checked yet` : ""}
          {confidence} · indicative
        </span>
      </div>
      <p className="mt-1 max-w-[80ch] leading-snug text-ink">{verdict.explanation}</p>
      {verdict.caveat && (
        <p className="mt-1 max-w-[80ch] leading-snug text-warn">
          <span className="font-semibold">Caveat:</span> {verdict.caveat}
        </p>
      )}
      <p className="mt-0.5 max-w-[80ch] leading-snug text-muted">
        <span className="font-semibold">Next step:</span> {verdict.next_step}
      </p>
      {verdict.seeds.length > 0 && (
        <details className="mt-1">
          <summary className="cursor-pointer text-[0.6875rem] text-muted hover:text-ink">
            Per seed
          </summary>
          <ul className="mt-1 space-y-0.5 font-mono text-[0.6875rem]">
            {verdict.seeds.map((s) => (
              <li key={s.id} className="flex flex-wrap gap-x-2">
                <span className="break-all text-ink">{s.value}</span>
                {s.host && <span className="text-faint">host {s.host}</span>}
                <span className="text-muted">
                  {s.blocked
                    ? "on a blocking warning list"
                    : s.checked
                      ? `${s.footprint_label} (${linked(s.linked)}; ${s.lookups} lookup(s))`
                      : "not checked yet"}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
