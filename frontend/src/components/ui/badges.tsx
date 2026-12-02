import { CASE_KIND_LABEL, type CaseKind, type Tlp } from "../../api/client";
import { entityMeta, typeColor } from "../../lib/entities";
import { cn, cssVar } from "../../lib/utils";

// FIRST TLP 2.0: coloured label on a black background, in every theme.
const TLP_INK: Record<Tlp, string> = {
  CLEAR: "#ffffff",
  GREEN: "#33ff00",
  AMBER: "#ffc000",
  "AMBER+STRICT": "#ffc000",
  RED: "#ff2b2b",
};

export function TlpBadge({ tlp, className }: { tlp: Tlp; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center rounded-[2px] bg-black px-1.5 font-mono text-[0.6875rem] font-medium tracking-wide",
        "text-(--tlp) ring-1 ring-white/10",
        className,
      )}
      style={cssVar("--tlp", TLP_INK[tlp])}
    >
      TLP:{tlp}
    </span>
  );
}

export function TypeCode({ type, className }: { type: string; className?: string }) {
  const meta = entityMeta(type);
  const Icon = meta.icon;
  return (
    <span
      title={meta.label}
      className={cn(
        "inline-flex h-5 w-12 shrink-0 items-center justify-center gap-1 rounded-[2px] font-mono text-[0.6875rem] font-medium",
        "border border-[color-mix(in_srgb,var(--c)_45%,transparent)] bg-[color-mix(in_srgb,var(--c)_12%,transparent)] text-(--c)",
        className,
      )}
      style={cssVar("--c", typeColor(type))}
    >
      <Icon size={11} strokeWidth={2.25} aria-hidden />
      {meta.code}
    </span>
  );
}

/** T1.37: which kind of investigation a case is; fixed at creation. */
export function KindTag({ kind, className }: { kind: CaseKind; className?: string }) {
  return (
    <span
      title={CASE_KIND_LABEL[kind]}
      className={cn(
        "inline-flex h-5 items-center rounded-[2px] border px-1.5 text-[0.6875rem] font-semibold tracking-[0.08em] uppercase",
        kind === "framework"
          ? "border-trace/50 text-trace"
          : kind === "trends"
            ? "border-ink/40 text-ink"
            : "border-pivot/50 text-pivot",
        className,
      )}
    >
      {kind === "framework" ? "Framework" : kind === "trends" ? "Trends" : "Pivot"}
    </span>
  );
}

const STATUS_STYLE = {
  open: "text-ok border-ok/40",
  closed: "text-muted border-seam-strong",
  archived: "text-faint border-seam border-dashed",
} as const;

export function StatusTag({ status }: { status: keyof typeof STATUS_STYLE }) {
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center rounded-[2px] border px-1.5 text-[0.6875rem] font-semibold tracking-[0.08em] uppercase",
        STATUS_STYLE[status],
      )}
    >
      {status}
    </span>
  );
}
