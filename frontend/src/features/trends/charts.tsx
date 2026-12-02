/**
 * Trend dashboard charts (T1.38): plain SVG and CSS, no chart library.
 *
 * Every label is third-party or computed text rendered as React text, never HTML. A bar holds
 * one value per row with its number written next to it, so nothing relies on colour alone.
 * Series colours are the validated `--series-n` slots in fixed order: a framework keeps its
 * colour (its rank in the snapshot's framework list), past the eighth it is neutral grey, never a
 * generated hue. Text keeps the ink tokens.
 */
import { useState, type ReactNode } from "react";
import { cn } from "../../lib/utils";
import { SERIES, seriesColor } from "./colors";

export function Kpi({
  label,
  value,
  hint,
  muted = false,
}: {
  label: string;
  value: number | string;
  hint?: string;
  muted?: boolean;
}) {
  return (
    <div className="min-w-0 border border-seam bg-panel px-3 py-2.5">
      <div className="truncate text-xs text-muted">{label}</div>
      <div
        className={cn("mt-0.5 font-mono text-2xl tabular-nums", muted ? "text-faint" : "text-ink")}
      >
        {typeof value === "number" ? value.toLocaleString() : value}
      </div>
      {hint && <div className="mt-0.5 truncate text-[0.6875rem] text-faint">{hint}</div>}
    </div>
  );
}

export function ChartCard({
  title,
  note,
  actions,
  children,
  className,
}: {
  title: string;
  note?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cn("min-w-0 border border-seam bg-panel p-4", className)}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-ink">{title}</h3>
          {note && <p className="mt-0.5 text-xs text-muted">{note}</p>}
        </div>
        {actions}
      </div>
      <div className="mt-3">{children}</div>
    </section>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="py-6 text-center text-sm text-muted">{children}</p>;
}

/** Framework identity: a small square in its colour (decorative; the name is always written). */
export function Swatch({ color, title }: { color: string; title?: string }) {
  return (
    <span
      aria-hidden
      title={title}
      className="inline-block size-2.5 shrink-0 rounded-[2px]"
      style={{ background: color }}
    />
  );
}

export type HBar = {
  key: string;
  label: string;
  sublabel?: string;
  value: number;
  valueText: string;
  extra?: ReactNode;
  flagged?: boolean;
  tooltip: string;
  color?: string;
};

/** Ranked horizontal bars: label and value on one line, a thin bar from the baseline below. */
export function HBars({ rows, label, max }: { rows: HBar[]; label: string; max?: number }) {
  const top = max ?? Math.max(1e-9, ...rows.map((r) => r.value));
  if (!rows.length) return <Empty>No value to show.</Empty>;
  return (
    <ul aria-label={label} className="space-y-2">
      {rows.map((r) => (
        <li key={r.key} title={r.tooltip} className="group">
          <div className="flex items-baseline gap-2 text-[0.8125rem]">
            <span className="min-w-0 flex-1 truncate text-ink">
              {r.label}
              {r.sublabel && <span className="ml-1.5 text-muted">{r.sublabel}</span>}
              {r.flagged && (
                <span className="ml-1.5 text-xs text-warn" title="Screened as suspect text">
                  flagged
                </span>
              )}
            </span>
            <span className="shrink-0 font-mono text-ink tabular-nums">{r.valueText}</span>
            {r.extra && <span className="shrink-0 text-xs text-muted">{r.extra}</span>}
          </div>
          <div className="mt-1 h-1.5 w-full rounded-r-[4px] bg-ground" aria-hidden>
            <div
              className="h-1.5 rounded-r-[4px] transition-opacity group-hover:opacity-80"
              style={{
                width: `${Math.max(1, (r.value / top) * 100)}%`,
                background: r.color ?? SERIES[0],
              }}
            />
          </div>
        </li>
      ))}
    </ul>
  );
}

export function Legend({ items }: { items: { label: string; color: string }[] }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted" aria-label="Legend">
      {items.map((i) => (
        <li key={i.label} className="flex items-center gap-1.5">
          <Swatch color={i.color} />
          {i.label}
        </li>
      ))}
    </ul>
  );
}

/** 100% stacked bars, one row per framework, 2px gaps between segments. */
export function StackedBars({
  rows,
  categories,
  label,
}: {
  rows: { key: string; label: string; counts: Record<string, number>; color?: string }[];
  categories: string[];
  label: string;
}) {
  if (!rows.length) return <Empty>No listed IP yet.</Empty>;
  const present = categories.filter((c) => rows.some((r) => r.counts[c]));
  const color = (c: string) => seriesColor(categories.indexOf(c));
  return (
    <div>
      <Legend items={present.map((c) => ({ label: c, color: color(c) }))} />
      <ul aria-label={label} className="mt-3 space-y-2.5">
        {rows.map((r) => {
          const total = Object.values(r.counts).reduce((a, b) => a + b, 0) || 1;
          return (
            <li key={r.key}>
              <div className="flex items-center justify-between gap-2 text-[0.8125rem]">
                <span className="flex min-w-0 items-center gap-1.5 text-ink">
                  {r.color && <Swatch color={r.color} />}
                  <span className="truncate">{r.label}</span>
                </span>
                <span className="shrink-0 font-mono text-muted tabular-nums">{total} IPs</span>
              </div>
              <div className="mt-1 flex h-2.5 w-full gap-[2px]">
                {present
                  .filter((c) => r.counts[c])
                  .map((c) => (
                    <div
                      key={c}
                      title={`${r.label}: ${c} ${r.counts[c]} of ${total}`}
                      className="h-full first:rounded-l-[4px] last:rounded-r-[4px]"
                      style={{ width: `${(r.counts[c] / total) * 100}%`, background: color(c) }}
                    />
                  ))}
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** Lines across snapshots, one per value (at most 8 slots), with a crosshair tooltip. */
export function Lines({
  labels,
  series,
  label,
  format = (v) => String(v),
  unit,
}: {
  labels: string[];
  series: { name: string; values: number[] }[];
  label: string;
  format?: (v: number) => string;
  unit?: string;
}) {
  const [hover, setHover] = useState<number | null>(null);
  if (labels.length < 2) {
    return <Empty>Two completed snapshots are needed to draw a trend.</Empty>;
  }
  if (!series.length) return <Empty>No value to follow.</Empty>;
  const W = 640;
  const H = 200;
  const pad = { l: 40, r: 12, t: 10, b: 24 };
  const max = Math.max(1e-9, ...series.flatMap((s) => s.values));
  const x = (i: number) => pad.l + (i * (W - pad.l - pad.r)) / (labels.length - 1);
  const y = (v: number) => H - pad.b - (v / max) * (H - pad.t - pad.b);
  const ticks = [0, max / 2, max];
  return (
    <div>
      <Legend items={series.map((s, i) => ({ label: s.name, color: seriesColor(i) }))} />
      <div className="relative mt-3">
        <svg
          viewBox={`0 0 ${W} ${H}`}
          className="w-full"
          role="img"
          aria-label={label}
          onMouseLeave={() => setHover(null)}
          onMouseMove={(e) => {
            const box = e.currentTarget.getBoundingClientRect();
            const px = ((e.clientX - box.left) / box.width) * W;
            const i = Math.round(((px - pad.l) / (W - pad.l - pad.r)) * (labels.length - 1));
            setHover(Math.min(labels.length - 1, Math.max(0, i)));
          }}
        >
          {ticks.map((t, i) => (
            <g key={i}>
              <line x1={pad.l} x2={W - pad.r} y1={y(t)} y2={y(t)} stroke="var(--seam)" />
              <text
                x={pad.l - 6}
                y={y(t) + 4}
                textAnchor="end"
                fontSize="11"
                fill="var(--ink-muted)"
              >
                {format(t)}
              </text>
            </g>
          ))}
          {labels.map((l, i) => (
            <text
              key={l + i}
              x={x(i)}
              y={H - 6}
              textAnchor="middle"
              fontSize="11"
              fill="var(--ink-muted)"
            >
              {l}
            </text>
          ))}
          {hover !== null && (
            <line
              x1={x(hover)}
              x2={x(hover)}
              y1={pad.t}
              y2={H - pad.b}
              stroke="var(--seam-strong)"
            />
          )}
          {series.map((s, i) => (
            <g key={s.name}>
              <polyline
                fill="none"
                stroke={seriesColor(i)}
                strokeWidth={2}
                strokeLinejoin="round"
                points={s.values.map((v, j) => `${x(j)},${y(v)}`).join(" ")}
              />
              {hover !== null && (
                <circle
                  cx={x(hover)}
                  cy={y(s.values[hover] ?? 0)}
                  r={4}
                  fill={seriesColor(i)}
                  stroke="var(--panel)"
                  strokeWidth={2}
                />
              )}
            </g>
          ))}
        </svg>
        {hover !== null && (
          <div
            role="status"
            className="pointer-events-none absolute top-0 border border-seam bg-raised px-2 py-1.5 text-xs shadow"
            style={{ left: `${Math.min(65, (x(hover) / W) * 100)}%` }}
          >
            <div className="text-muted">{labels[hover]}</div>
            {series.map((s, i) => (
              <div key={s.name} className="flex items-center gap-1.5 text-ink">
                <Swatch color={seriesColor(i)} />
                {s.name}: <span className="font-mono">{format(s.values[hover] ?? 0)}</span>
                {unit && <span className="text-muted">{unit}</span>}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
