import { Minus, Plus, TriangleAlert } from "lucide-react";
import { useState, type InputHTMLAttributes, type SelectHTMLAttributes } from "react";
import { TLP_LEVELS, type Tlp } from "../../api/client";
import { cn } from "../../lib/utils";

const CONTROL =
  "h-8 rounded-[3px] border border-seam-strong bg-ground px-2 text-sm outline-none transition-colors focus:border-trace aria-invalid:border-danger";

export function TextInput({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={cn(CONTROL, className)} {...props} />;
}

export function TlpSelect({
  value,
  onChange,
  className,
  ...props
}: Omit<SelectHTMLAttributes<HTMLSelectElement>, "value" | "onChange"> & {
  value: Tlp;
  onChange: (tlp: Tlp) => void;
}) {
  return (
    <select
      value={value}
      onChange={(e) => onChange(e.target.value as Tlp)}
      className={cn(CONTROL, "font-mono text-[0.8125rem]", className)}
      {...props}
    >
      {TLP_LEVELS.map((level) => (
        <option key={level} value={level}>
          TLP:{level}
        </option>
      ))}
    </select>
  );
}

/** TLP levels whose data should not leave the named recipients (TLP 2.0). */
const RESTRICTED_TLP: ReadonlySet<Tlp> = new Set<Tlp>(["AMBER", "AMBER+STRICT", "RED"]);

/**
 * A warning, never a block (code review F-011, analyst 2026-11-22): the agent, assessments and
 * reports send this case's values to the cloud LLM providers set in Settings. These levels will
 * matter once a local model can be plugged in.
 */
export function TlpEgressNotice({ tlp, className }: { tlp: Tlp; className?: string }) {
  if (!RESTRICTED_TLP.has(tlp)) return null;
  return (
    <p
      role="note"
      className={cn(
        "flex items-start gap-2 border-l-2 border-warn pl-2 text-[0.8125rem] leading-relaxed text-warn",
        className,
      )}
    >
      <TriangleAlert size={14} aria-hidden className="mt-0.5 shrink-0" />
      <span>
        TLP:{tlp}: the agent, cluster assessments and reports send this case&apos;s values to the
        cloud LLM providers configured in Settings, which are not among the recipients this TLP
        allows. Keep such data out of LLM features until a local model can be used.
      </span>
    </p>
  );
}

export function Select({ className, ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={cn(CONTROL, className)} {...props} />;
}

/** Parses what the analyst typed: a comma or a dot as the decimal mark, nothing else. */
function parseNumber(text: string): number | null {
  const clean = text.trim().replace(",", ".");
  if (!/^-?\d*(\.\d*)?$/.test(clean) || clean === "" || clean === "-" || clean === ".") return null;
  const n = Number(clean);
  return Number.isFinite(n) ? n : null;
}

function decimals(step: number): number {
  const text = String(step);
  return text.includes(".") ? text.length - text.indexOf(".") - 1 : 0;
}

type NumberInputProps = {
  value: number | null;
  min: number;
  max: number;
  step?: number;
  /** Empty text means `null` (e.g. "never") instead of an invalid value. */
  nullable?: boolean;
  onChange: (value: number | null) => void;
} & Omit<
  InputHTMLAttributes<HTMLInputElement>,
  "value" | "onChange" | "min" | "max" | "step" | "type"
>;

/**
 * A number the analyst can type freely (comma or dot, cleared then retyped) or step with the
 * buttons and the arrow keys. A value in range is applied as it is typed; leaving the field
 * clamps whatever is left to the limits, so a half-typed value never jumps under the cursor.
 */
export function NumberInput({
  value,
  min,
  max,
  step = 1,
  nullable = false,
  onChange,
  className,
  disabled,
  onBlur,
  onKeyDown,
  ...props
}: NumberInputProps) {
  const shown = value === null ? "" : String(value);
  const [draft, setDraft] = useState<string | null>(null);
  const text = draft ?? shown;
  const parsed = parseNumber(text);
  const invalid =
    !(nullable && text.trim() === "") && (parsed === null || parsed < min || parsed > max);
  const places = decimals(step);
  const clamp = (n: number) => Number(Math.min(max, Math.max(min, n)).toFixed(places));

  const commit = () => {
    if (draft === null) return;
    if (nullable && draft.trim() === "") onChange(null);
    else onChange(parsed === null ? (value ?? min) : clamp(parsed));
    setDraft(null);
  };
  const bump = (direction: 1 | -1) => {
    const base = parsed ?? value ?? min;
    onChange(clamp(base + direction * step));
    setDraft(null);
  };

  return (
    <span className={cn("flex items-stretch", className)}>
      <input
        {...props}
        type="text"
        inputMode={places > 0 ? "decimal" : "numeric"}
        autoComplete="off"
        disabled={disabled}
        value={text}
        aria-invalid={invalid || undefined}
        title={props.title ?? `${min} to ${max}`}
        className={cn(CONTROL, "min-w-0 flex-1 rounded-r-none font-mono")}
        onChange={(ev) => {
          const next = ev.target.value;
          setDraft(next);
          const n = parseNumber(next);
          if (nullable && next.trim() === "") onChange(null);
          else if (n !== null && n >= min && n <= max) onChange(n);
        }}
        onBlur={(ev) => {
          commit();
          onBlur?.(ev);
        }}
        onKeyDown={(ev) => {
          if (ev.key === "ArrowUp" || ev.key === "ArrowDown") {
            ev.preventDefault();
            bump(ev.key === "ArrowUp" ? 1 : -1);
          } else if (ev.key === "Enter") commit();
          onKeyDown?.(ev);
        }}
      />
      <span className="flex flex-col">
        <button
          type="button"
          tabIndex={-1}
          disabled={disabled || (value !== null && value >= max)}
          aria-label={`Increase ${props["aria-label"] ?? ""}`.trim()}
          className="flex h-4 w-6 items-center justify-center rounded-tr-[3px] border border-l-0 border-seam-strong bg-ground text-muted hover:text-ink disabled:opacity-40"
          onClick={() => bump(1)}
        >
          <Plus size={10} aria-hidden />
        </button>
        <button
          type="button"
          tabIndex={-1}
          disabled={disabled || (value !== null && value <= min)}
          aria-label={`Decrease ${props["aria-label"] ?? ""}`.trim()}
          className="flex h-4 w-6 items-center justify-center rounded-br-[3px] border border-t-0 border-l-0 border-seam-strong bg-ground text-muted hover:text-ink disabled:opacity-40"
          onClick={() => bump(-1)}
        >
          <Minus size={10} aria-hidden />
        </button>
      </span>
    </span>
  );
}
