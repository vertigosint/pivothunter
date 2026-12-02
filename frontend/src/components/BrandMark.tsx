import { cn } from "../lib/utils";

/**
 * PivotHunter's mark: a lens over a trail of traces, leaving by a pivot edge to the next node
 * (docs/assets/pivothunter-mark.svg). Decorative next to the name, so hidden from assistive tech.
 */
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" aria-hidden focusable="false" className={cn("text-trace", className)}>
      <circle cx="27" cy="27" r="15" fill="none" stroke="currentColor" strokeWidth="6" />
      <g fill="currentColor" fillOpacity="0.55">
        <circle cx="20" cy="20" r="2.6" />
        <circle cx="26" cy="26" r="2.6" />
        <circle cx="32" cy="32" r="2.6" />
      </g>
      <path d="M38 38 L48 48" stroke="currentColor" strokeWidth="6" strokeLinecap="round" />
      <circle cx="52" cy="52" r="6.5" fill="currentColor" />
    </svg>
  );
}

/** The mark and the name, as the top bar and the sign-in form show them. */
export function Brand({ className, size = "sm" }: { className?: string; size?: "sm" | "lg" }) {
  return (
    <span className={cn("flex items-center gap-2", className)}>
      <BrandMark className={size === "lg" ? "size-6" : "size-[18px]"} />
      <span
        className={cn(
          "font-semibold tracking-[0.02em]",
          size === "lg" ? "text-lg" : "text-[0.9375rem]",
        )}
      >
        Pivot<span className="text-trace">Hunter</span>
      </span>
    </span>
  );
}
