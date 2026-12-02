import { type ButtonHTMLAttributes } from "react";
import { cn } from "../../lib/utils";

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "outline" | "quiet" | "danger";
  size?: "sm" | "md";
};

/** Instrument keys: square corners, hairline edges, trace yellow only for the primary action. */
export function Button({
  className,
  variant = "outline",
  size = "md",
  type = "button",
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 rounded-[3px] font-medium tracking-wide whitespace-nowrap",
        "transition-colors duration-150 disabled:cursor-not-allowed disabled:opacity-45",
        size === "md" ? "h-8 px-3 text-sm" : "h-7 px-2 text-[0.8125rem]",
        variant === "primary" &&
          "bg-trace text-trace-ink hover:brightness-110 active:brightness-95 disabled:hover:brightness-100",
        variant === "outline" &&
          "border border-seam-strong text-ink hover:border-muted hover:bg-raised active:bg-panel",
        variant === "quiet" && "text-muted hover:bg-raised hover:text-ink",
        // Irreversible actions only (delete): never the default key.
        variant === "danger" &&
          "border border-danger text-danger hover:bg-danger hover:text-panel disabled:hover:bg-transparent disabled:hover:text-danger",
        className,
      )}
      {...props}
    />
  );
}
