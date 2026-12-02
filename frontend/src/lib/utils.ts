import { type ClassValue, clsx } from "clsx";
import { type CSSProperties } from "react";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/** Pass a CSS custom property through React's style prop (set via CSSOM, so CSP-safe). */
export function cssVar(name: `--${string}`, value: string): CSSProperties {
  return { [name]: value };
}

/** "apt, kv botnet ,apt" -> ["apt", "kv botnet"]; the API validates the final shape. */
export function parseTags(raw: string): string[] {
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const tag = part.trim();
    if (tag && !out.includes(tag)) out.push(tag);
  }
  return out;
}
