import { useCallback, useEffect, useState } from "react";

// Root font size drives every rem in the UI (Tailwind spacing and type scale together).
export const TEXT_SCALES = { s: 100, m: 112.5, l: 125 } as const;
export type TextScale = keyof typeof TEXT_SCALES;
const KEY = "tia.textScale";

function readStored(): TextScale {
  try {
    const value = localStorage.getItem(KEY);
    return value === "s" || value === "l" ? value : "m";
  } catch {
    return "m";
  }
}

/** Factor for canvas-drawn text (the graph), which does not follow CSS rem. */
export function textScaleFactor(): number {
  const size = parseFloat(getComputedStyle(document.documentElement).fontSize);
  return Number.isFinite(size) ? size / 16 : 1;
}

export function useTextScale(): [TextScale, (scale: TextScale) => void] {
  const [scale, setScale] = useState<TextScale>(readStored);

  useEffect(() => {
    // Set through the CSSOM (allowed by the CSP), not an inline style attribute.
    document.documentElement.style.fontSize = `${TEXT_SCALES[scale]}%`;
    document.documentElement.dataset.textScale = scale;
    try {
      localStorage.setItem(KEY, scale);
    } catch {
      // Storage blocked: the size still applies for this page view.
    }
  }, [scale]);

  const set = useCallback((next: TextScale) => setScale(next), []);
  return [scale, set];
}
