import { useCallback, useEffect, useState } from "react";

const KEY = "tia.graph.runsWide";

function read(): boolean {
  try {
    return localStorage.getItem(KEY) === "1";
  } catch {
    return false;
  }
}

/**
 * Runs focus (HR-17 feedback, 2026-11-12): the right panel widens and gives most of its height
 * to the run feed, so the analyst can follow and steer an agent run. Remembered per browser (a
 * convenience only: storage failures are ignored).
 */
export function useRunsWide() {
  const [wide, setWide] = useState<boolean>(read);

  useEffect(() => {
    try {
      localStorage.setItem(KEY, wide ? "1" : "0");
    } catch {
      // Storage blocked: the choice still applies for this page view.
    }
  }, [wide]);

  const toggle = useCallback(() => setWide((w) => !w), []);
  return { wide, setWide, toggle };
}
