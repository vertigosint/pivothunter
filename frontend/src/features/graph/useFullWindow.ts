import { useCallback, useEffect, useState } from "react";

export type Side = "left" | "right";
type Pins = Record<Side, boolean>;

const KEY = "tia.graph.pins";

function readPins(): Pins {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) ?? "{}") as Partial<Pins>;
    return { left: raw.left === true, right: raw.right === true };
  } catch {
    return { left: false, right: false };
  }
}

function typing(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName);
}

/**
 * Full-window graph mode (T1.23.a, HR-13 change 1): the graph takes the whole window, and the side
 * panels slide in from the window edge. A pinned panel stays open; pins are remembered per browser
 * (a convenience only, so storage failures are ignored). Shift+F toggles the mode, Esc leaves it.
 */
export function useFullWindow() {
  const [full, setFullState] = useState(false);
  const [pins, setPins] = useState<Pins>(readPins);
  const [reveal, setReveal] = useState<Pins>({ left: false, right: false });

  useEffect(() => {
    try {
      localStorage.setItem(KEY, JSON.stringify(pins));
    } catch {
      // Storage blocked: the pins still apply for this page view.
    }
  }, [pins]);

  // Entering or leaving the mode starts with the overlays closed.
  const setFull = useCallback((next: boolean | ((f: boolean) => boolean)) => {
    setReveal({ left: false, right: false });
    setFullState(next);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (typing(e.target) || e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key === "F" && e.shiftKey) {
        e.preventDefault();
        setFull((f) => !f);
      } else if (e.key === "Escape" && full) {
        // An open menu or dialog handles its own Esc first.
        if (document.querySelector("[role=menu], [role=dialog]")) return;
        setFull(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [full, setFull]);

  const show = useCallback((side: Side, open: boolean) => {
    setReveal((r) => (r[side] === open ? r : { ...r, [side]: open }));
  }, []);
  const togglePin = useCallback((side: Side) => {
    setPins((p) => ({ ...p, [side]: !p[side] }));
  }, []);

  /** Whether a panel is laid out beside the canvas (normal mode, or pinned in full mode). */
  const docked = (side: Side) => !full || pins[side];
  /** Whether a panel can be seen at all. */
  const visible = (side: Side) => docked(side) || reveal[side];

  return { full, setFull, pins, togglePin, show, docked, visible };
}
