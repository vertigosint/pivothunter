import { useEffect, useState } from "react";

/** The hashed entry script (`/assets/index-<hash>.js`) of a page shell. */
const ENTRY = /\/assets\/index-[\w-]+\.js/;

function loadedEntry(): string | null {
  for (const script of Array.from(document.scripts)) {
    const match = ENTRY.exec(script.src);
    if (match) return match[0];
  }
  return null;
}

/**
 * True once the server serves a newer build than the one running in this tab.
 *
 * The app routes by hash, so opening a case never reloads the page: a tab left open across a
 * rebuild keeps the old code (new entity types show as "???"). The page shell is served
 * `no-cache` (docker/nginx.conf), so a reload is all it takes; this tells the analyst when.
 * Same-origin GET of the shell only, every minute and when the tab comes back into view.
 */
export function useNewBuild(intervalMs = 60_000): boolean {
  const [stale, setStale] = useState(false);

  useEffect(() => {
    const current = loadedEntry();
    if (current === null || stale) return; // dev server (no hashed entry) or already known
    let cancelled = false;

    const check = async () => {
      try {
        const res = await fetch("/", { cache: "no-store", credentials: "same-origin" });
        if (!res.ok) return;
        const served = ENTRY.exec(await res.text())?.[0];
        if (!cancelled && served && served !== current) setStale(true);
      } catch {
        // offline or restarting: the API status already says so; check again later
      }
    };
    const onVisible = () => {
      if (document.visibilityState === "visible") void check();
    };

    const timer = window.setInterval(() => void check(), intervalMs);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [intervalMs, stale]);

  return stale;
}
