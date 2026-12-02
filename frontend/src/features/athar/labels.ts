import type { AtharEngine, AtharFidelity, RuleBreadth } from "../../api/client";

export const ENGINE_LABEL: Record<AtharEngine, string> = {
  shodan: "Shodan",
  zoomeye: "ZoomEye",
  censys: "Censys",
  modat: "Modat",
  netlas: "Netlas",
  fofa: "FOFA",
};

/** Two letters per engine, for the coverage strip of a list row (always with a full title). */
export const ENGINE_CODE: Record<AtharEngine, string> = {
  shodan: "SH",
  zoomeye: "ZE",
  censys: "CE",
  modat: "MO",
  netlas: "NE",
  fofa: "FO",
};

export const FIDELITY_HELP: Record<AtharFidelity, string> = {
  exact: "Same results as the rule on this engine's data.",
  approximate: "Same intent, looser operator (tokenised text, a prefix searched as a substring).",
  superset: "A part the engine cannot express was dropped: the query can only find more hosts.",
  partial:
    "An alternative of the rule is not covered on this engine: the query misses what only it finds.",
  unsupported: "Nothing of the rule converts to this engine.",
};

// What a free Shodan count says (the server rates it: `outcome.rate_breadth`).
export const BREADTH_LABEL: Record<RuleBreadth["breadth"], string> = {
  huntable: "huntable",
  wide: "wide",
  too_broad: "too broad",
  none: "no host today",
  unknown: "not counted",
};

export const BREADTH_STYLE: Record<RuleBreadth["breadth"], string> = {
  huntable: "text-ok border-ok/40",
  wide: "text-warn border-warn/40",
  too_broad: "text-danger border-danger/40",
  none: "text-muted border-seam-strong",
  unknown: "text-muted border-seam-strong",
};

/** Save a rule as a file. The name is its id only: the title is third-party text. */
/** The unit an engine counts (hosts, responses, records), singular for one. */
export function countUnit(n: number, unit: string): string {
  return n === 1 ? unit.replace(/s$/, "") : unit;
}

export function downloadRule(rule: { id: string; yaml: string }) {
  const blob = new Blob([rule.yaml], { type: "application/yaml" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `athar-${rule.id}.yml`;
  a.click();
  URL.revokeObjectURL(url);
}
