import type { Css, StylesheetJson } from "cytoscape";
import { type EntityFamily, knownEntityTypes, typeColor } from "../../lib/entities";
import { textScaleFactor } from "../../lib/textScale";
import { iconDataUri } from "./icons";

// Canvas cannot read CSS variables: resolve the design tokens once per theme.
function token(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || "#888888";
}

export const FAMILY_SHAPE: Record<EntityFamily, Css.NodeShape> = {
  net: "ellipse",
  dns: "round-rectangle",
  url: "rectangle",
  tls: "diamond",
  asn: "barrel",
  fp: "hexagon",
  who: "tag",
  misc: "octagon",
};

/** `large`: cheaper rendering for big graphs (labels only when zoomed in, no label boxes). */
export function graphStylesheet(large = false): StylesheetJson {
  const ink = token("--ink");
  const muted = token("--ink-muted");
  const ground = token("--ground");
  const seam = token("--seam-strong");
  const trace = token("--trace");
  const danger = token("--danger");
  const families: EntityFamily[] = ["net", "dns", "url", "tls", "asn", "fp", "who", "misc"];
  const light = document.documentElement.dataset.theme === "light";
  const scale = textScaleFactor();

  return [
    {
      selector: "node",
      style: {
        label: "data(label)",
        "font-family": "JetBrains Mono, ui-monospace, monospace",
        "font-size": Math.round(10 * scale),
        color: ink,
        "text-valign": "bottom",
        "text-margin-y": 4,
        "text-wrap": "wrap",
        "text-max-width": "140px",
        "text-background-color": ground,
        "text-background-opacity": large ? 0 : 0.85,
        "text-background-padding": "1px",
        "min-zoomed-font-size": large ? 12 : 7,
        width: 26,
        height: 26,
        "background-color": ground,
        "background-fit": "none",
        "background-width": "62%",
        "background-height": "62%",
        "background-clip": "none",
        "border-width": 2,
        "border-color": muted,
      },
    },
    // Shape by family (what kind of thing), icon + colour by exact type.
    ...families.map((family) => ({
      selector: `node[family = "${family}"]`,
      style: { shape: FAMILY_SHAPE[family] },
    })),
    ...knownEntityTypes().map((type) => {
      const color = typeColor(type, light);
      return {
        selector: `node[type = "${type}"]`,
        style: {
          "border-color": color,
          "background-color": color,
          "background-opacity": 0.14,
          "background-image": iconDataUri(type, color),
        },
      };
    }),
    {
      selector: "node[?seed]",
      style: { "border-style": "double", "border-width": 5, width: 32, height: 32 },
    },
    { selector: "node[?noise]", style: { opacity: 0.55, "border-style": "dashed" } },
    // A pivot started from this indicator: an outer ring in plain ink (the trace colour stays
    // for selection and highlights). `pivots` is set only while the marker toggle is on.
    {
      selector: "node[pivots > 0]",
      style: {
        "outline-width": 1.5,
        "outline-color": ink,
        "outline-opacity": 0.85,
        "outline-offset": 3,
        "outline-style": "solid",
      },
    },
    {
      selector: 'node[type = "cluster"]',
      style: {
        shape: "round-octagon",
        width: 36,
        height: 36,
        "border-style": "dotted",
      },
    },
    {
      selector: "node[?flagged]",
      style: { "underlay-color": danger, "underlay-opacity": 0.35, "underlay-padding": 6 },
    },
    {
      selector: "node:selected",
      style: {
        "border-color": trace,
        "border-width": 3,
        "underlay-color": trace,
        "underlay-opacity": 0.2,
        "underlay-padding": 5,
      },
    },
    {
      selector: "edge",
      style: {
        width: 1,
        "line-color": seam,
        "target-arrow-color": seam,
        "target-arrow-shape": "triangle",
        "arrow-scale": 0.6,
        "curve-style": "bezier",
      },
    },
    { selector: 'edge[strength = "high"]', style: { width: 2 } },
    { selector: 'edge[strength = "medium"]', style: { width: 1.5 } },
    { selector: 'edge[strength = "low"]', style: { width: 1, "line-style": "dashed" } },
    { selector: "edge[?aggregated]", style: { "line-style": "dotted" } },
    {
      selector: "edge.hover, edge:selected",
      style: { "line-color": trace, "target-arrow-color": trace, width: 2 },
    },
    { selector: ".dim", style: { opacity: 0.15 } },
    {
      selector: ".hl",
      style: {
        "underlay-color": trace,
        "underlay-opacity": 0.35,
        "underlay-padding": 7,
        "line-color": trace,
        "target-arrow-color": trace,
      },
    },
    // The input of the pivot hovered in the feed or reached in a replay (its results are `.hl`).
    {
      selector: "node.pivot-in",
      style: {
        "outline-width": 3,
        "outline-color": trace,
        "outline-opacity": 1,
        "outline-offset": 4,
        "outline-style": "solid",
        "underlay-color": trace,
        "underlay-opacity": 0.2,
        "underlay-padding": 6,
      },
    },
    {
      selector: ".path",
      style: {
        "line-color": trace,
        "target-arrow-color": trace,
        width: 2.5,
        "border-color": trace,
      },
    },
  ];
}
