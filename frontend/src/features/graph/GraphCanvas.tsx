import cytoscape, {
  type Core,
  type EdgeSingular,
  type ElementDefinition,
  type EventObject,
  type LayoutOptions,
  type NodeSingular,
} from "cytoscape";
import fcose from "cytoscape-fcose";
import { useEffect, useLayoutEffect, useRef } from "react";
import { type Band, type CaseGraph } from "../../api/client";
import { abbreviate, entityMeta } from "../../lib/entities";
import { graphStylesheet } from "./graphStyle";

cytoscape.use(fcose);

export type LayoutName = "fcose" | "concentric" | "breadthfirst" | "grid";
export type Strength = "low" | "medium" | "high";
export type TimeWindow = { from: string; to: string }; // ISO dates (yyyy-mm-dd), "" = open
const RANK: Record<Strength, number> = { low: 1, medium: 2, high: 3 };
const BAND_TO_STRENGTH: Record<Band, Strength> = { weak: "low", medium: "medium", strong: "high" };
export type EdgeHover = { x: number; y: number; id: string } | null;

type Props = {
  graph: CaseGraph;
  hiddenTypes: Set<string>;
  hideNoise: boolean;
  /** Show hidden-by-default noise (public CA names); off by default. */
  showHidden: boolean;
  hiddenSources: Set<string>;
  minStrength: Strength;
  window: TimeWindow;
  emphasis: string[];
  /** Inputs of the pivots hovered in the feed or reached in a replay. */
  pivotInputs: string[];
  /** Entity id -> pivots run from it (empty while the marker toggle is off). */
  pivotSources: Map<string, number>;
  selectedId: string | null;
  highlightPath: string[];
  layoutRequest: { name: LayoutName; nonce: number };
  onSelect: (id: string | null) => void;
  onContextMenu: (id: string, x: number, y: number) => void;
  onEdgeHover: (hover: EdgeHover) => void;
  onReady: (cy: Core) => void;
};

const LARGE = 300;

function text(value: unknown): string {
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}

function toElements(graph: CaseGraph): ElementDefinition[] {
  const nodes: ElementDefinition[] = graph.entities.map((e) => {
    const meta = entityMeta(e.type);
    const attrs = e.attributes;
    const label =
      e.type === "cluster"
        ? `CLU ${text(attrs.member_type)} x${text(attrs.count) || "?"}`
        : `${meta.code} ${abbreviate(e.value, 28)}`;
    return {
      group: "nodes",
      data: {
        id: e.id,
        type: e.type,
        value: e.value,
        family: meta.family,
        label,
        seed: attrs.seed === true,
        noise: Array.isArray(attrs.noise) && attrs.noise.length > 0,
        hidden: e.hidden === true,
        flagged: Array.isArray(attrs.injection_flags) && attrs.injection_flags.length > 0,
      },
    };
  });
  const ids = new Set(graph.entities.map((e) => e.id));
  const edges: ElementDefinition[] = graph.relationships
    .filter((r) => ids.has(r.src) && ids.has(r.dst))
    .map((r) => ({
      group: "edges",
      data: {
        id: r.id,
        source: r.src,
        target: r.dst,
        type: r.type,
        aggregated: r.attributes.aggregated === true,
        sources: r.provenance.sources ?? [],
        // Computed link strength band (scoring rules); the transform prior when not scored.
        strength: r.score?.band
          ? BAND_TO_STRENGTH[r.score.band]
          : text(r.attributes.strength) || "medium",
        firstSeen: text(r.attributes.first_seen),
        lastSeen: text(r.attributes.last_seen),
      },
    }));
  return [...nodes, ...edges];
}

function layoutOptions(name: LayoutName, size: number, randomize: boolean): LayoutOptions {
  const animate = size < LARGE;
  if (name === "fcose") {
    // fcose options are not in Cytoscape's LayoutOptions union (extension layout).
    const fcoseOptions: Record<string, unknown> = {
      name,
      randomize,
      animate,
      animationDuration: 350,
      fit: randomize,
      quality: size > 600 ? "draft" : "default",
      nodeRepulsion: 6000,
      idealEdgeLength: 70,
      // Unlinked nodes (seed hashes, lone lookups) are tiled in a grid. fcose spaces the tiles
      // by node size only (10 px): labels up to `text-max-width` (140 px, graphStyle.ts) wide
      // and two lines high overlapped their neighbours (HR-17 review 2026-11-28).
      tilingPaddingHorizontal: 120,
      tilingPaddingVertical: 32,
    };
    return fcoseOptions as unknown as LayoutOptions;
  }
  return { name, animate, animationDuration: 350, fit: true };
}

export function GraphCanvas(props: Props) {
  const container = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const keyCursor = useRef(0);
  // Arrows cycle through the anchor's neighbours; a click or Enter moves the anchor.
  const anchor = useRef<string | null>(null);
  const handlers = useRef(props);
  useLayoutEffect(() => {
    handlers.current = props;
  });

  // Init once.
  useEffect(() => {
    if (!container.current) return;
    // Mounted once the graph has loaded, so its size is known for renderer options (fixed at init).
    const large = handlers.current.graph.entities.length > LARGE;
    const cy = cytoscape({
      container: container.current,
      style: graphStylesheet(large),
      minZoom: 0.05,
      maxZoom: 4,
      wheelSensitivity: 0.25,
      boxSelectionEnabled: true,
      // Renderer options are fixed at init: cache the canvas while panning/zooming so large
      // graphs (1,000 nodes) stay smooth.
      textureOnViewport: true,
      hideEdgesOnViewport: large,
      motionBlur: false,
      pixelRatio: Math.min(window.devicePixelRatio || 1, 2),
    });
    const node = (e: EventObject) => e.target as NodeSingular;
    const edge = (e: EventObject) => e.target as EdgeSingular;
    cy.on("tap", "node", (e: EventObject) => {
      anchor.current = node(e).id();
      keyCursor.current = -1;
      handlers.current.onSelect(node(e).id());
    });
    cy.on("tap", (e: EventObject) => {
      if (e.target === cy) handlers.current.onSelect(null);
    });
    cy.on("cxttap", "node", (e: EventObject) => {
      const p = e.renderedPosition;
      const rect = container.current?.getBoundingClientRect();
      handlers.current.onSelect(node(e).id());
      handlers.current.onContextMenu(node(e).id(), (rect?.left ?? 0) + p.x, (rect?.top ?? 0) + p.y);
    });
    cy.on("mouseover", "edge", (e: EventObject) => {
      edge(e).addClass("hover");
      const p = e.renderedPosition;
      const rect = container.current?.getBoundingClientRect();
      handlers.current.onEdgeHover({
        x: (rect?.left ?? 0) + p.x,
        y: (rect?.top ?? 0) + p.y,
        id: edge(e).id(),
      });
    });
    cy.on("mouseout", "edge", (e: EventObject) => {
      edge(e).removeClass("hover");
      handlers.current.onEdgeHover(null);
    });
    // Re-read the design tokens when the theme flips.
    const observer = new MutationObserver(() => cy.style(graphStylesheet(large)));
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme", "data-text-scale"],
    });
    // The panel can change size after mount (fonts, side panels): keep the canvas in sync.
    const resize = new ResizeObserver(() => cy.resize());
    resize.observe(container.current);
    cyRef.current = cy;
    handlers.current.onReady(cy);
    return () => {
      resize.disconnect();
      observer.disconnect();
      cy.destroy();
      cyRef.current = null;
    };
  }, []);

  // Sync elements incrementally: keep existing positions, place only the new nodes.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const wanted = toElements(props.graph);
    const wantedIds = new Set(wanted.map((e) => String(e.data.id)));
    const firstLoad = cy.elements().empty();
    const fresh = new Set<string>();
    cy.batch(() => {
      cy.elements().forEach((el) => {
        if (!wantedIds.has(el.id())) el.remove();
      });
      for (const def of wanted) {
        const existing = cy.getElementById(String(def.data.id));
        if (existing.nonempty()) {
          existing.data(def.data);
        } else {
          cy.add(def);
          if (def.group === "nodes") fresh.add(String(def.data.id));
        }
      }
      // New nodes start next to an already placed neighbour, so growth is visible in place.
      if (!firstLoad) {
        for (const id of fresh) {
          const added = cy.nodes().getElementById(id);
          const anchors = added
            .neighborhood()
            .nodes()
            .filter((n) => !fresh.has(n.id()));
          if (anchors.nonempty()) {
            const box = anchors.boundingBox({});
            added.position({
              x: (box.x1 + box.x2) / 2 + (Math.random() - 0.5) * 80,
              y: (box.y1 + box.y2) / 2 + (Math.random() - 0.5) * 80,
            });
          }
        }
      }
    });
    if (fresh.size > 0) {
      const layout = cy.layout(layoutOptions("fcose", cy.nodes().length, firstLoad));
      if (firstLoad) layout.one("layoutstop", () => cy.fit(undefined, 40));
      layout.run();
    }
  }, [props.graph]);

  // Visibility filters.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      const from = props.window.from;
      const to = props.window.to ? `${props.window.to}T23:59:59` : "";
      cy.edges().forEach((edge) => {
        const sources = (edge.data("sources") as string[] | undefined) ?? [];
        const strength = (edge.data("strength") as Strength | undefined) ?? "medium";
        const first = String(edge.data("firstSeen") ?? "");
        const last = String(edge.data("lastSeen") ?? "");
        const hidden =
          (sources.length > 0 && sources.every((s) => props.hiddenSources.has(s))) ||
          RANK[strength] < RANK[props.minStrength] ||
          (from !== "" && last !== "" && last < from) || // ended before the window
          (to !== "" && first !== "" && first > to); // started after the window
        edge.style("display", hidden ? "none" : "element");
      });
      cy.nodes().forEach((node) => {
        const hidden =
          props.hiddenTypes.has(String(node.data("type"))) ||
          (props.hideNoise && node.data("noise") === true) ||
          (!props.showHidden && node.data("hidden") === true);
        node.style("display", hidden && !node.data("seed") ? "none" : "element");
      });
    });
  }, [
    props.hiddenTypes,
    props.hideNoise,
    props.showHidden,
    props.hiddenSources,
    props.minStrength,
    props.window,
    props.graph,
  ]);

  // Cross-highlight from the run panel (feed hover, replay step): results lit, input ringed.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().removeClass("hl pivot-in");
      for (const id of props.emphasis) cy.getElementById(id).addClass("hl");
      for (const id of props.pivotInputs) cy.getElementById(id).addClass("pivot-in");
    });
  }, [props.emphasis, props.pivotInputs]);

  // Pivot-source markers: which indicators the analyst or the agent pivoted from.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.nodes().forEach((node) => {
        node.data("pivots", props.pivotSources.get(node.id()) ?? 0);
      });
    });
  }, [props.pivotSources, props.graph]);

  // Selection + "how we got here" highlight.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().unselect().removeClass("path");
      if (props.selectedId) cy.getElementById(props.selectedId).select();
      for (const id of props.highlightPath) cy.getElementById(id).addClass("path");
    });
  }, [props.selectedId, props.highlightPath]);

  // Explicit layout requests from the toolbar.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || props.layoutRequest.nonce === 0) return;
    cy.layout(layoutOptions(props.layoutRequest.name, cy.nodes().length, true)).run();
  }, [props.layoutRequest]);

  // Keyboard (docs/ux): arrows cycle the anchor node's neighbours, Enter re-anchors on the
  // selection (walk the graph hop by hop), C opens the pivot menu, F fits, Escape clears.
  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const cy = cyRef.current;
    if (!cy) return;
    const current = props.selectedId ? cy.nodes().getElementById(props.selectedId) : null;
    const pivot = anchor.current ? cy.nodes().getElementById(anchor.current) : null;
    if (e.key === "f" || e.key === "F") {
      cy.fit(undefined, 40);
    } else if (e.key === "Escape") {
      anchor.current = null;
      props.onSelect(null);
    } else if (e.key === "Enter" && current?.nonempty()) {
      anchor.current = current.id();
      keyCursor.current = -1;
    } else if (e.key.startsWith("Arrow")) {
      const base = pivot?.nonempty() ? pivot.neighborhood().nodes() : cy.nodes();
      const ordered = base
        .map((n) => ({ id: n.id(), visible: n.visible(), ...n.position() }))
        .filter((n) => n.visible)
        .sort((a, b) => a.x - b.x || a.y - b.y);
      if (ordered.length === 0) return;
      const ids = ordered.map((n) => n.id);
      const at =
        keyCursor.current < 0
          ? e.key === "ArrowLeft" || e.key === "ArrowUp"
            ? 0
            : -1
          : keyCursor.current % ids.length;
      const step = e.key === "ArrowLeft" || e.key === "ArrowUp" ? -1 : 1;
      keyCursor.current = (at + step + ids.length) % ids.length;
      const next = ids[keyCursor.current];
      props.onSelect(next);
      cy.animate({ center: { eles: cy.getElementById(next) } }, { duration: 150 });
    } else if ((e.key === "c" || e.key === "C") && current?.nonempty()) {
      const p = current.renderedPosition();
      const rect = container.current?.getBoundingClientRect();
      props.onContextMenu(current.id(), (rect?.left ?? 0) + p.x, (rect?.top ?? 0) + p.y);
    } else {
      return;
    }
    e.preventDefault();
  };

  return (
    <div
      ref={container}
      tabIndex={0}
      onKeyDown={onKeyDown}
      // Right-click belongs to the pivot menu: suppress the browser's own context menu.
      onContextMenu={(e) => e.preventDefault()}
      className="graticule h-full min-h-0 w-full outline-none focus-visible:shadow-[inset_0_0_0_1px_var(--trace)]"
      role="application"
      aria-label="Case graph. Arrows: cycle the anchor's neighbours. Enter: make the selection the anchor. C: pivot menu. F: fit. Escape: clear."
    />
  );
}
