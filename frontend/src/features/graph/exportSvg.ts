import type { Core } from "cytoscape";

// Own SVG writer: the usual extension (cytoscape-svg) is GPL-3.0, incompatible with an
// undecided project licence. Every label is XML-escaped: entity values are untrusted.
const ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&apos;",
};

export function escapeXml(text: string): string {
  return text.replace(/[&<>"']/g, (c) => ESCAPES[c] ?? c);
}

export function graphToSvg(cy: Core): string {
  const box = cy.elements().boundingBox({});
  const pad = 40;
  const width = Math.max(1, Math.ceil(box.w + pad * 2));
  const height = Math.max(1, Math.ceil(box.h + pad * 2));
  const dx = pad - box.x1;
  const dy = pad - box.y1;
  const parts: string[] = [];

  cy.edges(":visible").forEach((edge) => {
    const s = edge.source().position();
    const t = edge.target().position();
    const color = edge.style("line-color") as string;
    const dash = edge.data("aggregated") ? ' stroke-dasharray="4 3"' : "";
    parts.push(
      `<line x1="${(s.x + dx).toFixed(1)}" y1="${(s.y + dy).toFixed(1)}" x2="${(t.x + dx).toFixed(1)}" y2="${(t.y + dy).toFixed(1)}" stroke="${escapeXml(color)}" stroke-width="1"${dash}/>`,
    );
  });

  cy.nodes(":visible").forEach((node) => {
    const p = node.position();
    const x = p.x + dx;
    const y = p.y + dy;
    const r = node.width() / 2;
    const border = escapeXml(node.style("border-color") as string);
    const fill = escapeXml(node.style("background-color") as string);
    parts.push(
      `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${r.toFixed(1)}" fill="${fill}" fill-opacity="0.2" stroke="${border}" stroke-width="2"/>`,
    );
    const lines = String(node.data("label") ?? "").split("\n");
    lines.forEach((line, i) => {
      parts.push(
        `<text x="${x.toFixed(1)}" y="${(y + r + 11 + i * 11).toFixed(1)}" font-family="monospace" font-size="9" text-anchor="middle" fill="#444">${escapeXml(line)}</text>`,
      );
    });
  });

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">`,
    `<rect width="100%" height="100%" fill="#ffffff"/>`,
    ...parts,
    "</svg>",
  ].join("\n");
}

export function download(filename: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
