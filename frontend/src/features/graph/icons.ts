import { escapeXml } from "./exportSvg";
import { entityMeta } from "../../lib/entities";

const cache = new Map<string, string>();

/** The type's lucide icon as an SVG data URI for Cytoscape (CSP allows `img-src data:`).
 *  Built from the icon's raw nodes (lucide), every attribute XML-escaped. */
export function iconDataUri(type: string, color: string): string {
  const key = `${type}|${color}`;
  const hit = cache.get(key);
  if (hit) return hit;
  const children = entityMeta(type)
    .glyph.map(([tag, attrs]) => {
      const rendered = Object.entries(attrs)
        .map(([name, value]) => `${name}="${escapeXml(String(value))}"`)
        .join(" ");
      return `<${tag} ${rendered}/>`;
    })
    .join("");
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" ` +
    `fill="none" stroke="${escapeXml(color)}" stroke-width="2" stroke-linecap="round" ` +
    `stroke-linejoin="round">${children}</svg>`;
  const uri = `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
  cache.set(key, uri);
  return uri;
}
