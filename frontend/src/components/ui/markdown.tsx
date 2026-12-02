import { Fragment, type ReactNode } from "react";
import { cn } from "../../lib/utils";

/**
 * Read-only Markdown view for the reports (CommonMark subset: headings, paragraphs, emphasis,
 * code, lists, tables, block quotes, rules).
 *
 * Safe by construction, because a report carries LLM and third-party text (AGENTS.md: never
 * render LLM text as HTML):
 * - the text becomes React elements and text nodes only: no innerHTML, raw HTML shows as text;
 * - nothing is fetched or followed: an image shows its alt text, a link its label and target
 *   as plain text (no href), so no beacon, no tracking pixel, no click-through;
 * - nesting is capped (MAX_DEPTH), so hostile input cannot blow the stack.
 */
export function Markdown({ source, className }: { source: string; className?: string }) {
  return (
    <div className={cn("text-sm leading-relaxed text-ink", className)}>
      {blocks(source.replace(/\r\n?/g, "\n").split("\n"), 0)}
    </div>
  );
}

const MAX_DEPTH = 8;

const HEADING = /^(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$/;
const RULE = /^ {0,3}([-*_])([ \t]*\1){2,}[ \t]*$/;
const FENCE = /^ {0,3}(`{3,}|~{3,})/;
const QUOTE = /^ {0,3}> ?/;
const LIST_ITEM = /^( {0,3})([-*+]|\d{1,9}[.)])[ \t]+(.*)$/;
const TABLE_SEP = /^\|?[ \t]*:?-+:?[ \t]*(\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$/;

const HEADING_CLASS = [
  "mt-6 mb-3 border-b border-seam pb-2 text-xl font-semibold first:mt-0",
  "mt-6 mb-2 border-b border-seam pb-1.5 text-lg font-semibold first:mt-0",
  "mt-5 mb-2 text-base font-semibold first:mt-0",
  "mt-4 mb-1.5 text-sm font-semibold first:mt-0",
  "mt-4 mb-1 text-sm font-semibold text-muted first:mt-0",
  "mt-4 mb-1 text-xs font-semibold tracking-[0.08em] text-muted uppercase first:mt-0",
];

function isBlank(line: string): boolean {
  return line.trim() === "";
}

function isTableStart(lines: string[], i: number): boolean {
  return lines[i].includes("|") && i + 1 < lines.length && TABLE_SEP.test(lines[i + 1].trim());
}

/** A line that ends a paragraph: a new block starts there. */
function startsBlock(lines: string[], i: number): boolean {
  const line = lines[i];
  return (
    HEADING.test(line) ||
    RULE.test(line) ||
    FENCE.test(line) ||
    QUOTE.test(line) ||
    LIST_ITEM.test(line) ||
    isTableStart(lines, i)
  );
}

function blocks(lines: string[], depth: number): ReactNode[] {
  if (depth > MAX_DEPTH) return [<p key="deep">{lines.join(" ")}</p>];
  const out: ReactNode[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const key = out.length;
    if (isBlank(line)) {
      i++;
      continue;
    }

    const fence = FENCE.exec(line);
    if (fence) {
      const marker = fence[1];
      const body: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(marker)) body.push(lines[i++]);
      i++; // the closing fence (or the end)
      out.push(
        <pre
          key={key}
          className="my-3 overflow-x-auto rounded-[3px] border border-seam bg-ground px-3 py-2 font-mono text-xs"
        >
          <code>{body.join("\n")}</code>
        </pre>,
      );
      continue;
    }

    const heading = HEADING.exec(line);
    if (heading) {
      const level = heading[1].length;
      const Tag = `h${level}` as "h1";
      out.push(
        <Tag key={key} className={HEADING_CLASS[level - 1]}>
          {inline(heading[2], depth)}
        </Tag>,
      );
      i++;
      continue;
    }

    if (RULE.test(line)) {
      out.push(<hr key={key} className="my-5 border-seam" />);
      i++;
      continue;
    }

    if (isTableStart(lines, i)) {
      const rows: string[] = [];
      const align = splitRow(lines[i + 1]).map((c) => {
        const cell = c.trim();
        if (cell.startsWith(":") && cell.endsWith(":")) return "center" as const;
        if (cell.endsWith(":")) return "right" as const;
        return "left" as const;
      });
      const head = splitRow(lines[i]);
      i += 2;
      while (i < lines.length && !isBlank(lines[i]) && lines[i].includes("|"))
        rows.push(lines[i++]);
      out.push(
        <div key={key} className="my-3 overflow-x-auto rounded-[3px] border border-seam">
          <table className="w-full border-collapse text-[0.8125rem]">
            <thead className="bg-raised">
              <tr>
                {head.map((cell, c) => (
                  <th
                    key={c}
                    style={{ textAlign: align[c] ?? "left" }}
                    className="border-b border-seam-strong px-2.5 py-1.5 font-semibold whitespace-nowrap"
                  >
                    {inline(cell.trim(), depth)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, r) => {
                const cells = splitRow(row);
                return (
                  <tr key={r} className="border-b border-seam last:border-b-0 even:bg-raised/40">
                    {head.map((_, c) => (
                      <td
                        key={c}
                        style={{ textAlign: align[c] ?? "left" }}
                        className="px-2.5 py-1.5 align-top break-words"
                      >
                        {inline((cells[c] ?? "").trim(), depth)}
                      </td>
                    ))}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    if (QUOTE.test(line)) {
      const inner: string[] = [];
      while (i < lines.length && QUOTE.test(lines[i])) inner.push(lines[i++].replace(QUOTE, ""));
      out.push(
        <blockquote key={key} className="my-3 border-l-2 border-seam-strong pl-3 text-muted">
          {blocks(inner, depth + 1)}
        </blockquote>,
      );
      continue;
    }

    const item = LIST_ITEM.exec(line);
    if (item) {
      const ordered = /\d/.test(item[2]);
      const start = ordered ? parseInt(item[2], 10) : undefined;
      const items: string[][] = [];
      while (i < lines.length) {
        const m = LIST_ITEM.exec(lines[i]);
        if (m && /\d/.test(m[2]) === ordered) {
          const indent = m[1].length + m[2].length + 1;
          const body = [m[3]];
          i++;
          // The item's own lines: indented ones (nested blocks), lazy paragraph continuations.
          while (i < lines.length) {
            const next = lines[i];
            if (isBlank(next)) {
              const after = lines[i + 1];
              if (after !== undefined && /^\s/.test(after) && !isBlank(after)) {
                body.push("");
                i++;
                continue;
              }
              break;
            }
            const leading = next.length - next.trimStart().length;
            if (leading >= Math.min(indent, 4)) body.push(next.slice(Math.min(leading, indent)));
            else if (!startsBlock(lines, i)) body.push(next);
            else break;
            i++;
          }
          items.push(body);
          // A blank line between two items of the same list keeps the list going.
          if (i < lines.length && isBlank(lines[i])) {
            const nextItem = LIST_ITEM.exec(lines[i + 1] ?? "");
            if (nextItem && /\d/.test(nextItem[2]) === ordered) i++;
          }
        } else break;
      }
      const ListTag = ordered ? "ol" : "ul";
      out.push(
        <ListTag
          key={key}
          start={start !== undefined && start !== 1 ? start : undefined}
          className={cn("my-2 space-y-1 pl-5", ordered ? "list-decimal" : "list-disc")}
        >
          {items.map((body, n) => (
            <li key={n} className="pl-1 marker:text-muted">
              {listItem(body, depth)}
            </li>
          ))}
        </ListTag>,
      );
      continue;
    }

    const para: string[] = [line];
    i++;
    while (i < lines.length && !isBlank(lines[i]) && !startsBlock(lines, i)) para.push(lines[i++]);
    out.push(
      <p key={key} className="my-2.5">
        {paragraph(para, depth)}
      </p>,
    );
  }
  return out;
}

/** A tight item (one paragraph) renders inline; anything more renders as blocks. */
function listItem(body: string[], depth: number): ReactNode {
  const firstBreak = body.findIndex((l, n) => n > 0 && (isBlank(l) || startsBlock(body, n)));
  if (firstBreak === -1) return paragraph(body, depth);
  return (
    <>
      {paragraph(body.slice(0, firstBreak), depth)}
      {blocks(body.slice(firstBreak), depth + 1)}
    </>
  );
}

/** Lines of one paragraph: soft breaks become spaces, a trailing "\" or two spaces a <br>. */
function paragraph(lines: string[], depth: number): ReactNode {
  return lines.map((raw, n) => {
    const hard = n < lines.length - 1 && (/ {2,}$/.test(raw) || /(^|[^\\])\\$/.test(raw));
    const text = hard ? raw.replace(/( {2,}|\\)$/, "") : raw.trim();
    return (
      <Fragment key={n}>
        {inline(text.trim(), depth)}
        {n < lines.length - 1 && (hard ? <br /> : " ")}
      </Fragment>
    );
  });
}

/** Cells of a table row: split on "|" outside code spans and escapes. */
function splitRow(row: string): string[] {
  let text = row.trim();
  if (text.startsWith("|")) text = text.slice(1);
  if (text.endsWith("|") && !text.endsWith("\\|")) text = text.slice(0, -1);
  const cells: string[] = [];
  let cell = "";
  let inCode = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\" && text[i + 1] === "|") {
      cell += "\\|";
      i++;
    } else if (ch === "`") {
      inCode = !inCode;
      cell += ch;
    } else if (ch === "|" && !inCode) {
      cells.push(cell);
      cell = "";
    } else cell += ch;
  }
  cells.push(cell);
  return cells;
}

const ESCAPABLE = /[!-/:-@[-`{-~]/;

/** Index of the closing delimiter, skipping escapes and code spans; -1 when there is none. */
function findClose(text: string, from: number, delim: string): number {
  for (let i = from; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "`") {
      const run = /^`+/.exec(text.slice(i))![0];
      const end = text.indexOf(run, i + run.length);
      if (end !== -1) i = end + run.length - 1;
      continue;
    }
    if (text.startsWith(delim, i)) {
      // A single "*" or "_" is not the half of a "**" / "__".
      if (delim.length === 1 && text[i + 1] === delim) {
        i++;
        continue;
      }
      if (/\s/.test(text[i - 1] ?? " ")) continue; // a closer is not preceded by a space
      if (delim[0] === "_" && /[\p{L}\p{N}]/u.test(text[i + delim.length] ?? "")) continue;
      return i;
    }
  }
  return -1;
}

/** Index of the "]" that closes the "[" at `open`, or -1. */
function findBracket(text: string, open: number): number {
  let level = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === "\\") i++;
    else if (text[i] === "[") level++;
    else if (text[i] === "]" && --level === 0) return i;
  }
  return -1;
}

function inline(text: string, depth: number): ReactNode[] {
  const out: ReactNode[] = [];
  let buf = "";
  const flush = () => {
    if (buf) out.push(buf);
    buf = "";
  };
  if (depth > MAX_DEPTH) return [text];

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];

    if (ch === "\\" && i + 1 < text.length && ESCAPABLE.test(text[i + 1])) {
      buf += text[++i];
      continue;
    }

    if (ch === "`") {
      const run = /^`+/.exec(text.slice(i))![0];
      const end = text.indexOf(run, i + run.length);
      if (end !== -1) {
        flush();
        let code = text.slice(i + run.length, end);
        if (code.length > 2 && code.startsWith(" ") && code.endsWith(" ")) code = code.slice(1, -1);
        out.push(
          <code
            key={out.length}
            className="rounded-[2px] border border-seam bg-ground px-1 font-mono text-[0.8em]"
          >
            {code}
          </code>,
        );
        i = end + run.length - 1;
        continue;
      }
      buf += run;
      i += run.length - 1;
      continue;
    }

    if (ch === "*" || ch === "_") {
      const double = text[i + 1] === ch;
      const delim = double ? ch + ch : ch;
      const opensWord = !/\s/.test(text[i + delim.length] ?? " ");
      const intraword = ch === "_" && /[\p{L}\p{N}]/u.test(text[i - 1] ?? "");
      const close = opensWord && !intraword ? findClose(text, i + delim.length, delim) : -1;
      if (close > i + delim.length) {
        flush();
        const inner = inline(text.slice(i + delim.length, close), depth + 1);
        out.push(
          double ? (
            <strong key={out.length} className="font-semibold">
              {inner}
            </strong>
          ) : (
            <em key={out.length}>{inner}</em>
          ),
        );
        i = close + delim.length - 1;
        continue;
      }
      buf += delim;
      i += delim.length - 1;
      continue;
    }

    // Links and images: never followed or fetched. Shown as their text, target in plain text.
    if (ch === "[" || (ch === "!" && text[i + 1] === "[")) {
      const open = ch === "!" ? i + 1 : i;
      const close = findBracket(text, open);
      if (close !== -1 && text[close + 1] === "(") {
        const end = text.indexOf(")", close + 2);
        if (end !== -1) {
          flush();
          const label = inline(text.slice(open + 1, close), depth + 1);
          const target = text.slice(close + 2, end).trim();
          out.push(
            <span key={out.length}>
              {ch === "!" ? <>[image: {label}]</> : label}
              {target && <span className="font-mono text-[0.8em] text-muted"> ({target})</span>}
            </span>,
          );
          i = end;
          continue;
        }
      }
    }

    buf += ch;
  }
  flush();
  return out;
}
