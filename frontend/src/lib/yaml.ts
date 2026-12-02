/**
 * A YAML tokenizer for display only (T2.32): it colours a rule's text, it never parses it.
 * What a rule means is read server-side by `tia.athar.loader`; this only splits each line into
 * spans, so a text it misreads is at worst coloured oddly. Every span is rendered as text.
 */

export type YamlTokenKind =
  | "key"
  | "topkey"
  | "field"
  | "modifier"
  | "string"
  | "number"
  | "keyword"
  | "comment"
  | "punct"
  | "plain";

export type YamlToken = { text: string; kind: YamlTokenKind };

export type YamlLine = { tokens: YamlToken[]; indent: number; blank: boolean };

/** A top-level block (`tests:` and its lines): what the viewer can fold. */
export type YamlSection = { key: string; start: number; end: number };

const NUMBER = /^[-+]?(\d+(\.\d+)?|0x[0-9a-fA-F]+)$/;
const KEYWORD = /^(true|false|null|~|yes|no|on|off)$/i;
const BLOCK = /^[|>][-+0-9]*$/;
// A key: quoted, or plain text up to a colon followed by a space or the end of the line.
const KEY =
  /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#'"[\]{},&*!|>%@`-][^#]*?|-[^\s#][^#]*?)(\s*):(?=\s|$)/;

function push(tokens: YamlToken[], text: string, kind: YamlTokenKind) {
  if (text) tokens.push({ text, kind });
}

function scalarKind(text: string): YamlTokenKind {
  if (NUMBER.test(text)) return "number";
  if (KEYWORD.test(text)) return "keyword";
  return "string";
}

/** `http.title|contains` as a field and its modifiers; anything else as a plain key. */
function keyTokens(tokens: YamlToken[], key: string, top: boolean) {
  if (top) return push(tokens, key, "topkey");
  const quoted = key.startsWith("'") || key.startsWith('"');
  if (quoted || !(key.includes(".") || key.includes("|"))) return push(tokens, key, "key");
  const [name, ...modifiers] = key.split("|");
  push(tokens, name, "field");
  for (const modifier of modifiers) {
    push(tokens, "|", "punct");
    push(tokens, modifier, "modifier");
  }
}

/** The end (exclusive) of a quoted scalar starting at `from`, or -1 when it does not close. */
function closing(text: string, from: number): number {
  const quote = text[from];
  for (let i = from + 1; i < text.length; i++) {
    if (quote === '"' && text[i] === "\\") {
      i++;
    } else if (text[i] === quote) {
      if (quote === "'" && text[i + 1] === "'") i++;
      else return i + 1;
    }
  }
  return -1;
}

type State = {
  /** Inside a block scalar (`|`, `>`): the indent of the line that opened it. */
  block: number | null;
  /** Inside a quoted scalar left open on an earlier line: its quote. */
  quote: string | null;
};

/** A value (after `key: ` or `- `): quoted text, a flow list, a block marker or a plain scalar. */
function valueTokens(tokens: YamlToken[], text: string, state: State, indent: number) {
  let rest = text;
  while (rest) {
    const space = /^\s+/.exec(rest);
    if (space) {
      push(tokens, space[0], "plain");
      rest = rest.slice(space[0].length);
      continue;
    }
    const head = rest[0];
    if (head === "#") {
      push(tokens, rest, "comment");
      return;
    }
    if (head === "'" || head === '"') {
      const end = closing(rest, 0);
      if (end === -1) {
        push(tokens, rest, "string");
        state.quote = head;
        return;
      }
      push(tokens, rest.slice(0, end), "string");
      rest = rest.slice(end);
      continue;
    }
    if ("[]{},".includes(head)) {
      push(tokens, head, "punct");
      rest = rest.slice(1);
      continue;
    }
    // A plain scalar: up to a comment, or to the next flow punctuation inside a flow list.
    const inFlow = tokens.some((t) => t.kind === "punct" && (t.text === "[" || t.text === "{"));
    const stop = inFlow ? /\s+#|[,\]}]/.exec(rest) : /\s+#/.exec(rest);
    const scalar = (stop ? rest.slice(0, stop.index) : rest).trimEnd();
    if (!scalar) {
      push(tokens, rest, "plain"); // nothing this reader knows: shown as is, never dropped
      return;
    }
    if (BLOCK.test(scalar)) {
      push(tokens, scalar, "punct");
      state.block = indent;
    } else if (inFlow && scalar.includes(": ")) {
      const at = scalar.indexOf(": ");
      push(tokens, scalar.slice(0, at), "key");
      push(tokens, ":", "punct");
      rest = rest.slice(at + 1);
      continue;
    } else {
      push(tokens, scalar, scalarKind(scalar));
    }
    rest = rest.slice(scalar.length);
  }
}

function lineTokens(raw: string, state: State): YamlLine {
  const tokens: YamlToken[] = [];
  const indent = raw.length - raw.trimStart().length;
  const blank = raw.trim() === "";
  if (state.quote !== null) {
    // The rest of a quoted scalar that spans lines.
    const quote = state.quote;
    let end = -1;
    for (let i = 0; i < raw.length; i++) {
      if (quote === '"' && raw[i] === "\\") i++;
      else if (raw[i] === quote) {
        if (quote === "'" && raw[i + 1] === "'") i++;
        else {
          end = i + 1;
          break;
        }
      }
    }
    if (end === -1) {
      push(tokens, raw, "string");
      return { tokens, indent, blank };
    }
    push(tokens, raw.slice(0, end), "string");
    state.quote = null;
    valueTokens(tokens, raw.slice(end), state, indent);
    return { tokens, indent, blank };
  }
  if (state.block !== null) {
    if (blank || indent > state.block) {
      push(tokens, raw, "string");
      return { tokens, indent, blank };
    }
    state.block = null;
  }
  let rest = raw.slice(indent);
  push(tokens, raw.slice(0, indent), "plain");
  if (rest.startsWith("#")) {
    push(tokens, rest, "comment");
    return { tokens, indent, blank };
  }
  if (rest === "---" || rest === "...") {
    push(tokens, rest, "punct");
    return { tokens, indent, blank };
  }
  let column = indent;
  for (let dash = /^-(\s+|$)/.exec(rest); dash; dash = /^-(\s+|$)/.exec(rest)) {
    push(tokens, "-", "punct");
    push(tokens, dash[1], "plain");
    rest = rest.slice(dash[0].length);
    column += dash[0].length;
  }
  const key = KEY.exec(rest);
  if (key) {
    keyTokens(tokens, key[1], column === 0);
    push(tokens, key[2], "plain");
    push(tokens, ":", "punct");
    rest = rest.slice(key[0].length);
  }
  valueTokens(tokens, rest, state, column);
  return { tokens, indent, blank };
}

/** The text as lines of coloured spans. Joining every span gives the text back, unchanged. */
export function tokenizeYaml(text: string): YamlLine[] {
  const state: State = { block: null, quote: null };
  return text.split("\n").map((line) => lineTokens(line.replace(/\r$/, ""), state));
}

/** The top-level blocks that span more than one line, by their key. */
export function yamlSections(lines: YamlLine[]): YamlSection[] {
  const sections: YamlSection[] = [];
  let open: YamlSection | null = null;
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    const first = line.tokens.at(0);
    if (first?.kind === "topkey") {
      if (open && open.end > open.start) sections.push(open);
      open = { key: first.text, start: index, end: index };
    } else if (open && !line.blank) {
      open.end = index;
    }
  }
  if (open && open.end > open.start) sections.push(open);
  return sections;
}
