import { ChevronDown } from "lucide-react";
import { useMemo, useState } from "react";
import { cn } from "../../lib/utils";
import {
  tokenizeYaml,
  yamlSections,
  type YamlLine,
  type YamlSection,
  type YamlTokenKind,
} from "../../lib/yaml";

/**
 * Rule text as an editor shows it (T2.32): line numbers, syntax colours, top-level blocks that
 * fold. The text is third-party or analyst text: every span is a React text node, never HTML,
 * and nothing in it is followed or fetched. Colours come from classes only (strict CSP).
 */

const TOKEN_CLASS: Record<YamlTokenKind, string> = {
  topkey: "font-semibold text-syn-key",
  key: "text-syn-key",
  field: "text-syn-field",
  modifier: "text-syn-modifier",
  string: "text-syn-string",
  number: "text-syn-number",
  keyword: "text-syn-number",
  comment: "text-faint italic",
  punct: "text-muted",
  plain: "",
};

// The viewer's rows and the editor's two layers share these, so their text lines up exactly.
const CODE = "font-mono text-[0.75rem] leading-[1.6] [tab-size:2]";
const ROW = "min-h-[1lh] pr-3 pl-14 whitespace-pre-wrap [overflow-wrap:anywhere]";
const GUTTER = "absolute left-0 w-9 text-right text-faint select-none";

function Tokens({ line }: { line: YamlLine }) {
  return (
    <>
      {line.tokens.map((token, i) =>
        token.kind === "plain" ? (
          token.text
        ) : (
          <span key={i} className={TOKEN_CLASS[token.kind]}>
            {token.text}
          </span>
        ),
      )}
    </>
  );
}

/** Blocks folded when a rule opens: its tests repeat the detection values line by line. */
const FOLDED: readonly string[] = ["tests"];

export function YamlView({
  text,
  label,
  folded = FOLDED,
  className,
}: {
  text: string;
  /** What this text is, for assistive technology ("Athar rule (YAML)"). */
  label: string;
  /** Top-level keys folded at first. */
  folded?: readonly string[];
  className?: string;
}) {
  const lines = useMemo(() => tokenizeYaml(text.replace(/\n+$/, "")), [text]);
  const sections = useMemo(() => yamlSections(lines), [lines]);
  const [closed, setClosed] = useState<ReadonlySet<string>>(() => new Set(folded));
  const toggle = (key: string) =>
    setClosed((prev) => {
      const next = new Set(prev);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  const byStart = new Map<number, YamlSection>(sections.map((s) => [s.start, s]));
  const hidden = (index: number) =>
    sections.some((s) => closed.has(s.key) && index > s.start && index <= s.end);

  return (
    <div
      role="group"
      aria-label={label}
      className={cn(
        "overflow-auto rounded-[3px] border border-seam bg-ground py-1.5",
        CODE,
        className,
      )}
    >
      {lines.map((line, index) => {
        if (hidden(index)) return null;
        const section = byStart.get(index);
        const isClosed = section !== undefined && closed.has(section.key);
        return (
          <div key={index} className={cn("relative", ROW)}>
            <span aria-hidden className={GUTTER}>
              {index + 1}
            </span>
            {section && (
              <button
                type="button"
                aria-expanded={!isClosed}
                aria-label={`${isClosed ? "Unfold" : "Fold"} ${section.key}`}
                onClick={() => toggle(section.key)}
                className="absolute left-9.5 flex h-[1lh] w-4 items-center justify-center text-faint hover:text-ink"
              >
                <ChevronDown
                  size={11}
                  aria-hidden
                  className={cn("transition-transform duration-150", isClosed && "-rotate-90")}
                />
              </button>
            )}
            <Tokens line={line} />
            {section && isClosed && (
              <button
                type="button"
                onClick={() => toggle(section.key)}
                className="ml-2 rounded-[2px] border border-seam px-1 font-sans text-[0.6875rem] text-muted hover:border-seam-strong hover:text-ink"
              >
                {section.end - section.start} lines folded
              </button>
            )}
          </div>
        );
      })}
    </div>
  );
}

/**
 * The same view, editable: a transparent textarea over the coloured text, both in one box that
 * grows with the text, so the caret and the colours can never drift apart while scrolling.
 */
export function YamlEditor({
  id,
  value,
  onChange,
  label,
  placeholder,
  className,
}: {
  id: string;
  value: string;
  onChange: (value: string) => void;
  label: string;
  placeholder?: string;
  className?: string;
}) {
  const lines = useMemo(() => tokenizeYaml(value), [value]);
  return (
    <div
      className={cn(
        "max-h-[34rem] overflow-auto rounded-[3px] border border-seam-strong bg-ground",
        "focus-within:border-trace focus-within:shadow-[0_0_0_1px_var(--trace)]",
        CODE,
        className,
      )}
    >
      <div className="relative min-h-[14lh]">
        <div aria-hidden className="py-1.5">
          {lines.map((line, index) => (
            <div key={index} className={cn("relative", ROW)}>
              <span className={GUTTER}>{index + 1}</span>
              <Tokens line={line} />
            </div>
          ))}
        </div>
        <textarea
          id={id}
          aria-label={label}
          value={value}
          placeholder={placeholder}
          onChange={(e) => onChange(e.target.value)}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          autoComplete="off"
          className={cn(
            "absolute inset-0 block h-full w-full resize-none overflow-hidden bg-transparent py-1.5",
            "text-transparent caret-trace outline-none",
            ROW,
          )}
        />
      </div>
    </div>
  );
}
