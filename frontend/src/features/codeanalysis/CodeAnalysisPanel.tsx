import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Ban, ChevronDown, ExternalLink, FileCode2, Play, Square } from "lucide-react";
import { useEffect, useState } from "react";
import {
  codeAnalysisApi,
  graphApi,
  rulesApi,
  type AtharRule,
  type CodeAnalysis,
  type CodeAnalysisSummary,
  type CodeRule,
  type RepoQualification,
  type CodeTrait,
} from "../../api/client";
import { Button } from "../../components/ui/button";
import { cn } from "../../lib/utils";
import { NumberInput, TextInput } from "../cases/fields";
import { RuleRow } from "../graph/RunOutcome";

const KIND_LABEL: Record<string, string> = {
  http_server_header: "Server header",
  http_header: "HTTP header",
  http_header_name: "HTTP header (present)",
  html_title: "HTML title",
  http_body_string: "Body string",
  default_port: "Default port",
  uri_path: "URI path",
  tls_subject_cn: "Certificate subject CN",
  tls_subject_o: "Certificate subject O",
  tls_subject_ou: "Certificate subject OU",
  tls_issuer_cn: "Certificate issuer CN",
  tls_issuer_o: "Certificate issuer O",
  favicon_mmh3: "Favicon hash (Shodan)",
  favicon_sha256: "Favicon SHA-256",
  cert_sha1: "Certificate SHA-1",
  cert_sha256: "Certificate SHA-256",
};

const DROP_LABEL: Record<string, string> = {
  not_verbatim: "value not found at the cited lines",
  citation_outside_window: "cited lines do not exist",
  binary_file: "binary file",
  call_cap: "extraction call cap reached",
  certificate_unreadable: "certificate file unreadable",
};

const ACTIVE = new Set(["queued", "running"]);

// T2.28: the qualification's enums, in words (code-written; the model never writes text).
const CATEGORY_LABEL: Record<RepoQualification["category"], string> = {
  offensive_framework: "offensive framework",
  offensive_tool: "offensive tool, no server to expose",
  not_offensive: "not an offensive framework",
  unclear: "unclear",
};
const SIGNAL_LABEL: Record<string, string> = {
  c2_or_teamserver: "C2 or team server",
  agentic_pentest: "agentic pentest",
  red_team_platform: "red-team platform",
  phishing_kit: "phishing kit",
  implant_or_payload: "implant or payload",
  exploit_code: "exploit code",
  scanner_or_recon: "scanner or recon",
  developer_tool: "developer tool",
  library_or_sdk: "library or SDK",
  end_user_app: "end-user application",
  infrastructure_tool: "infrastructure tool",
  defensive_security: "defensive security",
  documentation_or_list: "documentation or list",
};
const signals = (q: RepoQualification) =>
  q.signals.map((s) => SIGNAL_LABEL[s] ?? s).join(", ") || "no signal";
// HR-41 (analyst 2026-11-14): 40 files, USD 0.50; the server enforces the same caps.
const MAX_FILES = 40;
const DEFAULT_USD = 0.5;

/**
 * Framework code analysis (T1.32, ADR-0008): a public GitHub repository becomes candidate
 * hunting rules, with no pivot. Paths and values come from the repository (adversary text):
 * every one is rendered as plain text, never as HTML, and rules are built server-side by code.
 */
export function CodeAnalysisPanel({
  caseId,
  onOpenRule,
}: {
  caseId: string;
  /** Open a rule in the case's Rules tab (a proposal key or a validated rule's id). */
  onOpenRule?: (target: string) => void;
}) {
  const list = useQuery({
    queryKey: ["code-analyses", caseId],
    queryFn: () => codeAnalysisApi.list(caseId),
    refetchInterval: (q) => (q.state.data?.some((a) => ACTIVE.has(a.status)) ? 3000 : false),
  });
  const [selected, setSelected] = useState<string | null>(null);
  const items = list.data ?? [];
  const current = selected ?? items[0]?.run_id ?? null;
  return (
    <div className="min-h-0 flex-1 overflow-y-auto p-4">
      <div className="mx-auto max-w-5xl space-y-6">
        <header>
          <h2 className="text-sm font-semibold">Framework code analysis</h2>
          <p className="mt-1 text-xs leading-relaxed text-muted">
            Give the URL of a public GitHub repository of an offensive framework. A model first
            checks from its description, topics and README that it is one (otherwise nothing is read
            and no rule is written). An agent then lists its files without reading them, picks the
            ones likely to hold what the framework&apos;s servers show by default, reads them, and
            keeps only values it can point to in the code. Rules are then written by code from those
            values: you read, edit and validate them in the Rules tab. Nothing is pivoted and no
            search is run: counting a Shodan rule stays your call.
          </p>
          <p className="mt-1 text-[0.6875rem] text-faint">
            Passive for the framework&apos;s servers, but GitHub sees the reads. An analysis makes
            up to {MAX_FILES + 5} GitHub requests: without a GitHub key (60 requests an hour), about
            one analysis fits in an hour; lower &quot;Files read&quot; to fit more. Values are
            indicative: check each one against its file and lines.
          </p>
        </header>
        <StartForm caseId={caseId} onStarted={setSelected} />
        {list.isPending && <p className="text-sm text-muted">Loading analyses…</p>}
        {list.isError && (
          <p role="alert" className="text-sm text-danger">
            {list.error.message}
          </p>
        )}
        {list.isSuccess && items.length === 0 && (
          <p className="text-sm text-muted">
            No analysis yet in this case. Start one above with a repository URL.
          </p>
        )}
        {items.length > 0 && (
          <div className="grid gap-4 lg:grid-cols-[16rem_1fr]">
            <AnalysisList items={items} current={current} onSelect={setSelected} />
            {current && (
              <AnalysisDetail
                caseId={caseId}
                runId={current}
                latest={isLatest(items, current)}
                onStarted={setSelected}
                onOpenRule={onOpenRule}
              />
            )}
          </div>
        )}
      </div>
    </div>
  );
}

/** Whether this analysis is the latest completed one of its repository: only that one's rules
 * are proposed in the Rules tab (`tia.rules.proposals`). */
function isLatest(items: CodeAnalysisSummary[], runId: string): boolean {
  const mine = items.find((a) => a.run_id === runId);
  if (!mine) return false;
  const same = (a: CodeAnalysisSummary) =>
    a.status === "completed" &&
    a.owner.toLowerCase() === mine.owner.toLowerCase() &&
    a.repo.toLowerCase() === mine.repo.toLowerCase();
  const newest = items.filter(same).sort((a, b) => b.created_at.localeCompare(a.created_at));
  return newest.at(0)?.run_id === runId;
}

function StartForm({ caseId, onStarted }: { caseId: string; onStarted: (id: string) => void }) {
  const queryClient = useQueryClient();
  const [url, setUrl] = useState("");
  const [ref, setRef] = useState("");
  const [files, setFiles] = useState<number | null>(MAX_FILES);
  const [usd, setUsd] = useState<number | null>(DEFAULT_USD);
  const start = useMutation({
    mutationFn: () =>
      codeAnalysisApi.start(caseId, url.trim(), ref.trim() || null, {
        max_files: files ?? MAX_FILES,
        max_llm_cost_usd: usd ?? DEFAULT_USD,
      }),
    onSuccess: (run) => {
      setUrl("");
      setRef("");
      onStarted(run.id);
      void queryClient.invalidateQueries({ queryKey: ["code-analyses", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["runs", caseId] });
    },
  });
  return (
    <form
      className="space-y-2 border border-seam bg-panel p-3"
      onSubmit={(e) => {
        e.preventDefault();
        start.mutate();
      }}
    >
      <div className="flex flex-wrap items-end gap-2">
        <label
          className="flex min-w-[18rem] flex-1 flex-col gap-1 text-xs text-muted"
          htmlFor="ca-url"
        >
          Repository URL
          <TextInput
            id="ca-url"
            type="url"
            required
            maxLength={2048}
            placeholder="https://github.com/owner/repository"
            spellCheck={false}
            autoComplete="off"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted" htmlFor="ca-ref">
          Branch, tag or commit (optional)
          <TextInput
            id="ca-ref"
            className="w-48"
            maxLength={210}
            placeholder="default branch"
            spellCheck={false}
            autoComplete="off"
            value={ref}
            onChange={(e) => setRef(e.target.value)}
          />
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted" htmlFor="ca-files">
          Files read
          <NumberInput
            id="ca-files"
            className="w-24"
            min={1}
            max={MAX_FILES}
            value={files}
            onChange={setFiles}
          />
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted" htmlFor="ca-usd">
          LLM budget (USD)
          <NumberInput
            id="ca-usd"
            className="w-24"
            min={0}
            max={2}
            step={0.01}
            value={usd}
            onChange={setUsd}
          />
        </label>
      </div>
      <p className="text-[0.6875rem] text-faint">
        Public github.com repositories only. A tag is written <code>tags/v1.0</code>; a bare name is
        a branch. Favicons and certificates are read by code, never sent to a model.
      </p>
      <div className="flex items-center gap-2">
        <Button type="submit" size="sm" variant="primary" disabled={start.isPending || !url.trim()}>
          <Play size={13} aria-hidden /> Analyse the repository
        </Button>
        {start.isError && (
          <p role="alert" className="text-xs text-danger">
            {start.error.message}
          </p>
        )}
      </div>
    </form>
  );
}

const STATUS_STYLE: Record<CodeAnalysisSummary["status"], string> = {
  queued: "text-muted border-seam-strong",
  running: "text-trace border-trace/40",
  paused: "text-warn border-warn/40",
  completed: "text-ok border-ok/40",
  failed: "text-danger border-danger/40",
};

function AnalysisList({
  items,
  current,
  onSelect,
}: {
  items: CodeAnalysisSummary[];
  current: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <ul aria-label="Analyses in this case" className="space-y-1">
      {items.map((a) => (
        <li key={a.run_id}>
          <button
            type="button"
            aria-current={a.run_id === current}
            onClick={() => onSelect(a.run_id)}
            className={cn(
              "w-full rounded-[3px] border px-2 py-1.5 text-left text-xs transition-colors",
              a.run_id === current
                ? "border-trace/60 bg-raised"
                : "border-seam hover:border-seam-strong hover:bg-raised",
            )}
          >
            <span className="block truncate font-mono font-semibold">
              {a.owner}/{a.repo}
            </span>
            <span className="mt-0.5 flex items-center gap-1.5 text-muted">
              <span
                className={cn("rounded-[2px] border px-1 text-[0.6875rem]", STATUS_STYLE[a.status])}
              >
                {a.status}
              </span>
              {a.commit_sha ? a.commit_sha.slice(0, 10) : (a.ref ?? "default branch")}
              {a.status === "completed" &&
                (a.qualification?.stops ? " · not a framework" : ` · ${a.traits} traits`)}
            </span>
          </button>
        </li>
      ))}
    </ul>
  );
}

function AnalysisDetail({
  caseId,
  runId,
  latest,
  onStarted,
  onOpenRule,
}: {
  caseId: string;
  runId: string;
  latest: boolean;
  onStarted: (id: string) => void;
  onOpenRule?: (target: string) => void;
}) {
  const queryClient = useQueryClient();
  const detail = useQuery({
    queryKey: ["code-analysis", caseId, runId],
    queryFn: () => codeAnalysisApi.get(caseId, runId),
    refetchInterval: (q) => (q.state.data && ACTIVE.has(q.state.data.status) ? 2000 : false),
  });
  const active = detail.data ? ACTIVE.has(detail.data.status) : false;
  const events = useQuery({
    queryKey: ["code-analysis-events", runId],
    queryFn: () => graphApi.runEvents(runId),
    refetchInterval: active ? 2000 : false,
  });
  const status = detail.data?.status;
  useEffect(() => {
    if (status && !ACTIVE.has(status)) {
      void queryClient.invalidateQueries({ queryKey: ["code-analyses", caseId] });
    }
  }, [status, caseId, queryClient]);
  const stop = useMutation({ mutationFn: () => graphApi.stopRun(runId) });

  if (detail.isPending) return <p className="text-sm text-muted">Loading the analysis…</p>;
  if (detail.isError)
    return (
      <p role="alert" className="text-sm text-danger">
        {detail.error.message}
      </p>
    );
  const a = detail.data;
  const last = events.data?.at(-1);
  const lastMessage = typeof last?.data.message === "string" ? last.data.message : null;
  return (
    <section aria-label={`Analysis of ${a.owner}/${a.repo}`} className="min-w-0 space-y-4">
      <div className="flex flex-wrap items-baseline gap-2">
        <h3 className="font-mono text-sm font-semibold">
          {a.owner}/{a.repo}
        </h3>
        <a
          href={a.repository_url}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 text-xs text-trace hover:underline"
        >
          {a.commit_sha ? `at ${a.commit_sha.slice(0, 12)}` : "on GitHub"}
          <ExternalLink size={11} aria-hidden />
        </a>
        {active && (
          <Button
            size="sm"
            variant="outline"
            className="ml-auto"
            disabled={stop.isPending || stop.isSuccess}
            onClick={() => stop.mutate()}
          >
            <Square size={12} aria-hidden /> Stop
          </Button>
        )}
      </div>
      {(active || a.status === "failed") && (
        <p
          aria-live="polite"
          className={cn("text-xs", a.status === "failed" ? "text-danger" : "text-muted")}
        >
          {lastMessage ?? (a.status === "queued" ? "Waiting for the worker…" : "Working…")}
        </p>
      )}
      {a.status === "completed" &&
        (a.qualification?.stops ? (
          <NotAFramework caseId={caseId} analysis={a} onStarted={onStarted} />
        ) : (
          <Completed caseId={caseId} analysis={a} latest={latest} onOpenRule={onOpenRule} />
        ))}
    </section>
  );
}

/** Where a rule comes from, and how much to trust it (plain text: paths are third-party). */
function ruleDetail(rule: CodeRule): string | null {
  if (!rule.file) return null;
  if (rule.variant === "port") {
    return `From ${rule.file}, + default port(s) from ${rule.port_from ?? "the deployment"}`;
  }
  if (rule.variant === "core") return `From ${rule.file}, without its generic values`;
  if (rule.combination) return `Combination to verify, from ${rule.file}`;
  return `From ${rule.file}`;
}

const RULE_KIND: Record<AtharRule["kind"], string> = {
  family: "family rule",
  variant: "variant",
  service: "one service",
};

/**
 * The rules this analysis produced, by name and state (T2.32). The Rules tab is where a rule is
 * read, edited and validated: showing its text here too made two places to look at.
 */
function AnalysisRules({
  caseId,
  analysis: a,
  latest,
  onOpenRule,
}: {
  caseId: string;
  analysis: CodeAnalysis;
  latest: boolean;
  onOpenRule?: (target: string) => void;
}) {
  const rules = useQuery({ queryKey: ["rules", caseId], queryFn: () => rulesApi.list(caseId) });
  const data = rules.data;
  const stateOf = (rule: AtharRule): { word: string; tone: string; target: string } => {
    const key = `code:${a.run_id}:${rule.id}`;
    const validated = data?.validated.find((v) => v.proposal_key === key);
    if (validated) {
      return {
        word: validated.edited ? "validated, edited" : "validated",
        tone: "text-ok",
        target: validated.id,
      };
    }
    if (data?.proposed.some((p) => p.key === key)) {
      return { word: "proposed", tone: "text-ink", target: key };
    }
    if (data?.dismissed.some((d) => d.proposal_key === key)) {
      return { word: "dismissed", tone: "text-muted", target: key };
    }
    if (!data) {
      return { word: rules.isError ? "state unknown" : "…", tone: "text-muted", target: key };
    }
    return latest
      ? { word: "same queries as a validated rule", tone: "text-muted", target: key }
      : { word: "replaced by a newer analysis", tone: "text-muted", target: key };
  };
  const prefix = `${a.owner}/${a.repo} - `;
  return (
    <div className="rounded-[3px] border border-seam">
      <div className="flex flex-wrap items-center gap-2 px-2.5 pt-2">
        <h4 className="text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
          Rules from this analysis ({a.athar?.length ?? 0})
        </h4>
        {onOpenRule && (
          <Button
            size="sm"
            variant="outline"
            className="ml-auto"
            onClick={() => onOpenRule(`code:${a.run_id}:${a.athar?.at(0)?.id ?? ""}`)}
          >
            Open the Rules tab <ArrowRight size={12} aria-hidden />
          </Button>
        )}
      </div>
      <p className="px-2.5 pt-1 text-[0.6875rem] leading-relaxed text-faint">
        One family rule (an alternative per file, each holding on one service) and its variants, in
        Athar format. Their text and every engine&apos;s query are in the Rules tab, where you
        validate, edit or dismiss them.
        {!latest && " A newer analysis of this repository now makes the proposals."}
      </p>
      <ul className="mt-1.5">
        {(a.athar ?? []).map((rule) => {
          const state = stateOf(rule);
          const title = rule.title.startsWith(prefix)
            ? rule.title.slice(prefix.length)
            : rule.title;
          return (
            <li
              key={rule.id}
              className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 border-t border-seam px-2.5 py-1.5 text-xs"
            >
              <span className="w-20 shrink-0 text-[0.6875rem] text-muted">
                {RULE_KIND[rule.kind]}
              </span>
              <span
                className="min-w-0 flex-1 basis-56 font-medium [overflow-wrap:anywhere]"
                title={rule.title}
              >
                {title}
              </span>
              {rule.summary && (
                <span className="text-[0.6875rem] text-muted">
                  {rule.summary.condition_count}{" "}
                  {rule.summary.condition_count === 1 ? "condition" : "conditions"}
                </span>
              )}
              {!rule.verified && (
                <span className="text-[0.6875rem] text-danger">does not verify</span>
              )}
              <span className={cn("text-[0.6875rem]", state.tone)}>{state.word}</span>
              {onOpenRule && (
                <Button
                  size="sm"
                  variant="quiet"
                  onClick={() => onOpenRule(state.target)}
                  aria-label={`Open ${title} in the Rules tab`}
                >
                  Open <ArrowRight size={12} aria-hidden />
                </Button>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function Completed({
  caseId,
  analysis: a,
  latest,
  onOpenRule,
}: {
  caseId: string;
  analysis: CodeAnalysis;
  latest: boolean;
  onOpenRule?: (target: string) => void;
}) {
  const label = new Map(a.labels.map((l) => [l.index, l]));
  const usable = a.rules.some((r) => r.query !== null);
  const [perFile, setPerFile] = useState(false);
  const hasAthar = (a.athar?.length ?? 0) > 0;
  return (
    <>
      <Summary analysis={a} />
      {hasAthar && (
        <AnalysisRules caseId={caseId} analysis={a} latest={latest} onOpenRule={onOpenRule} />
      )}
      <div className="rounded-[3px] border border-seam px-2.5 py-2">
        <button
          type="button"
          aria-expanded={perFile || !hasAthar}
          disabled={!hasAthar}
          onClick={() => setPerFile((v) => !v)}
          className="flex w-full items-center gap-1 text-left text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase enabled:hover:text-ink"
        >
          {hasAthar && (
            <ChevronDown
              size={12}
              aria-hidden
              className={cn("transition-transform", perFile ? "" : "-rotate-90")}
            />
          )}
          Queries per file ({a.rules.filter((r) => r.query !== null).length})
        </button>
        {!usable && (
          <p className="mt-1 text-xs text-muted">
            No rule: the values kept are too generic to find this framework on their own.
          </p>
        )}
        {hasAthar && !perFile && usable && (
          <p className="mt-1 text-[0.6875rem] text-faint">
            The same values as one query per file and engine, VirusTotal and urlscan included (they
            have no Athar render). The rules above are the reference.
          </p>
        )}
        {(perFile || !hasAthar) && (
          <>
            <ul className="mt-1 space-y-1.5">
              {a.rules.map((rule, i) => (
                <RuleRow
                  key={`${rule.tool}-${i}`}
                  caseId={caseId}
                  rule={rule}
                  detail={ruleDetail(rule)}
                />
              ))}
            </ul>
            <p className="mt-2 text-[0.6875rem] text-faint">
              One rule per file: a scanner matches one service at a time, and each surface of a
              framework (operator UI, listeners) lives in its own file. At most {a.max_clauses}{" "}
              clauses per rule, the most distinctive first. A default value (a web server&apos;s own
              name, a library default) narrows a rule; on its own it only makes a{" "}
              <em>combination</em>, next to a specific port, certificate or banner: count those
              before hunting. A <em>+ port</em> rule adds the framework&apos;s default port(s),
              often set in another file.
            </p>
          </>
        )}
      </div>
      <div className="rounded-[3px] border border-seam">
        <h4 className="px-2.5 pt-2 text-[0.6875rem] font-semibold tracking-[0.08em] text-muted uppercase">
          Values kept ({a.trait_list.length})
        </h4>
        {a.trait_list.length === 0 ? (
          <p className="px-2.5 pb-2 text-xs text-muted">
            No value could be tied to a line of the files read.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="mt-1 w-full text-left text-xs">
              <thead className="text-[0.6875rem] text-muted">
                <tr>
                  <th scope="col" className="px-2.5 py-1 font-medium">
                    Kind
                  </th>
                  <th scope="col" className="px-2.5 py-1 font-medium">
                    Value
                  </th>
                  <th scope="col" className="px-2.5 py-1 font-medium">
                    Where
                  </th>
                  <th scope="col" className="px-2.5 py-1 font-medium">
                    Signals
                  </th>
                </tr>
              </thead>
              <tbody>
                {a.trait_list.map((t) => (
                  <TraitRow key={t.index} analysis={a} trait={t} label={label.get(t.index)} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}

/** T2.28: the repository was judged not an offensive framework, so nothing was read and no rule
 * written. The analyst may disagree and analyse it anyway (same commit, audited). */
function NotAFramework({
  caseId,
  analysis: a,
  onStarted,
}: {
  caseId: string;
  analysis: CodeAnalysis;
  onStarted: (id: string) => void;
}) {
  const queryClient = useQueryClient();
  const q = a.qualification as RepoQualification;
  const cost = (a.flags as { llm_cost_usd?: number }).llm_cost_usd ?? 0;
  const anyway = useMutation({
    mutationFn: () =>
      codeAnalysisApi.start(
        caseId,
        `https://github.com/${a.owner}/${a.repo}`,
        a.commit_sha ?? a.ref,
        { max_files: MAX_FILES, max_llm_cost_usd: DEFAULT_USD },
        true,
      ),
    onSuccess: (run) => {
      onStarted(run.id);
      void queryClient.invalidateQueries({ queryKey: ["code-analyses", caseId] });
      void queryClient.invalidateQueries({ queryKey: ["runs", caseId] });
    },
  });
  return (
    <div role="status" className="rounded-[3px] border border-ok/50 bg-ok/5 px-3 py-2.5 text-xs">
      <p className="flex items-center gap-1.5 font-semibold text-ok">
        <Ban size={14} aria-hidden />
        Not an offensive framework: no file read, no rule written
      </p>
      <p className="mt-1 max-w-[80ch] leading-snug text-ink">
        Judged from its description, topics
        {q.readme_read && !q.withheld.includes("readme") ? ", README" : ""} and top-level paths:{" "}
        {signals(q)}. A framework case is for C2s, agentic pentest platforms, red-team consoles and
        phishing kits; rules built from an ordinary product would only find its legitimate users.
      </p>
      {q.withheld.length > 0 && (
        <p className="mt-1 text-warn">
          Left out of the check because it looked like instructions: {q.withheld.join(", ")}.
        </p>
      )}
      <p className="mt-1 text-[0.6875rem] text-faint">
        A model&apos;s call on the repository&apos;s own text (indicative); LLM cost $
        {cost.toFixed(4)}.
      </p>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          variant="outline"
          disabled={anyway.isPending || anyway.isSuccess}
          onClick={() => anyway.mutate()}
          title="Analyse this commit anyway: files are read and rules written as for a framework"
        >
          <Play size={12} aria-hidden /> Analyse anyway
        </Button>
        {anyway.isError && (
          <span role="alert" className="text-danger">
            {anyway.error.message}
          </span>
        )}
      </div>
    </div>
  );
}

function Summary({ analysis: a }: { analysis: CodeAnalysis }) {
  const flags = a.flags as {
    excluded?: Record<string, number>;
    dropped?: Record<string, number>;
    tree_skipped?: Record<string, number>;
    triage_fallback?: boolean;
    llm_cost_usd?: number;
    files_failed?: number;
  };
  const read = a.files.filter((f) => f.read).length;
  const suspects = Object.entries(flags.dropped ?? {})
    .filter(([k]) => k.startsWith("suspect:"))
    .reduce((n, [, v]) => n + v, 0);
  const pathsOut = (flags.excluded?.suspect_path ?? 0) + (flags.excluded?.non_ascii_path ?? 0);
  const other = Object.entries(flags.dropped ?? {}).filter(([k]) => !k.startsWith("suspect:"));
  const q = a.qualification;
  return (
    <div className="space-y-1 text-xs text-muted">
      {q && q.decided_by !== "off" && (
        <p>
          {q.decided_by === "failed"
            ? "Repository check failed: analysed as a framework."
            : `Repository judged: ${CATEGORY_LABEL[q.category]} (${signals(q)})${
                q.forced ? "; analysed anyway at your request" : ""
              }.`}
        </p>
      )}
      <p>
        <FileCode2 size={12} className="mr-1 inline" aria-hidden />
        {read} of {a.files.length} selected files read
        {flags.triage_fallback ? " (picked by the path scorer: the model was not used)" : ""}
        {a.tree_truncated ? "; GitHub truncated the file list" : ""}. LLM cost $
        {(flags.llm_cost_usd ?? 0).toFixed(4)}.
      </p>
      {(suspects > 0 || pathsOut > 0) && (
        <p className="text-warn">
          Possible instructions aimed at an AI model: {pathsOut} path(s) left out, {suspects}{" "}
          value(s) dropped. They changed nothing else.
        </p>
      )}
      {other.length > 0 && (
        <p>
          Dropped:{" "}
          {other
            .map(([k, v]) => `${v} × ${DROP_LABEL[k] ?? k.replace("shape:", "malformed ")}`)
            .join(", ")}
          .
        </p>
      )}
    </div>
  );
}

/** A link to the cited lines on github.com, at the analysed commit. Path segments are encoded. */
function sourceUrl(a: CodeAnalysis, t: CodeTrait): string | null {
  if (!a.commit_sha) return null;
  const path = t.path.split("/").map(encodeURIComponent).join("/");
  const lines =
    t.line_start !== null
      ? `#L${t.line_start}${t.line_end !== null && t.line_end !== t.line_start ? `-L${t.line_end}` : ""}`
      : "";
  return `https://github.com/${encodeURIComponent(a.owner)}/${encodeURIComponent(a.repo)}/blob/${a.commit_sha}/${path}${lines}`;
}

function TraitRow({
  analysis,
  trait: t,
  label,
}: {
  analysis: CodeAnalysis;
  trait: CodeTrait;
  label: CodeAnalysis["labels"][number] | undefined;
}) {
  const href = sourceUrl(analysis, t);
  const where = t.line_start !== null ? `${t.path}:${t.line_start}` : t.path;
  return (
    <tr className="border-t border-seam align-top">
      <td className="px-2.5 py-1 whitespace-nowrap">{KIND_LABEL[t.kind] ?? t.kind}</td>
      <td className="px-2.5 py-1">
        <code className="font-mono text-[0.6875rem] break-all">
          {t.name ? `${t.name}: ${t.value}` : t.value}
        </code>
      </td>
      <td className="max-w-[16rem] px-2.5 py-1">
        {href ? (
          <a
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            className="font-mono text-[0.6875rem] break-all text-trace hover:underline"
          >
            {where}
          </a>
        ) : (
          <span className="font-mono text-[0.6875rem] break-all">{where}</span>
        )}
      </td>
      <td className="px-2.5 py-1">
        <span className="flex flex-wrap gap-1 text-[0.6875rem]">
          {t.source === "code" && <Tag>computed by code</Tag>}
          {label?.generic && <Tag tone="muted">generic</Tag>}
          {label?.configurable && <Tag tone="warn">configurable default</Tag>}
          {label?.backend_port && <Tag tone="muted">back-end service port</Tag>}
          {label && label.tools.length === 0 && <Tag tone="muted">no tool field</Tag>}
        </span>
      </td>
    </tr>
  );
}

function Tag({ children, tone = "ok" }: { children: string; tone?: "ok" | "muted" | "warn" }) {
  return (
    <span
      className={cn(
        "rounded-[2px] border px-1",
        tone === "ok" && "border-ok/40 text-ok",
        tone === "muted" && "border-seam-strong text-muted",
        tone === "warn" && "border-warn/40 text-warn",
      )}
    >
      {children}
    </span>
  );
}
