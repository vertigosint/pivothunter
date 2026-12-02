// Same-origin: Vite (dev) and nginx (Docker) proxy /api to the backend, so no CORS is needed.
const API_BASE = "/api";
const CSRF_COOKIE = "tia_csrf";

export const TLP_LEVELS = ["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"] as const;
export type Tlp = (typeof TLP_LEVELS)[number];
export const CASE_STATUSES = ["open", "closed", "archived"] as const;
export type CaseStatus = (typeof CASE_STATUSES)[number];
/** T1.37: chosen at creation, never changed. A pivot case starts from indicators, a framework
 * case from a public repository, a trends case (T1.38) from framework cases; the server refuses
 * another kind's inputs (HTTP 409). */
export const CASE_KINDS = ["pivot", "framework", "trends"] as const;
export type CaseKind = (typeof CASE_KINDS)[number];
export const CASE_KIND_LABEL: Record<CaseKind, string> = {
  pivot: "Pivot / hunting",
  framework: "Framework analysis",
  trends: "Trends across frameworks",
};

export type Case = {
  id: string;
  title: string;
  tlp: Tlp;
  tags: string[];
  analyst: string | null;
  status: CaseStatus;
  kind: CaseKind;
  created_at: string;
  updated_at: string;
};

export type CaseList = { items: Case[]; total: number };
export type CaseCreate = { title: string; tlp: Tlp; tags: string[]; kind: CaseKind };
export type CaseUpdate = Partial<Pick<Case, "title" | "tlp" | "tags" | "status">>;

export type Seed = { type: string; value: string; attributes: Record<string, unknown> };
export type SeedPreview = {
  seeds: Seed[];
  rejected: string[];
  duplicates: number;
  truncated: boolean;
};
export type SeedImportResult = Omit<SeedPreview, "seeds"> & {
  added: Seed[];
  already_in_case: Seed[];
};

export type Entity = {
  id: string;
  type: string;
  value: string;
  normalised_value: string;
  attributes: Record<string, unknown>;
  created_at: string;
};

/** A MISP warning list a value is on (T1.46): `block` stops every pivot, `warn` only warns. */
export type WarningHit = {
  list: string;
  name: string;
  effect: "block" | "warn";
  misp_category: string;
  /** Why a block became a warning (a CDN/cloud address, a shared zone). */
  note?: string;
};

/** The analyst's lift of a warning-list block on one entity (T1.46). */
export type WarninglistLift = { reason: string; lists: string[]; at: string };

export function warningHits(attributes: Record<string, unknown>): WarningHit[] {
  const raw = attributes.warninglists;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (h): h is WarningHit =>
      typeof h === "object" &&
      h !== null &&
      typeof (h as WarningHit).list === "string" &&
      typeof (h as WarningHit).name === "string" &&
      ((h as WarningHit).effect === "block" || (h as WarningHit).effect === "warn"),
  );
}

export function warninglistLift(attributes: Record<string, unknown>): WarninglistLift | null {
  const raw = attributes.warninglist_override;
  if (typeof raw !== "object" || raw === null) return null;
  const lift = raw as Partial<WarninglistLift>;
  return typeof lift.reason === "string" && lift.reason
    ? { reason: lift.reason, lists: Array.isArray(lift.lists) ? lift.lists : [], at: lift.at ?? "" }
    : null;
}

/** T1.47: the MISP warning lists the stack reads live from GitHub. */
export type WarninglistStatus = {
  state: "fresh" | "stale" | "unavailable" | "off";
  repository: string;
  ref: string;
  commit: string | null;
  checked_at: string | null;
  fetched_at: string | null;
  refresh_hours: number;
  error: string | null;
  lists: { list: string; name: string; effect: "block" | "warn"; entries: number }[];
  selected: number;
  missing_lists: string[];
  missing_pins: Record<string, string[]>;
};

export const noiseApi = {
  warninglists: () => request<WarninglistStatus>("/api/v1/noise/warninglists"),
  /** Admin: check GitHub now (the API allows it once a minute). */
  refreshWarninglists: () =>
    request<WarninglistStatus>("/api/v1/noise/warninglists/refresh", { method: "POST" }),
};

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function readCookie(name: string): string | null {
  for (const part of document.cookie.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

/** FastAPI errors: `detail` is a string, or a list of pydantic issues. Never rendered as HTML. */
function describeError(status: number, body: unknown): string {
  if (body && typeof body === "object" && "detail" in body) {
    const { detail } = body;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail
        .map((issue: { loc?: unknown[]; msg?: string }) => {
          const field = Array.isArray(issue.loc) ? issue.loc.slice(1).join(".") : "";
          return field ? `${field}: ${issue.msg ?? "invalid"}` : (issue.msg ?? "invalid");
        })
        .join("; ");
    }
  }
  if (status === 401) return "Session expired. Sign in again.";
  if (status === 403) return "Request refused (CSRF check). Reload the page.";
  if (status >= 500) return "The API failed. Check `docker compose logs api`.";
  return `Request failed (${status}).`;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body !== undefined) headers.set("Content-Type", "application/json");
  if (method !== "GET") {
    const csrf = readCookie(CSRF_COOKIE);
    if (csrf) headers.set("x-csrf-token", csrf);
  }
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...init,
      method,
      headers,
      credentials: "same-origin",
    });
  } catch {
    throw new ApiError(0, "The API is unreachable. Is the stack running?");
  }
  const text = await res.text();
  let body: unknown = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
  }
  if (!res.ok) throw new ApiError(res.status, describeError(res.status, body));
  return body as T;
}

const json = (value: unknown) => JSON.stringify(value);

export type AuthStatus = { mode: "setup" | "users" };
export type LoginRequest =
  { token: string } | { username: string; password: string; totp?: string };
export type SessionInfo = { status: string; username: string | null; role: string | null };

export type LessonStatus = "draft" | "approved" | "rejected";

export type Lesson = {
  id: string;
  status: LessonStatus;
  kind: string;
  title: string;
  text: string;
  transforms: string[];
  stats: Record<string, string>;
  model: string | null;
  reviewed_by: string | null;
  /** T1.35: the analyst's note on a library entry (`example`, `correction`). */
  note?: string | null;
  created_at: string;
};

export type UserAccount = {
  id: string;
  username: string;
  role: "admin" | "analyst";
  disabled: boolean;
  totp_enabled: boolean;
  locked: boolean;
  last_login_at: string | null;
  created_at: string | null;
};

export const api = {
  health: () => request<{ status: string }>("/healthz"),
  session: () => request<SessionInfo>("/api/v1/session"),
  authStatus: () => request<AuthStatus>("/auth/status"),
  setup: (body: { username: string; password: string; token: string }) =>
    request<{ csrf_token: string }>("/auth/setup", { method: "POST", body: json(body) }),
  login: (body: LoginRequest) =>
    request<{ csrf_token: string }>("/auth/login", { method: "POST", body: json(body) }),
  logout: () => request<{ status: string }>("/auth/logout", { method: "POST" }),

  listLessons: (status: LessonStatus) =>
    request<{ items: Lesson[] }>(`/api/v1/lessons?status=${status}`),
  approveLesson: (id: string) =>
    request<Lesson>(`/api/v1/lessons/${id}/approve`, { method: "POST" }),
  rejectLesson: (id: string) => request<Lesson>(`/api/v1/lessons/${id}/reject`, { method: "POST" }),

  listUsers: () => request<{ items: UserAccount[] }>("/api/v1/users"),
  createUser: (body: { username: string; password: string; role: "admin" | "analyst" }) =>
    request<UserAccount>("/api/v1/users", { method: "POST", body: json(body) }),
  disableUser: (id: string) =>
    request<UserAccount>(`/api/v1/users/${id}/disable`, { method: "POST" }),
  enableUser: (id: string) =>
    request<UserAccount>(`/api/v1/users/${id}/enable`, { method: "POST" }),
  resetUserPassword: (id: string) =>
    request<{ password: string }>(`/api/v1/users/${id}/reset-password`, { method: "POST" }),
  enableUserTotp: (id: string) =>
    request<{ otpauth_url: string; secret: string }>(`/api/v1/users/${id}/totp/enable`, {
      method: "POST",
    }),
  disableUserTotp: (id: string) =>
    request<UserAccount>(`/api/v1/users/${id}/totp/disable`, { method: "POST" }),
  deleteUser: (id: string) =>
    request<{ status: string; username: string }>(`/api/v1/users/${id}`, { method: "DELETE" }),

  listCases: (status?: CaseStatus, kind?: CaseKind) =>
    request<CaseList>(
      `/api/v1/cases?limit=200${status ? `&status=${status}` : ""}${kind ? `&kind=${kind}` : ""}`,
    ),
  getCase: (id: string) => request<Case>(`/api/v1/cases/${encodeURIComponent(id)}`),
  createCase: (body: CaseCreate) =>
    request<Case>("/api/v1/cases", { method: "POST", body: json(body) }),
  updateCase: (id: string, body: CaseUpdate) =>
    request<Case>(`/api/v1/cases/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: json(body),
    }),

  /** Irreversible: removes the case, its graph, runs and reports (audit and costs are kept). */
  deleteCase: (id: string) =>
    request<null>(`/api/v1/cases/${encodeURIComponent(id)}`, { method: "DELETE" }),

  previewSeeds: (text: string) =>
    request<SeedPreview>("/api/v1/iocs/parse", { method: "POST", body: json({ text }) }),
  importSeeds: (id: string, text: string) =>
    request<SeedImportResult>(`/api/v1/cases/${encodeURIComponent(id)}/seeds`, {
      method: "POST",
      body: json({ text }),
    }),
  listEntities: (id: string) =>
    request<Entity[]>(`/api/v1/cases/${encodeURIComponent(id)}/entities`),
};

// --- graph & runs (T1.14 / T1.25) ---------------------------------------------------------

export type TransformInfo = {
  id: string;
  input: string;
  output: string[];
  source: string;
  credits: number;
  /** Requests counted against the source's daily quota (VirusTotal), not paid credits. */
  quota_requests: number;
  /** "active": can reach adversary infrastructure (live DNS); off unless TIA_ACTIVE_TRANSFORMS. */
  opsec: "passive" | "active";
  pivot_strength_prior: "low" | "medium" | "high";
  description: string;
  available: boolean;
  /** Why `available` is false: missing key, or an active transform in passive mode. */
  unavailable_reason: string | null;
  blocked_reason: string | null;
};

export type GraphEntity = {
  id: string;
  type: string;
  value: string;
  attributes: Record<string, unknown>;
  /** Deterministic cluster id (`C1`…) from the scoring rules, if any. */
  cluster?: string | null;
  /** Hidden-by-default noise (public CA names): shown only when the analyst asks. */
  hidden?: boolean;
};

export type Band = "strong" | "medium" | "weak";

/** Deterministic link score (backend `tia.scoring`, config/scoring.yaml). */
export type LinkScore = {
  strength: number;
  band: Band;
  factors: Record<"prior" | "cap" | "fanout" | "noise" | "temporal" | "corroboration", number>;
  reliability: string;
  credibility: number;
  source_groups: string[];
  fanout: number;
  notes: string[];
};

export type Confidence = "low" | "moderate" | "high";

export type RuleCheck = {
  condition: string;
  required: number | string;
  actual: number | string | null;
  ok: boolean;
};

export type ClusterInfo = {
  id: string;
  key: string;
  members: string[];
  seeds: string[];
  links: string[];
  metrics: Record<string, number | string | null>;
  confidence: Confidence;
  trace: { level: Confidence; met: boolean; all: RuleCheck[]; any: RuleCheck[][] }[];
};

export type GraphEdge = {
  id: string;
  type: string;
  src: string;
  dst: string;
  attributes: Record<string, unknown>;
  provenance: { sources?: string[]; transforms?: string[]; last_retrieved?: string | null };
  score?: Partial<LinkScore>;
};

/** T2.27: the hunt outcome of a pivot case, computed by code from typed facts (indicative). */
export type VerdictKind =
  | "pending"
  | "known_benign"
  | "no_infrastructure"
  | "registration_only"
  | "infrastructure"
  | "clusters";

export type SeedVerdict = {
  id: string;
  type: string;
  value: string;
  /** The URL's host, imported with it and checked with it. */
  host: string | null;
  footprint: "infrastructure" | "context_only" | "none";
  footprint_label: string;
  checked: boolean;
  lookups: number;
  blocked: boolean;
  /** An address in a cloud or CDN range: what it serves may be another tenant's. */
  shared?: boolean;
  linked: Record<string, number>;
};

export type HuntVerdict = {
  kind: VerdictKind;
  headline: string;
  explanation: string;
  next_step: string;
  /** Set when the outcome is not established (a URL whose host was never checked). */
  caveat: string | null;
  tone: "neutral" | "positive" | "weak" | "negative";
  indicative: boolean;
  clusters: number;
  top_confidence: Confidence | null;
  lookups: number;
  runs_completed: number;
  seeds_total: number;
  seeds_unchecked: number;
  footprints: Record<string, number>;
  seeds: SeedVerdict[];
};

export type CaseGraph = {
  entities: GraphEntity[];
  relationships: GraphEdge[];
  clusters?: ClusterInfo[];
  /** Pivot cases only (null for framework and trends cases). */
  verdict?: HuntVerdict | null;
};

export type Observation = {
  source: string;
  /** Admiralty source rating A–F (config/sources.yaml). */
  reliability?: string | null;
  transform_id: string | null;
  query: string | null;
  retrieved_at: string | null;
  raw_blob_ref: string | null;
};

export type PathStep = {
  relationship_id: string;
  type: string;
  src: string;
  dst: string;
  transforms: string[];
};

/** One pivot of the case's history: the indicator it started from and what it found. */
export type PivotStep = {
  run_id: string;
  entity_id: string;
  transform_id: string;
  outcome: "result" | "skipped";
  wave: number | null;
  step: string | null;
  credits: number;
  new_entity_ids: string[];
  new_relationship_ids: string[];
  at: string;
};

export type PivotHop = {
  entity_id: string;
  from_entity_id: string;
  transform_id: string;
  run_id: string;
};

export type Provenance = {
  entity: GraphEntity;
  is_seed: boolean;
  observations: Observation[];
  pivot_chain: PivotHop[] | null;
  path: PathStep[] | null;
};

export type RunInfo = {
  id: string;
  case_id: string;
  mode: string;
  status: "queued" | "running" | "paused" | "completed" | "failed";
  budget: Record<string, unknown>;
  checkpoints: Record<string, unknown>;
  created_at: string;
  updated_at: string;
};

/** T2.31.b: a pivot nobody ran yet, counted by the engine's rules (`tia/engine/leads.py`). */
export type OpenLead = {
  kind: "recommended" | "small_count" | "seed_lookup";
  kind_label: string;
  class: "free" | "needs_credit" | "analyst_only" | "no_key";
  class_label: string;
  entity_id: string;
  entity_type: string;
  /** As the planner's digest shows it: a withheld text stays withheld. */
  value: string;
  transform_id: string;
  source: string;
  credits: number;
  shodan_hosts: number | null;
  case_hosts: number | null;
  why: string;
  /** The planner's own reason when the stop guard offered the lead and it said no (plain text). */
  declined: string;
};

/** `open_leads` in an agent run's closing event. */
export type OpenLeads = {
  total: number;
  by_class: Partial<Record<OpenLead["class"], number>>;
  truncated: number;
  leads: OpenLead[];
};

export type RunEventMessage = {
  seq: number;
  event_type: string;
  data: Record<string, unknown> & { message?: string };
};

export const graphApi = {
  graph: (caseId: string) =>
    request<CaseGraph>(`/api/v1/cases/${encodeURIComponent(caseId)}/graph`),
  entityTransforms: (caseId: string, entityId: string) =>
    request<TransformInfo[]>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/entities/${encodeURIComponent(entityId)}/transforms`,
    ),
  provenance: (caseId: string, entityId: string) =>
    request<Provenance>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/entities/${encodeURIComponent(entityId)}/provenance`,
    ),
  /** T1.46: lift (with a reason) or restore the MISP warning-list block on one entity. */
  liftWarninglist: (caseId: string, entityId: string, reason: string) =>
    request<Entity>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/entities/${encodeURIComponent(entityId)}/warninglist-override`,
      { method: "PUT", body: JSON.stringify({ reason }) },
    ),
  restoreWarninglist: (caseId: string, entityId: string) =>
    request<Entity>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/entities/${encodeURIComponent(entityId)}/warninglist-override`,
      { method: "DELETE" },
    ),
  runs: (caseId: string) => request<RunInfo[]>(`/api/v1/cases/${encodeURIComponent(caseId)}/runs`),
  pivots: (caseId: string) =>
    request<PivotStep[]>(`/api/v1/cases/${encodeURIComponent(caseId)}/pivots`),
  runEvents: (runId: string) =>
    request<
      { seq: number; event_type: string; data: RunEventMessage["data"]; created_at: string }[]
    >(`/api/v1/runs/${encodeURIComponent(runId)}/events`),
  stopRun: (runId: string) =>
    request<RunInfo>(`/api/v1/runs/${encodeURIComponent(runId)}/stop`, { method: "POST" }),
  startRun: (caseId: string, entityId: string, transformId: string, maxApiCredits = 1) =>
    request<RunInfo>(`/api/v1/cases/${encodeURIComponent(caseId)}/runs`, {
      method: "POST",
      body: JSON.stringify({
        entity_id: entityId,
        transform_id: transformId,
        max_api_credits: maxApiCredits,
      }),
    }),
};

// --- run outcome (T1.30): clusters + a candidate hunting rule per tool ---------------------

export type HuntTool =
  "shodan" | "censys" | "modat" | "netlas" | "zoomeye" | "fofa" | "virustotal" | "urlscan";

export type ToolRule = {
  tool: HuntTool;
  /** Plain text for the analyst to copy; null when the tool has no field for these traits. */
  query: string | null;
  /** `in` (a set, e.g. the framework's default ports) carries `values` instead of `value`.
   * Since T2.25.e an engine's clauses are the Athar converter's (`eq`, `in`, and the native
   * operators of T2.25.c2). */
  clauses: { field: string; op: QueryOp; value?: string; values?: string[] }[];
  uses: string[];
  missing: string[];
  coverage: "full" | "partial" | "none";
  note: string;
  /** T2.25.e: how faithfully the engine renders the Athar choice (absent for VirusTotal and
   * urlscan, which have no Athar backend). */
  fidelity?: AtharFidelity;
  /** T2.25.e: a Censys / Modat one-service group. */
  same_service?: boolean;
  /** Shodan rules only: the free count and what it says (huntable, wide, too broad…). */
  count?: RuleBreadth;
};

export type RuleBreadth = {
  total: number | null;
  breadth: "huntable" | "wide" | "too_broad" | "none" | "unknown";
  note: string;
};

export type OutcomeCluster = {
  cluster_id: string;
  key: string;
  confidence: Confidence;
  members: number;
  hosts: number;
  new_members: number | null;
  traits: { entity_id: string; type: string; value: string; hosts: number }[];
  rules: ToolRule[];
  /** Earlier clusters that already show some of this cluster's rules (left out here). */
  repeats: string[];
  /** T2.25 (ADR-0016): the same traits as Athar rules, one per service. */
  athar?: AtharRule[];
};

// --- Athar rules (T2.25, ADR-0016) --------------------------------------------------------

export type AtharEngine = "shodan" | "zoomeye" | "censys" | "modat" | "netlas" | "fofa";
export const ATHAR_ENGINES: AtharEngine[] = [
  "shodan",
  "zoomeye",
  "censys",
  "modat",
  "netlas",
  "fofa",
];
export type AtharFidelity = "exact" | "approximate" | "superset" | "partial" | "unsupported";

/** One engine's render of an Athar rule: built server-side by code through each source's validators. */
export type AtharEngineView = {
  fidelity: AtharFidelity;
  queries: string[];
  uncovered: string[];
  notes: string[];
  runnable?: boolean;
  choose?: boolean;
  counts?: (number | null)[];
  /** T2.33: what a count on this engine sends, one request per alternative of the rule. */
  alternatives?: number;
  /** T2.33: an alternative's render is a superset (a part of the rule was dropped): the
   *  engine counts at least what the rule matches, so its count is an upper bound. */
  upper_bound?: boolean;
};

/** The engines a rule can be counted on (T2.33); Shodan is the free one and the default. */
export type CountEngine = "shodan" | "netlas" | "zoomeye" | "modat" | "censys";

/** What the server says of one count engine: its key, its cost, what is left today. */
export type CountEngineInfo = {
  name: CountEngine;
  label: string;
  enabled: boolean;
  free: boolean;
  /** What the engine's total counts: hosts, responses, records. */
  unit: string;
  /** The cost of one query, catalog text. */
  cost: string;
  /** A scarce monthly quota (Modat, Censys): each count is confirmed. */
  confirm: boolean;
  /** Whether a superset render is counted (as an upper bound) or refused: the server's policy. */
  counts_superset?: boolean;
  /** The agent's preferred provider (Settings): named in the list, never picked for you. */
  preferred: boolean;
  daily_limit: number | null;
  used_today: number | null;
};

/** A rule counted on an engine other than Shodan: one row per alternative of the rule. */
export type EngineCount = {
  engine: CountEngine;
  unit: string;
  at: string;
  /** `upper_bound`: this alternative's render is a superset, the total is "at most". */
  rows: { query: string; total: number | null; upper_bound?: boolean }[];
  requests: number;
  /** A quota met on the way (the provider's or TIA's own words, fixed text). */
  stopped: string | null;
};

/** One field condition of a rule: `http.title|contains` and its values (plain text only). */
export type RuleCondition = { field: string; modifiers: string[]; values: string[]; more: number };

/** A selection: any one alternative holds, and every condition of that alternative. */
export type RuleSelection = { name: string; alternatives: RuleCondition[][]; more: number };

/** T2.32: a rule's own content as typed rows, read server-side from its text (no verdict). */
export type RuleSummary = {
  status: string;
  confidence: string;
  identifies: Partial<Record<"product" | "vendor" | "family" | "category" | "cpe", string>>;
  target: { protocol: string; transport: string | null; tls: string | null; ports: number[] };
  condition: string;
  selections: RuleSelection[];
  selection_count: number;
  condition_count: number;
  tests: number;
  tags: string[];
};

/** An Athar rule built by TIA (rule text may hold third-party values: plain text only). */
export type AtharRule = {
  id: string;
  kind: "family" | "variant" | "service";
  title: string;
  yaml: string;
  verified: boolean;
  /** Absent on an API older than T2.32. */
  summary?: RuleSummary | null;
  engines: Record<AtharEngine, AtharEngineView>;
};

export type RunOutcome = { clusters: OutcomeCluster[]; query_sources: HuntTool[] };

export const outcomeApi = {
  get: (caseId: string, runId: string | null) =>
    request<RunOutcome>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/outcome` +
        (runId ? `?run_id=${encodeURIComponent(runId)}` : ""),
    ),
};

// T1.35 (ADR-0010): the analyst's feedback and the reference library.
export type FeedbackReason =
  | "generic_trait"
  | "wrong_field"
  | "too_broad"
  | "missed_pivot"
  | "useless_pivot"
  | "wrong_assessment";
export type RunVerdict = "complete" | "partial" | "wrong";

export type FeedbackItem = {
  id: string;
  target: "rule" | "entity" | "missing";
  run_id: string | null;
  rating: string;
  reason: FeedbackReason | null;
  entity_id: string | null;
  tool: string | null;
  query: string | null;
  value_type: string | null;
  value: string | null;
  field: string | null;
  note: string;
  created_at: string;
};

export type RunReviewInfo = {
  id: string;
  run_id: string;
  verdict: RunVerdict;
  reason: FeedbackReason | null;
  decisive_entity_id: string | null;
  note: string;
  library_id: string | null;
  created_at: string;
};

export type LibraryEntry = { id: string; kind: "example" | "correction"; title: string };

export type FeedbackBody =
  | {
      target: "rule";
      run_id: string | null;
      tool: string;
      query: string;
      rating: "good" | "bad";
      reason?: FeedbackReason;
      field?: string;
      note?: string;
    }
  | {
      target: "entity";
      run_id?: string | null;
      entity_id: string;
      rating: "confirmed" | "unrelated";
      reason?: FeedbackReason;
      note?: string;
    }
  | { target: "missing"; run_id: string | null; value: string; note?: string };

export const feedbackApi = {
  list: (caseId: string) =>
    request<{ reviews: RunReviewInfo[]; items: FeedbackItem[] }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/feedback`,
    ),
  add: (caseId: string, body: FeedbackBody) =>
    request<{ feedback: FeedbackItem; library: LibraryEntry | null }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/feedback`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  review: (
    runId: string,
    body: {
      verdict: RunVerdict;
      reason?: FeedbackReason;
      decisive_entity_id?: string;
      note?: string;
      save_to_library: boolean;
    },
  ) =>
    request<{ review: RunReviewInfo; library: LibraryEntry[] }>(
      `/api/v1/runs/${encodeURIComponent(runId)}/review`,
      { method: "POST", body: JSON.stringify(body) },
    ),
};

/** Live run events (SSE). Same-origin, cookie-authenticated; returns a close function. */
export function streamRun(
  runId: string,
  onEvent: (event: RunEventMessage) => void,
  onDone: () => void,
  after = 0,
): () => void {
  // `after`: resume following a run from this event (a resumed run re-streams from there).
  const source = new EventSource(
    `${API_BASE}/api/v1/runs/${encodeURIComponent(runId)}/stream?after=${Math.max(0, Math.trunc(after))}`,
  );
  const types = [
    "wave_started",
    "hypothesis_updated",
    "skill_consulted",
    "pivot_planned",
    "pivot_executing",
    "pivot_result",
    "pivot_skipped",
    "injection_flagged",
    "budget_update",
    "assessment_written",
    "run_paused",
    "run_completed",
  ];
  for (const type of types) {
    source.addEventListener(type, (raw) => {
      try {
        const parsed = JSON.parse((raw as MessageEvent<string>).data) as {
          seq: number;
          data: RunEventMessage["data"];
        };
        onEvent({ seq: parsed.seq, event_type: type, data: parsed.data });
      } catch {
        // Malformed frame: ignore it, the replay endpoint has the persisted record.
      }
      // A completed run is final; a paused one (budget) waits for the analyst (T1.20).
      if (type === "run_completed" || type === "run_paused") {
        source.close();
        onDone();
      }
    });
  }
  source.onerror = () => {
    if (source.readyState === EventSource.CLOSED) onDone();
  };
  return () => source.close();
}

// --- composite queries (T1.17.a) ----------------------------------------------------------

/** `Clause.op` on the server (T2.25.c2 added the native operators). */
export type QueryOp =
  "eq" | "neq" | "in" | "exact" | "regex" | "gt" | "gte" | "lt" | "lte" | "exists";

export type QueryClause = {
  field: string;
  op: QueryOp;
  value?: string | number;
  values?: (string | number)[];
  entity_id?: string;
};

export type CompositeQuery = { source: "shodan"; clauses: QueryClause[]; facets: string[] };

export type QueryField = {
  name: string;
  hint: string;
  entity_types: string[];
  accepts_list: boolean;
};

export type QueryCatalog = {
  source: string;
  available: boolean;
  fields: QueryField[];
  facets: string[];
  search_limit: number;
};

export type QueryPreview = {
  query: string;
  total: number | null;
  facets: Record<string, { value: string; count: number }[]>;
  search_allowed: boolean;
  reason: string;
};

export const queryApi = {
  catalog: () => request<QueryCatalog>("/api/v1/queries/catalog"),
  // T2.18.d (ADR-0006): the analyst may write Shodan native syntax (`native`) or typed clauses
  // (`query`); both go through the same parse → validate → canonical re-render gate.
  preview: (caseId: string, body: { query: CompositeQuery } | { native: string }) =>
    request<QueryPreview>(`/api/v1/cases/${encodeURIComponent(caseId)}/queries/preview`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  search: (
    caseId: string,
    body: { query: CompositeQuery } | { native: string },
    anchorEntityId: string | null,
  ) =>
    request<RunInfo>(`/api/v1/cases/${encodeURIComponent(caseId)}/queries/search`, {
      method: "POST",
      body: JSON.stringify({ ...body, anchor_entity_id: anchorEntityId, max_api_credits: 1 }),
    }),
};

// --- agentic runs (T1.19) -----------------------------------------------------------------

export type AgentBudget = {
  max_waves: number;
  max_steps_per_wave: number;
  max_api_credits: number;
  max_llm_cost_usd: number;
  max_nodes: number;
  /** Seconds to veto each planned pivot (0 = runs at once). */
  veto_countdown_s: number;
  /** Pivots costing more than this many credits wait for approval (null = never). */
  approval_above_credits: number | null;
  /** T2.26: per-run cap per provider (credits for Censys, requests for the others). */
  source_limits?: Partial<Record<LimitedSource, number>>;
  /** T2.26: offered first to the planner; census and hunts stay on Shodan. */
  preferred_source?: SearchProvider | null;
};

/** Same lists as `tia.engine.agent` (`LimitedSource`, `SearchProvider`); the API refuses others. */
export const LIMITED_SOURCES = ["censys", "zoomeye", "netlas", "modat", "urlscan", "ipdb"] as const;
export const SEARCH_PROVIDERS = [
  "shodan",
  "censys",
  "zoomeye",
  "netlas",
  "modat",
  "urlscan",
] as const;
export type LimitedSource = (typeof LIMITED_SOURCES)[number];
export type SearchProvider = (typeof SEARCH_PROVIDERS)[number];

/** A provider as the agent panel lists it (T2.26): key state and TIA's own counter. */
export type AgentProvider = {
  name: string;
  label: string;
  window: "day" | "month";
  unit: "credits" | "requests";
  used: number;
  limit: number | null;
  enabled: boolean;
  limitable: boolean;
  searchable: boolean;
};

/** Analyst controls for an agent run (T1.20). */
export type SteerCommand =
  | { action: "pause" | "resume" }
  | { action: "veto" | "approve"; step: string }
  | { action: "pin" | "unpin" | "exclude" | "include"; entity_id: string }
  | { action: "exclude" | "include"; value: string }
  | { action: "hint"; text: string }
  | { action: "budget"; budget: Partial<AgentBudget> };

export type SteeringState = {
  pinned: string[];
  excluded_ids: string[];
  excluded_values: string[];
  hints: string[];
  budget: Partial<AgentBudget>;
  pause_requested: boolean;
  vetoed: string[];
  approved: string[];
};

export type AgentEstimate = {
  budget: AgentBudget;
  seeds: Record<string, number>;
  planner_models: string[];
  planner_available: boolean;
  estimate: {
    enrichment_steps: number;
    /** T2.31.a: cap of the second hop on discovered entities (0 or absent: off). */
    enrichment_tier2_entities?: number;
    enrichment_credits: number;
    max_api_credits: number;
    max_llm_cost_usd: number;
    llm_cost_per_wave_usd: number;
    max_waves: number;
    max_steps: number;
    source_limits?: Partial<Record<LimitedSource, number>>;
    preferred_source?: SearchProvider | null;
  };
  providers?: AgentProvider[];
};

/** Playbooks (T2.06): deterministic runs of catalog transforms, no LLM in the loop. */
export type PlaybookBudget = {
  max_api_credits: number;
  max_nodes: number;
};

export type PlaybookStepInfo = {
  transform: string;
  input: string;
  source: string;
  api_credits: number;
  quota_requests: number;
  when_source_enabled: string | null;
  available: boolean;
  description: string;
};

export type PlaybookInfo = {
  id: string;
  title: string;
  description: string;
  steps: PlaybookStepInfo[];
};

export type PlaybookEstimate = {
  playbook: string;
  budget: PlaybookBudget;
  steps: (PlaybookStepInfo & {
    entities_now: number;
    estimated_credits: number;
    estimated_quota_requests: number;
  })[];
  max_api_credits_possible: number;
  max_quota_requests_possible: number;
};

export const playbookApi = {
  list: () => request<PlaybookInfo[]>("/api/v1/playbooks"),
  estimate: (caseId: string, playbookId: string, budget: PlaybookBudget) =>
    request<PlaybookEstimate>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/playbooks/${encodeURIComponent(playbookId)}/estimate`,
      { method: "POST", body: JSON.stringify({ budget }) },
    ),
  start: (caseId: string, playbookId: string, budget: PlaybookBudget) =>
    request<RunInfo>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/playbooks/${encodeURIComponent(playbookId)}/runs`,
      { method: "POST", body: JSON.stringify({ budget }) },
    ),
};

export const agentApi = {
  steer: (runId: string, command: SteerCommand) =>
    request<RunInfo>(`/api/v1/runs/${encodeURIComponent(runId)}/steer`, {
      method: "POST",
      body: JSON.stringify(command),
    }),
  steering: (runId: string) =>
    request<SteeringState>(`/api/v1/runs/${encodeURIComponent(runId)}/steering`),
  estimate: (caseId: string, budget: AgentBudget) =>
    request<AgentEstimate>(`/api/v1/cases/${encodeURIComponent(caseId)}/agent/estimate`, {
      method: "POST",
      body: JSON.stringify({ budget }),
    }),
  start: (caseId: string, budget: AgentBudget) =>
    request<RunInfo>(`/api/v1/cases/${encodeURIComponent(caseId)}/agent/runs`, {
      method: "POST",
      body: JSON.stringify({ budget }),
    }),
};

/** Cluster assessment (T1.22): LLM narrative checked by the evidence-citation validator. */
export type Assessment = {
  id: string;
  cluster_key: string | null;
  cluster_label: string | null;
  status: "accepted" | "rejected";
  /** Written for the cluster's current members (false once the graph changed). */
  current: boolean;
  summary: string;
  narrative: string;
  likelihood: string | null;
  confidence_computed: Confidence;
  confidence_llm: Confidence | null;
  justification: string;
  gaps: string[];
  next_steps: string[];
  /** ADR-0007: what the assessment judges ties the cluster, and what it judges generic. */
  decisive: { id: string; why: string }[];
  generic: { id: string; why: string }[];
  /** T2.31.k: the best explanation that is not one operator, and what would rule it out. */
  alternative?: { explanation: string; rule_out: string } | null;
  errors: string[];
  warnings: string[];
  /** Evidence id ("4") -> the entity or relationship it points to. */
  evidence: Record<string, { kind: "entity" | "link"; ref: string; type: string }>;
  models: string[];
  cost_usd: number;
  created_at: string;
};

export type AssessmentBudget = { max_llm_cost_usd: number; max_clusters: number };

export type ReportExport = {
  id: string;
  template_id: string;
  filename: string;
  sha256: string;
  markdown: string;
};

/** Case exports (T2.08): STIX 2.1 bundle (official-validator checked server-side) or CSV. */
export const exportApi = {
  download: async (
    caseId: string,
    format: "stix" | "csv",
  ): Promise<{ filename: string; blob: Blob }> => {
    const csrf = readCookie(CSRF_COOKIE);
    const res = await fetch(`${API_BASE}/api/v1/cases/${encodeURIComponent(caseId)}/exports`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(csrf ? { "x-csrf-token": csrf } : {}),
      },
      credentials: "same-origin",
      body: JSON.stringify({ format }),
    });
    if (!res.ok) throw new ApiError(res.status, await res.text());
    const disposition = res.headers.get("Content-Disposition") ?? "";
    const filename = /filename="([^"]+)"/.exec(disposition)?.[1] ?? `case.${format}`;
    return { filename, blob: await res.blob() };
  },
};

export const assessmentApi = {
  list: (caseId: string) =>
    request<Assessment[]>(`/api/v1/cases/${encodeURIComponent(caseId)}/assessments`),
  start: (
    caseId: string,
    body: { cluster_keys?: string[]; force?: boolean; budget?: Partial<AssessmentBudget> },
  ) =>
    request<{ run: RunInfo; clusters: number }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/assessments/runs`,
      { method: "POST", body: json(body) },
    ),
  templates: () => request<{ id: string }[]>("/api/v1/reports/templates"),
  exportReport: (caseId: string, templateId = "infra_assessment") =>
    request<ReportExport>(`/api/v1/cases/${encodeURIComponent(caseId)}/reports`, {
      method: "POST",
      body: json({ template_id: templateId }),
    }),
};

/** Settings (T1.27): key status only (never a key), free account checks, defaults, packs. */
export type SourceSetting = {
  name: string;
  label: string;
  role: "source" | "llm";
  secret: string | null;
  key: "set" | "missing" | "not_needed";
  testable: boolean;
  local: { used: number; limit: number | null; window: "day" | "month" } | null;
  note: string;
};

export type AccountCheck = {
  status: "ok" | "rejected" | "error" | "unchecked";
  message: string;
  quota: {
    remaining?: number | null;
    used?: number | null;
    limit?: number | null;
    unit?: string;
    window?: string;
    plan?: string;
  };
};

export type LlmSettings = {
  tasks: { task: string; chain: string[]; preferred: string | null }[];
  models: { ref: string; verified_price: boolean; input: number; output: number }[];
};

export type RunDefaults = { agent: AgentBudget; playbook: PlaybookBudget };

export type PackSetting = {
  name: string;
  description: string;
  review_status: string;
  approval: "approved" | "changed" | "unapproved";
  hash: string;
};

export type AppSettings = {
  sources: SourceSetting[];
  llm: LlmSettings;
  run_defaults: RunDefaults;
  skills: { packs: PackSetting[]; errors: { pack: string }[]; enforced: boolean };
  engine: { agent_engine: string; agent_supervisor: boolean; active_transforms: boolean };
};

export const settingsApi = {
  get: () => request<AppSettings>("/api/v1/settings"),
  runDefaults: () => request<RunDefaults>("/api/v1/settings/run-defaults"),
  saveRunDefaults: (body: RunDefaults) =>
    request<RunDefaults>("/api/v1/settings/run-defaults", { method: "PUT", body: json(body) }),
  saveRouting: (preferred: Record<string, string | null>) =>
    request<LlmSettings>("/api/v1/settings/llm-routing", {
      method: "PUT",
      body: json({ preferred }),
    }),
  test: (name: string) =>
    request<AccountCheck>(`/api/v1/settings/sources/${encodeURIComponent(name)}/test`, {
      method: "POST",
    }),
};

/**
 * API keys set from Settings (T1.36, ADR-0011). Write-only: no route returns a value, so these
 * types carry only status, when and by whom. Admin account, password re-entered for each write.
 */
export type KeyRow = {
  name: string;
  label: string;
  status: "set" | "missing";
  changed_at: string | null;
  changed_by: string | null;
  changed_in: "app" | "outside" | null;
  last_action: "key_set" | "key_replaced" | "key_removed" | null;
};
export type KeyList = { keys: KeyRow[]; writable: boolean };
export type KeyAuth = { password: string; totp?: string };

export const keysApi = {
  list: () => request<KeyList>("/api/v1/settings/keys"),
  set: (name: string, value: string, auth: KeyAuth) =>
    request<KeyList>(`/api/v1/settings/keys/${encodeURIComponent(name)}`, {
      method: "PUT",
      body: json({ value, ...auth }),
    }),
  remove: (name: string, auth: KeyAuth) =>
    request<KeyList>(`/api/v1/settings/keys/${encodeURIComponent(name)}/remove`, {
      method: "POST",
      body: json(auth),
    }),
};

// --- case rules (T2.29, ADR-0017): proposed by TIA, validated by the analyst ---------------

/** A rule TIA proposes (built by code; its text may hold third-party values: plain text only). */
export type ProposedRule = AtharRule & {
  key: string;
  origin: "code_analysis" | "cluster";
  origin_ref: string;
  /** Code-written: where the proposal comes from (an analysis, a cluster). */
  source: string;
  context?: RuleContext | null;
};

/**
 * T2.32: where a proposal comes from as typed facts. A cluster's confidence is computed by the
 * scoring rules (indicative); `short` is the title without the prefix its siblings share.
 */
export type RuleContext =
  | {
      kind: "cluster";
      cluster_id: string;
      confidence: Confidence;
      hosts: number;
      members: number;
      short: string;
    }
  | { kind: "code_analysis"; repository: string; commit: string; short: string };

export type RuleVerify = {
  ok: boolean;
  problems: { severity: "error" | "warning"; message: string }[];
  tests_passed: number;
  tests: number;
};

export type CaseRule = {
  id: string;
  case_id: string;
  status: "validated" | "dismissed";
  origin: "code_analysis" | "cluster" | "analyst" | "migrated";
  proposal_key: string | null;
  name: string;
  version: number;
  yaml: string | null;
  proposed_yaml: string | null;
  edited: boolean;
  validated_by: string | null;
  validated_at: string | null;
  /** Free Shodan counts, one per Shodan query, each rated like a run outcome's rule. */
  counts: {
    at?: string;
    totals?: (number | null)[];
    breadth?: RuleBreadth[];
    /** T2.33: counts asked on other engines, kept beside Shodan's. */
    engines?: Partial<Record<CountEngine, EngineCount>>;
  };
  /** The proposal's origin, while TIA still proposes it (T2.32). */
  context?: RuleContext | null;
  summary?: RuleSummary | null;
  /** A signature migrated by T2.29 (its former type). */
  migrated_from: string | null;
  /** Proposals with the same queries on every engine, not listed again (code-written sources). */
  also_proposed?: string[];
  verify?: RuleVerify;
  untrusted_fields?: string[];
  engines?: Record<AtharEngine, AtharEngineView>;
};

export type CaseRules = {
  proposed: ProposedRule[];
  /** Proposals not listed because a validated rule has the same queries on every engine. */
  hidden_duplicates: number;
  /** Cluster rules not proposed: Shodan counts every query above the prevalence threshold
   *  (T2.25.j). Code-written titles and sources, free counts. */
  too_broad?: {
    key: string;
    title: string;
    source: string;
    counts: (number | null)[] | null;
    breadth: RuleBreadth[] | null;
  }[];
  validated: CaseRule[];
  /** T2.33: where a rule can be counted and at what cost (Shodan first). */
  count_engines?: CountEngineInfo[];
  dismissed: { id: string; name: string; proposal_key: string | null; origin: string }[];
};

export type RulePreview = {
  yaml: string;
  verify: RuleVerify;
  untrusted_fields: string[];
  engines: Record<AtharEngine, AtharEngineView>;
  summary?: RuleSummary | null;
  counts?: (number | null)[] | null;
  breadth?: RuleBreadth[] | null;
  /** T2.33: the count on the engine that was asked for (not Shodan). */
  engine_counts?: EngineCount;
};

/** A count on an engine other than Shodan: asked by name, confirmed when it spends a quota. */
export type PaidCount = { engine: CountEngine; confirm_credits: boolean };

export const rulesApi = {
  list: (caseId: string) => request<CaseRules>(`/api/v1/cases/${encodeURIComponent(caseId)}/rules`),
  /** Validate a proposal (as proposed, or with edited text), or bring a rule (`yaml` only). */
  validate: (caseId: string, body: { proposal_key?: string; yaml?: string; name?: string }) =>
    request<CaseRule>(`/api/v1/cases/${encodeURIComponent(caseId)}/rules`, {
      method: "POST",
      body: json(body),
    }),
  dismiss: (caseId: string, proposalKey: string) =>
    request<{ id: string }>(`/api/v1/cases/${encodeURIComponent(caseId)}/rules/dismiss`, {
      method: "POST",
      body: json({ proposal_key: proposalKey }),
    }),
  /** `count` alone is Shodan's free count; `paid` names another engine (T2.33). */
  preview: (caseId: string, yaml: string, count: boolean, paid?: PaidCount) =>
    request<RulePreview>(`/api/v1/cases/${encodeURIComponent(caseId)}/rules/preview`, {
      method: "POST",
      body: json({ yaml, count, ...(paid ?? {}) }),
    }),
  update: (id: string, body: { yaml?: string; name?: string }) =>
    request<CaseRule>(`/api/v1/rules/${encodeURIComponent(id)}`, {
      method: "PUT",
      body: json(body),
    }),
  count: (id: string, paid?: PaidCount) =>
    request<CaseRule>(`/api/v1/rules/${encodeURIComponent(id)}/count`, {
      method: "POST",
      ...(paid ? { body: json(paid) } : {}),
    }),
  withdraw: (id: string) =>
    request<{ status: string }>(`/api/v1/rules/${encodeURIComponent(id)}`, { method: "DELETE" }),
};

// --- framework code analysis (T1.32, ADR-0008) --------------------------------------------

export type CodeAnalysisBudget = { max_llm_cost_usd: number; max_files: number };

export type CodeAnalysisSummary = {
  run_id: string;
  status: RunInfo["status"];
  owner: string;
  repo: string;
  ref: string | null;
  commit_sha: string | null;
  traits: number;
  created_at: string;
  /** T2.28: whether the repository is an offensive framework, asked before any file is read. */
  qualification?: RepoQualification | null;
};

export type RepoQualification = {
  category: "offensive_framework" | "offensive_tool" | "not_offensive" | "unclear";
  /** Fixed enum values (c2_or_teamserver, developer_tool...), never free text. */
  signals: string[];
  /** llm: the model answered; failed: it did not (the analysis ran anyway); off: not asked. */
  decided_by: "llm" | "failed" | "off";
  forced: boolean;
  stops: boolean;
  withheld: string[];
  readme_read: boolean;
};

/** Third-party text (paths, values): rendered as plain text only, never as HTML. */
export type CodeTrait = {
  index: number;
  kind: string;
  value: string;
  name: string | null;
  path: string;
  blob_sha: string;
  source: "llm" | "code";
  line_start: number | null;
  line_end: number | null;
  setting: "hardcoded" | "configurable_default";
  screen: string;
};

export type CodeFile = {
  index: number;
  path: string;
  size: number;
  blob_sha: string;
  kind: string;
  read_by: "llm" | "favicon" | "certificate";
  selected_by: "llm" | "scorer" | "code";
  read: boolean;
};

export type CodeRule = Omit<ToolRule, "uses" | "count"> & {
  uses: number[];
  savable: boolean;
  /** The file whose traits make this rule (one surface per rule); null when no rule. */
  file: string | null;
  /** T1.32.h: default values that only together may be distinctive: count before hunting. */
  combination?: boolean;
  /** T1.32.h: the rule above narrowed by the framework's default port(s), from `port_from`. */
  variant?: "port" | "core" | null;
  port_from?: string;
};

export type CodeAnalysis = CodeAnalysisSummary & {
  repository_url: string;
  tree_truncated: boolean;
  files: CodeFile[];
  trait_list: CodeTrait[];
  flags: Record<string, unknown>;
  rules: CodeRule[];
  /** T2.25 (ADR-0016): the family rule and its variants, built by code from the same values. */
  athar?: AtharRule[];
  labels: {
    index: number;
    generic: boolean;
    configurable: boolean;
    backend_port?: boolean;
    tools: HuntTool[];
  }[];
  max_clauses: number;
};

export const codeAnalysisApi = {
  list: (caseId: string) =>
    request<CodeAnalysisSummary[]>(`/api/v1/cases/${encodeURIComponent(caseId)}/code-analysis`),
  get: (caseId: string, runId: string) =>
    request<CodeAnalysis>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/code-analysis/${encodeURIComponent(runId)}`,
    ),
  start: (
    caseId: string,
    url: string,
    ref: string | null,
    budget: CodeAnalysisBudget,
    force = false,
  ) =>
    request<RunInfo>(`/api/v1/cases/${encodeURIComponent(caseId)}/code-analysis`, {
      method: "POST",
      body: json({ url, ref: ref || null, budget, force }),
    }),
};

// --- trend dashboard across framework cases (T1.38, ADR-0013) ------------------------------

export const TREND_FACETS = ["org", "asn", "country", "port", "ssl.cert.issuer.cn"] as const;
export type TrendFacet = (typeof TREND_FACETS)[number];

/** A framework case a trends case can read (T1.38): its saved Shodan rules, whether the trends
 * case lists it, and whether its TLP lets it join. */
export type TrendFramework = {
  case_id: string;
  title: string;
  tlp: Tlp;
  tags: string[];
  rules: number;
  selected: boolean;
  allowed: boolean;
};

export type TrendEstimate = {
  frameworks: number;
  cases: number;
  heuristics: number;
  cases_above_tlp: number;
  cases_without_rules: number;
  max_shodan_credits: number;
  credit_cap: number;
  ipdb_cap: number;
  facets: string[];
  message: string;
};

export type TrendSnapshotInfo = {
  id: string;
  case_id: string;
  status: "queued" | "running" | "completed" | "failed";
  params: { case_ids?: string[]; max_tlp?: string; max_credits?: number };
  progress: {
    message?: string;
    heuristics?: number;
    heuristics_done?: number;
    unique_ips?: number;
    metadata_pending?: number;
    metadata_note?: string;
    ips_over_cap?: number;
  };
  tlp: string;
  credits_used: number;
  ipdb_requests: number;
  created_at: string;
  finished_at: string | null;
};

/** Third-party text (facet values, holder, ASN name): plain text only, never HTML. */
export type FacetBar = {
  value: string;
  frameworks: number;
  hosts: number;
  share: number;
  lift: number | null;
  flagged: boolean;
  per_framework: { case_id: string; hosts: number; share: number }[];
};

export type CommonValue = FacetBar & { facet: TrendFacet };

export type CountBar = { value: string; hosts: number; frameworks: number; label?: string };

export type TrendHostRow = {
  ip: string;
  frameworks: { case_id: string; title: string }[];
  heuristics: string[];
  origins: string[];
  asn: string | null;
  holder: string | null;
  prefix: string | null;
  country: string | null;
  network_type: string | null;
  asn_name: string | null;
  score_label: string | null;
  flagged: boolean;
  pending: boolean;
};

export type SnapshotFramework = {
  case_id: string;
  title: string;
  tlp: string;
  rules: number;
  hosts: number;
  listed_ips: number;
};

export type TrendDashboard = {
  indicative: true;
  framework: string | null;
  frameworks: SnapshotFramework[];
  kpis: {
    frameworks: number;
    heuristics: number;
    counted_hosts: number;
    unique_ips: number;
    shared_ips: number;
    common_values: number;
  };
  outcomes: Record<string, number>;
  common: CommonValue[];
  facets: Partial<Record<TrendFacet, FacetBar[]>>;
  ip_asns: CountBar[];
  ip_countries: CountBar[];
  network_types: { case_id: string; title: string; counts: Record<string, number> }[];
  shared_ips: TrendHostRow[];
  heuristics: {
    id: string;
    case_id: string;
    case_title: string;
    case_tlp: string;
    name: string;
    query: string;
    total: number | null;
    outcome: string;
    credits: number;
    commits: string[];
  }[];
};

export type TrendHistory = {
  facet: string;
  framework: string | null;
  snapshots: { snapshot_id: string; created_at: string }[];
  series: Record<string, number[]>;
  shares: Record<string, number[]>;
};

function trendsUrl(caseId: string, path: string, framework?: string | null): string {
  const base = `/api/v1/cases/${encodeURIComponent(caseId)}/trends${path}`;
  return framework
    ? `${base}${base.includes("?") ? "&" : "?"}framework=${encodeURIComponent(framework)}`
    : base;
}

export const trendsApi = {
  frameworks: (caseId: string) =>
    request<{ tlp: Tlp; items: TrendFramework[] }>(trendsUrl(caseId, "/frameworks")),
  setFrameworks: (caseId: string, caseIds: string[]) =>
    request<{ tlp: Tlp; items: TrendFramework[] }>(trendsUrl(caseId, "/frameworks"), {
      method: "PUT",
      body: json({ case_ids: caseIds }),
    }),
  estimate: (caseId: string) =>
    request<TrendEstimate>(trendsUrl(caseId, "/estimate"), { method: "POST" }),
  start: (caseId: string, confirmCredits: boolean) =>
    request<TrendSnapshotInfo>(trendsUrl(caseId, "/snapshots"), {
      method: "POST",
      body: json({ confirm_credits: confirmCredits }),
    }),
  list: (caseId: string) =>
    request<{ items: TrendSnapshotInfo[] }>(trendsUrl(caseId, "/snapshots")),
  get: (caseId: string, id: string, framework: string | null) =>
    request<TrendSnapshotInfo & { dashboard: TrendDashboard | null }>(
      trendsUrl(caseId, `/snapshots/${encodeURIComponent(id)}`, framework),
    ),
  hosts: (caseId: string, id: string, framework: string | null) =>
    request<{ items: TrendHostRow[] }>(
      trendsUrl(caseId, `/snapshots/${encodeURIComponent(id)}/hosts`, framework),
    ),
  /** Same-origin download link (the session cookie rides along; no data in the URL). */
  csvUrl: (caseId: string, id: string, framework: string | null) =>
    `${API_BASE}${trendsUrl(caseId, `/snapshots/${encodeURIComponent(id)}/hosts.csv`, framework)}`,
  history: (caseId: string, facet: TrendFacet, framework: string | null) =>
    request<TrendHistory>(
      trendsUrl(caseId, `/history?facet=${encodeURIComponent(facet)}`, framework),
    ),
  remove: (caseId: string, id: string) =>
    request<{ status: string }>(trendsUrl(caseId, `/snapshots/${encodeURIComponent(id)}`), {
      method: "DELETE",
    }),
};
