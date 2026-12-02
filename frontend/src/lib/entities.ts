import {
  BadgeCheck,
  Boxes,
  Building,
  Building2,
  Database,
  FileCode,
  FileDigit,
  FileText,
  Fingerprint,
  Globe,
  Hash,
  Heading,
  Image,
  Inbox,
  KeyRound,
  Landmark,
  Laptop,
  Link,
  ListTree,
  type LucideIcon,
  Mail,
  Network,
  Radar,
  ScanLine,
  ScanSearch,
  Server,
  ServerCog,
  ShieldCheck,
  Signpost,
  Tag,
  Terminal,
  UserRound,
} from "lucide-react";
import {
  BadgeCheck as BadgeCheckGlyph,
  Boxes as BoxesGlyph,
  Building as BuildingGlyph,
  Building2 as Building2Glyph,
  Database as DatabaseGlyph,
  FileCode as FileCodeGlyph,
  FileDigit as FileDigitGlyph,
  FileText as FileTextGlyph,
  Fingerprint as FingerprintGlyph,
  Globe as GlobeGlyph,
  Hash as HashGlyph,
  Heading as HeadingGlyph,
  Image as ImageGlyph,
  Inbox as InboxGlyph,
  KeyRound as KeyRoundGlyph,
  Landmark as LandmarkGlyph,
  Laptop as LaptopGlyph,
  Link as LinkGlyph,
  ListTree as ListTreeGlyph,
  Mail as MailGlyph,
  Network as NetworkGlyph,
  Radar as RadarGlyph,
  ScanLine as ScanLineGlyph,
  ScanSearch as ScanSearchGlyph,
  Server as ServerGlyph,
  ServerCog as ServerCogGlyph,
  ShieldCheck as ShieldCheckGlyph,
  Signpost as SignpostGlyph,
  Tag as TagGlyph,
  Terminal as TerminalGlyph,
  UserRound as UserRoundGlyph,
  type IconNode,
} from "lucide";

// Mirrors backend/tia/graph/vocabulary.py (EntityType). Every type has its own code, icon and
// colour; the colour is never the only signal (code + icon + label travel with it).

export type EntityFamily = "net" | "dns" | "url" | "tls" | "asn" | "fp" | "who" | "misc";

type EntityMeta = {
  code: string;
  label: string;
  family: EntityFamily;
  icon: LucideIcon;
  /** Same icon as raw SVG nodes, for canvas rendering (graph). */
  glyph: IconNode;
  /** Hue in degrees; null = neutral (clusters). */
  hue: number | null;
};

type Def = Omit<EntityMeta, "hue">;

const DEFS: [string, Def][] = [
  ["ipv4", { code: "IP4", label: "IPv4 address", family: "net", icon: Server, glyph: ServerGlyph }],
  ["domain", { code: "DOM", label: "Domain", family: "dns", icon: Globe, glyph: GlobeGlyph }],
  [
    "x509_certificate",
    {
      code: "CRT",
      label: "X.509 certificate",
      family: "tls",
      icon: ShieldCheck,
      glyph: ShieldCheckGlyph,
    },
  ],
  [
    "asn",
    {
      code: "ASN",
      label: "Autonomous system",
      family: "asn",
      icon: Building2,
      glyph: Building2Glyph,
    },
  ],
  ["url", { code: "URL", label: "URL", family: "url", icon: Link, glyph: LinkGlyph }],
  [
    "jarm",
    { code: "JRM", label: "JARM", family: "tls", icon: Fingerprint, glyph: FingerprintGlyph },
  ],
  [
    "nameserver",
    { code: "NS", label: "Nameserver", family: "dns", icon: Signpost, glyph: SignpostGlyph },
  ],
  [
    "ipv6",
    { code: "IP6", label: "IPv6 address", family: "net", icon: ServerCog, glyph: ServerCogGlyph },
  ],
  [
    "favicon_mmh3",
    { code: "FAV", label: "Favicon MMH3", family: "fp", icon: Image, glyph: ImageGlyph },
  ],
  ["email", { code: "EML", label: "Email", family: "who", icon: Mail, glyph: MailGlyph }],
  [
    "netblock",
    { code: "NET", label: "Netblock", family: "net", icon: Network, glyph: NetworkGlyph },
  ],
  [
    "http_body_hash",
    { code: "BOD", label: "HTTP body hash", family: "fp", icon: FileCode, glyph: FileCodeGlyph },
  ],
  [
    "registrar",
    { code: "REG", label: "Registrar", family: "who", icon: Landmark, glyph: LandmarkGlyph },
  ],
  [
    "http_headers_fp",
    {
      code: "HDR",
      label: "HTTP headers fingerprint",
      family: "fp",
      icon: ListTree,
      glyph: ListTreeGlyph,
    },
  ],
  ["mx", { code: "MX", label: "Mail exchanger", family: "dns", icon: Inbox, glyph: InboxGlyph }],
  [
    "ssh_host_key_fp",
    { code: "SSH", label: "SSH host key", family: "fp", icon: KeyRound, glyph: KeyRoundGlyph },
  ],
  [
    "file_hash",
    { code: "HSH", label: "File hash", family: "fp", icon: FileDigit, glyph: FileDigitGlyph },
  ],
  [
    "cert_serial",
    { code: "SER", label: "Certificate serial", family: "tls", icon: Hash, glyph: HashGlyph },
  ],
  [
    "registrant_org",
    { code: "ORG", label: "Registrant org", family: "who", icon: UserRound, glyph: UserRoundGlyph },
  ],
  ["ja4", { code: "JA4", label: "JA4", family: "tls", icon: ScanLine, glyph: ScanLineGlyph }],
  [
    "html_title",
    { code: "TTL", label: "HTML title", family: "fp", icon: Heading, glyph: HeadingGlyph },
  ],
  [
    "urlscan_scan",
    { code: "SCN", label: "urlscan scan", family: "url", icon: ScanSearch, glyph: ScanSearchGlyph },
  ],
  ["ja4s", { code: "J4S", label: "JA4S", family: "tls", icon: Radar, glyph: RadarGlyph }],
  ["ja4x", { code: "J4X", label: "JA4X", family: "tls", icon: BadgeCheck, glyph: BadgeCheckGlyph }],
  [
    "opencti_object",
    { code: "OCT", label: "OpenCTI object", family: "misc", icon: Database, glyph: DatabaseGlyph },
  ],
  // T2.18.b (ADR-0006): pivot tokens chosen by the scanned server; values render as text only.
  ["cert_cn", { code: "CCN", label: "Certificate CN", family: "tls", icon: Tag, glyph: TagGlyph }],
  [
    "cert_org",
    { code: "CRG", label: "Certificate org", family: "tls", icon: Building, glyph: BuildingGlyph },
  ],
  // ADR-0009: certificate OU (mkcert writes the user@machine that issued the certificate).
  [
    "cert_ou",
    { code: "COU", label: "Certificate OU", family: "tls", icon: Laptop, glyph: LaptopGlyph },
  ],
  [
    "banner_hash",
    { code: "BNR", label: "Banner hash", family: "fp", icon: Terminal, glyph: TerminalGlyph },
  ],
  [
    "http_header",
    { code: "HTV", label: "HTTP header", family: "fp", icon: FileText, glyph: FileTextGlyph },
  ],
];

// Evenly spaced hues (360/29 ≈ 12.4° apart at least), visited in steps of 7 slots (~100°) so
// consecutive types (listed most common first) never get neighbouring colours.
const SLOTS = DEFS.length;
const hueOf = (i: number) => Math.round(((i * 7) % SLOTS) * (360 / SLOTS) + 200) % 360;
const ENTITY_META: Record<string, EntityMeta> = Object.fromEntries([
  ...DEFS.map(([type, def], i) => [type, { ...def, hue: hueOf(i) }]),
  [
    "cluster",
    { code: "CLU", label: "Cluster", family: "misc", icon: Boxes, glyph: BoxesGlyph, hue: null },
  ],
]) as Record<string, EntityMeta>;

const UNKNOWN: EntityMeta = {
  code: "???",
  label: "Unknown",
  family: "misc",
  icon: Database,
  glyph: DatabaseGlyph,
  hue: null,
};

/** A type this build does not know yet (server newer than the page): initials, never blank. */
function fallbackCode(type: string): string {
  const initials = type
    .split(/[^a-z0-9]+/i)
    .filter(Boolean)
    .map((part) => part[0])
    .join("")
    .slice(0, 3)
    .toUpperCase();
  return initials || UNKNOWN.code;
}

export function entityMeta(type: string): EntityMeta {
  return ENTITY_META[type] ?? { ...UNKNOWN, code: fallbackCode(type), label: type };
}

export function knownEntityTypes(): string[] {
  return Object.keys(ENTITY_META);
}

function isLight(): boolean {
  return document.documentElement.dataset.theme === "light";
}

/** Theme-aware colour of a type: bright on the dark ground, deep on the light one (≥4.5:1). */
export function typeColor(type: string, light = isLight()): string {
  const hue = entityMeta(type).hue;
  // Comma syntax: Cytoscape's colour parser rejects the space-separated CSS4 form.
  if (hue === null) return light ? "hsl(205, 10%, 34%)" : "hsl(205, 8%, 64%)";
  return light ? `hsl(${hue}, 72%, 25%)` : `hsl(${hue}, 75%, 71%)`;
}

/** Kept for callers that colour by family (e.g. legacy chips). */
export function familyColor(family: EntityFamily): string {
  return `var(--hue-${family})`;
}

/** Short form for long hashes in dense rows; the full value stays in the title and copy action. */
export function abbreviate(value: string, max = 64): string {
  if (value.length <= max) return value;
  const keep = Math.floor((max - 1) / 2);
  return `${value.slice(0, keep)}…${value.slice(-keep)}`;
}
