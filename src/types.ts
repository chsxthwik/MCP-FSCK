import type { Fetcher, PackageReport } from "./online.js";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type GradeLetter = "A" | "B" | "C" | "D" | "F";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

type Transport = "stdio" | "http" | "sse";

/** A normalized MCP server entry from any client config format. */
export interface ParsedServer {
  name: string;
  transport: Transport;
  /** stdio */
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  /** remote */
  url?: string;
  headers?: Record<string, string>;
  /** config file this entry came from */
  source: string;
  /** which client app owns the config, e.g. "claude-desktop" */
  client: string;
  raw: unknown;
}

/** An entry that is in the file but was not checked. */
export interface SkippedServer {
  name: string;
  reason: "disabled" | "no command or url";
}

export interface ConfigFile {
  path: string;
  client: string;
  exists: boolean;
  servers: ParsedServer[];
  skipped?: SkippedServer[];
  /** parse error, if the file exists but could not be read/parsed */
  error?: string;
}

export interface DeepTool {
  name: string;
  description?: string;
  inputSchema?: unknown;
}

/** Result of a live tools/list handshake against one server. */
export interface DeepResult {
  server: string;
  source: string;
  status: "ok" | "error" | "timeout";
  error?: string;
  /** Set when deep mode deliberately skipped something, such as sending credentials over plain HTTP. */
  warning?: string;
  tools: DeepTool[];
}

export interface Finding {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  title: string;
  detail: string;
  remediation: string;
  /** path of the config file the finding came from */
  source: string;
  /** server name, when the finding is scoped to one */
  server?: string;
  /** redacted evidence */
  evidence?: string;
  /** true when the finding was produced by live tool enumeration */
  deep?: boolean;
}


export interface ScanOptions {
  deep: boolean;
  /** per-server timeout for deep mode, in milliseconds */
  timeoutMs: number;
  /** baseline suppressions (.mcp-fsck.json) applied after rules run */
  baseline?: IgnoreEntry[];
  /** version string sent in the MCP initialize handshake */
  clientVersion?: string;
  /** baseline file that was applied, when one was loaded */
  baselinePath?: string;
  /** look packages up on npm, PyPI and osv.dev */
  online?: boolean;
  /** replaces the network in tests */
  fetcher?: Fetcher;
  /** tools approved with `mcp-fsck lock` */
  locks?: ToolLock[];
}

/** The tools one server offered when the user approved it: tool name → hash of its definition. */
export interface ToolLock {
  server: string;
  source: string;
  tools: Record<string, string>;
}

/** One suppression entry in a `.mcp-fsck.json` baseline file. */
export interface IgnoreEntry {
  /** exact rule id, e.g. "MCP004" */
  rule?: string;
  /** server name, or "*" for any */
  server?: string;
  /** substring match against the config file path */
  source?: string;
}

/** Grade for one config file, or for one server inside it. */
export interface GradedTarget {
  source: string;
  /** omitted for the file-level grade */
  server?: string;
  grade: GradeLetter;
  score: number;
  findings: number;
  /** set when a deep handshake returned a tool list */
  tools?: number;
}

export interface ScanSummary {
  configsScanned: number;
  serversFound: number;
  findings: Record<Severity, number>;
  /** findings suppressed by a baseline file */
  suppressed: number;
  /** the worst server's grade, or null when there was nothing to grade */
  grade: GradeLetter | null;
  score: number;
  /** servers present in the files but marked enabled=false / disabled=true */
  disabled: number;
}

export interface ScanResult {
  scannedAt: string;
  deepUsed: boolean;
  onlineUsed: boolean;
  configs: ConfigFile[];
  deep: DeepResult[];
  findings: Finding[];
  /** findings suppressed by a baseline file (reported, not counted) */
  suppressed?: Finding[];
  /** rule crashes and deep mode notes */
  warnings: string[];
  /** baseline file applied to this scan, when one was loaded */
  baselinePath?: string;
  /** one row per file (no `server`) and one per server */
  grades: GradedTarget[];
  summary: ScanSummary;
}

/** A finding before the engine stamps rule id, name and provenance onto it. */
export interface RawFinding {
  title: string;
  detail: string;
  evidence?: string;
  remediation?: string;
  severity?: Severity;
}

export interface RuleContext {
  /** all parsed servers across every discovered config (for cross-file rules) */
  allServers: ParsedServer[];
  /** deep-mode results, when enabled */
  deep: Map<string, DeepResult>;
  /** registry and vulnerability lookups, with --online */
  packages?: Map<string, PackageReport>;
  /** approved tool hashes for servers that have a lock */
  locks?: Map<string, Record<string, string>>;
}

export interface Rule {
  id: string;
  name: string;
  /** used when a finding does not set its own */
  severity: Severity;
  scope: "static" | "deep" | "online";
  description: string;
  /** used when a finding does not set its own */
  remediation: string;
  /** once per server */
  run?: (server: ParsedServer, context: RuleContext) => RawFinding[];
  /** once per file */
  runConfig?: (config: ConfigFile) => RawFinding[];
}
