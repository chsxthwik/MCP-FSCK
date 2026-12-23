import { mapPool } from "./deep.js";
import { packageSpec, type PackageSpec } from "./packages.js";
import { hasPrivateRegistry } from "./pin.js";
import { SEVERITY_ORDER, type ParsedServer, type Severity } from "./types.js";

export interface Advisory {
  id: string;
  cve?: string;
  summary: string;
  severity: Severity;
  malware: boolean;
}

/** What the registry and the OSV database say about the package one server runs. */
export interface PackageReport {
  /** what was looked up, as name@version once the version is known */
  checked: string;
  /** true when no version is pinned, so this is whatever is newest today */
  newest: boolean;
  missing?: "package" | "version";
  advisories: Advisory[];
  /** set when a lookup failed, so nothing is known */
  error?: string;
}

export type Fetcher = (url: string, init?: RequestInit) => Promise<Response>;

const OSV = "https://api.osv.dev/v1/query";
const REGISTRY = { npm: "npm", pypi: "PyPI" } as const;
const NAME = {
  npm: /^(@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/i,
  pypi: /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/i,
};
const OSV_SEVERITY: Record<string, Severity> = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };

interface OsvEntry {
  id?: unknown;
  aliases?: unknown;
  summary?: unknown;
  withdrawn?: unknown;
  database_specific?: { severity?: unknown };
}

async function getJson(fetcher: Fetcher, url: string, init: RequestInit = {}): Promise<unknown> {
  const response = await fetcher(url, { ...init, signal: AbortSignal.timeout(15_000), headers: { accept: "application/json" } });
  if (response.status === 404) return undefined;
  if (!response.ok) throw new Error(`${new URL(url).host} answered ${response.status}`);
  return response.json();
}

function registryUrl(pkg: PackageSpec, version: string | null): string {
  if (pkg.ecosystem === "npm") return `https://registry.npmjs.org/${pkg.name.replace("/", "%2f")}/${encodeURIComponent(version ?? "latest")}`;
  const name = encodeURIComponent(pkg.name);
  return version === null ? `https://pypi.org/pypi/${name}/json` : `https://pypi.org/pypi/${name}/${encodeURIComponent(version)}/json`;
}

/** Advisory text comes from a public database, so keep it to one printable line. */
function oneLine(text: string): string {
  const plain = text.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
  return plain.length > 200 ? `${plain.slice(0, 199)}…` : plain;
}

/** GitHub, PyPA and CVE records often describe the same problem. Merge the ones that name each other. */
function merge(entries: OsvEntry[]): Advisory[] {
  const groups: Array<{ ids: Set<string>; rated: boolean; advisory: Advisory }> = [];
  for (const entry of entries) {
    if (typeof entry.id !== "string" || entry.withdrawn !== undefined) continue;
    const ids = [entry.id, ...(Array.isArray(entry.aliases) ? entry.aliases.filter((alias) => typeof alias === "string") : [])];
    const malware = entry.id.startsWith("MAL-");
    const rated = OSV_SEVERITY[String(entry.database_specific?.severity).toUpperCase()];
    const severity = malware ? "critical" : (rated ?? "medium");
    const summary = typeof entry.summary === "string" ? oneLine(entry.summary) : "";
    const group = groups.find((candidate) => ids.some((id) => candidate.ids.has(id)));
    if (group === undefined) {
      groups.push({ ids: new Set(ids), rated: rated !== undefined || malware, advisory: { id: entry.id, summary, severity, malware } });
      continue;
    }
    for (const id of ids) group.ids.add(id);
    const known = group.advisory;
    // A record without a rating says nothing about severity, so it never overrides one that has it
    if ((rated !== undefined || malware) && (!group.rated || SEVERITY_ORDER[severity] > SEVERITY_ORDER[known.severity])) known.severity = severity;
    group.rated ||= rated !== undefined || malware;
    if (known.summary === "") known.summary = summary;
    if (malware || (entry.id.startsWith("GHSA-") && !known.malware)) known.id = entry.id;
    known.malware ||= malware;
  }
  return groups.map(({ ids, advisory }) => ({ ...advisory, cve: [...ids].find((id) => id.startsWith("CVE-")) }));
}

async function advisories(fetcher: Fetcher, pkg: PackageSpec, version: string): Promise<Advisory[]> {
  const name = pkg.ecosystem === "pypi" ? pkg.name.toLowerCase().replace(/[-_.]+/g, "-") : pkg.name;
  const entries: OsvEntry[] = [];
  let page: string | undefined;
  for (let i = 0; i < 5; i += 1) {
    const query = { package: { name, ecosystem: REGISTRY[pkg.ecosystem] }, version, ...(page === undefined ? {} : { page_token: page }) };
    const body = ((await getJson(fetcher, OSV, { method: "POST", body: JSON.stringify(query) })) ?? {}) as { vulns?: OsvEntry[]; next_page_token?: string };
    if (Array.isArray(body.vulns)) entries.push(...body.vulns);
    if (typeof body.next_page_token !== "string" || body.next_page_token === "") break;
    page = body.next_page_token;
  }
  return merge(entries);
}

async function inspect(pkg: PackageSpec, fetcher: Fetcher): Promise<PackageReport> {
  const report: PackageReport = { checked: pkg.spec, newest: !pkg.pinned, advisories: [] };
  // npm resolves tags such as `next` itself. PyPI has no tags, so anything unpinned means the newest release.
  const wanted = pkg.pinned || pkg.ecosystem === "npm" ? pkg.ref : null;
  try {
    const found = (await getJson(fetcher, registryUrl(pkg, wanted))) as { version?: unknown; info?: { version?: unknown } } | undefined;
    if (found === undefined) {
      const asked = wanted !== null && wanted !== "latest";
      const exists = asked && (await getJson(fetcher, registryUrl(pkg, null))) !== undefined;
      return { ...report, missing: exists ? "version" : "package" };
    }
    const version = pkg.ecosystem === "npm" ? found.version : found.info?.version;
    if (typeof version !== "string" || !/^\d[0-9A-Za-z.+-]*$/.test(version)) throw new Error(`${REGISTRY[pkg.ecosystem]} returned no usable version`);
    return { ...report, checked: `${pkg.name}@${version}`, advisories: await advisories(fetcher, pkg, version) };
  } catch (err) {
    return { ...report, error: (err as Error).message };
  }
}

function lookedUp(server: ParsedServer): PackageSpec | null {
  const pkg = packageSpec(server);
  if (pkg === null || !pkg.autoInstall || pkg.git || pkg.customRegistry || !NAME[pkg.ecosystem].test(pkg.name)) return null;
  // A range resolves on the user's machine, not here
  if (pkg.ref !== null && !pkg.pinned && !/^[a-z][\w.-]*$/i.test(pkg.ref)) return null;
  return hasPrivateRegistry(pkg, server.source) ? null : pkg;
}

/**
 * Look up every package the servers download: does it exist, and is the version that would run
 * listed in the OSV database? Sends package names and versions to npm, PyPI and osv.dev, nothing else.
 * Private registries, git sources and local paths are left out.
 */
export async function checkPackages(servers: ParsedServer[], key: (server: ParsedServer) => string, fetcher: Fetcher = fetch): Promise<Map<string, PackageReport>> {
  const wanted = servers.flatMap((server) => {
    const pkg = lookedUp(server);
    return pkg === null ? [] : [{ server, pkg, id: `${pkg.ecosystem}:${pkg.name}@${pkg.ref ?? ""}` }];
  });
  const unique = [...new Map(wanted.map((entry) => [entry.id, entry.pkg])).entries()];
  const reports = new Map((await mapPool(unique, 6, async ([id, pkg]) => [id, await inspect(pkg, fetcher)] as const)).map((pair) => pair));
  return new Map(wanted.map(({ server, id }) => [key(server), reports.get(id)!]));
}
