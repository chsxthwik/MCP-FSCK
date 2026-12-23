import { readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { packageSpec, type PackageSpec } from "./packages.js";
import { parseConfigContents } from "./parse.js";
import type { ConfigFile, ParsedServer } from "./types.js";

interface PinResult {
  server: string;
  from: string;
  /** the pinned spec, when a version was found */
  to?: string;
  /** why it was left alone */
  skipped?: string;
}

/** Resolves a package and tag to the exact version a runner would download right now. */
type VersionLookup = (pkg: PackageSpec) => Promise<string>;

const registryVersion: VersionLookup = async (pkg) => {
  const url =
    pkg.ecosystem === "npm"
      ? `https://registry.npmjs.org/${pkg.name.replace("/", "%2f")}/${encodeURIComponent(pkg.ref ?? "latest")}`
      : `https://pypi.org/pypi/${encodeURIComponent(pkg.name)}/json`;
  const response = await fetch(url, { signal: AbortSignal.timeout(15_000), headers: { accept: "application/json" } });
  if (response.status === 404) throw new Error(`not found on ${pkg.ecosystem === "npm" ? "npm" : "PyPI"}`);
  if (!response.ok) throw new Error(`registry answered ${response.status}`);
  const body = (await response.json()) as { version?: unknown; info?: { version?: unknown } };
  const version = pkg.ecosystem === "npm" ? body.version : body.info?.version;
  // This string is written into a config that starts programs, so accept nothing but a version.
  if (typeof version !== "string" || !/^\d[0-9A-Za-z.+-]*$/.test(version)) throw new Error("registry returned no usable version");
  return version;
};

/** True when npm or uv is set up to fetch this package from somewhere other than npmjs.org or PyPI. */
export function hasPrivateRegistry(pkg: PackageSpec, configPath: string): boolean {
  const env = process.env;
  if (pkg.ecosystem === "pypi") return [env.UV_INDEX_URL, env.UV_DEFAULT_INDEX, env.UV_INDEX].some(Boolean);
  const scope = pkg.name.startsWith("@") ? pkg.name.split("/")[0] : undefined;
  const files = [env.NPM_CONFIG_USERCONFIG ?? join(homedir(), ".npmrc"), join(dirname(configPath), ".npmrc"), ".npmrc"];
  const settings = files.flatMap((file) => {
    try {
      return [...readFileSync(file, "utf8").matchAll(/^\s*(?:(@[\w.-]+):)?registry\s*=\s*(\S+)/gm)];
    } catch {
      return [];
    }
  });
  const urls = settings.filter((match) => match[1] === undefined || match[1] === scope).map((match) => match[2]!);
  if (env.npm_config_registry) urls.push(env.npm_config_registry);
  return urls.some((url) => !/^https:\/\/registry\.npmjs\.org\/?$/.test(url));
}

function whyNot(pkg: PackageSpec, configPath: string): string | null {
  if (pkg.git) return "a git source: add a commit hash by hand";
  if (pkg.customRegistry || hasPrivateRegistry(pkg, configPath)) return "uses a private registry: pin it by hand";
  if (pkg.argIndex === null) return "the command is one quoted string: edit it by hand";
  if (pkg.ref !== null && pkg.ref !== "" && !/^[a-z][\w.-]*$/i.test(pkg.ref)) return `the range ${pkg.ref} needs a decision from you`;
  if (pkg.ecosystem === "pypi" && pkg.ref !== null && pkg.ref !== "latest") return `${pkg.ref} needs a decision from you`;
  return null;
}

function pinned(pkg: PackageSpec, version: string): string {
  if (pkg.ecosystem === "npm") return `${pkg.name}@${version}`;
  const extras = /\[[^\]]*\]/.exec(pkg.spec)?.[0] ?? "";
  return pkg.fromFlag ? `${pkg.name}${extras}==${version}` : `${pkg.name}${extras}@${version}`;
}

/** Everything about a set of servers except the raw entry, for comparing before and after an edit. */
function fingerprint(servers: ParsedServer[]): string {
  return JSON.stringify(servers.map(({ raw: _raw, ...rest }) => rest));
}

/**
 * Replace one argument in the file's text and leave comments and formatting alone.
 * Each quoted match is tried on its own and kept only if the file then parses to exactly the wanted change.
 */
function replaceArg(config: ConfigFile, text: string, server: string, index: number, from: string, to: string): string | null {
  const servers = parseConfigContents(config.path, config.client, text).servers;
  const wanted = fingerprint(
    servers.map((entry) => (entry.name === server ? { ...entry, args: entry.args?.map((arg, i) => (i === index ? to : arg)) } : entry)),
  );
  for (const quoted of [JSON.stringify(from), `'${from}'`]) {
    for (let at = text.indexOf(quoted); at !== -1; at = text.indexOf(quoted, at + 1)) {
      const next = `${text.slice(0, at)}${quoted[0]}${to}${quoted[0]}${text.slice(at + quoted.length)}`;
      const parsed = parseConfigContents(config.path, config.client, next);
      if (parsed.error === undefined && fingerprint(parsed.servers) === wanted) return next;
    }
  }
  return null;
}

export async function pinConfig(config: ConfigFile, write: boolean, lookup: VersionLookup = registryVersion): Promise<PinResult[]> {
  const targets = config.servers.flatMap((server) => {
    const pkg = packageSpec(server);
    return pkg === null || pkg.pinned || !pkg.autoInstall ? [] : [{ server: server.name, pkg }];
  });
  if (targets.length === 0) return [];
  const versions = await Promise.all(
    targets.map(async ({ pkg }) => {
      const reason = whyNot(pkg, config.path);
      if (reason !== null) return { reason };
      try {
        return { version: await lookup(pkg) };
      } catch (err) {
        return { reason: (err as Error).message };
      }
    }),
  );

  const original = readFileSync(config.path, "utf8");
  let text = original;
  const results = targets.map(({ server, pkg }, i): PinResult => {
    const { version, reason } = versions[i]!;
    if (version === undefined) return { server, from: pkg.spec, skipped: reason };
    const to = pinned(pkg, version);
    const next = replaceArg(config, text, server, pkg.argIndex!, pkg.spec, to);
    if (next === null) return { server, from: pkg.spec, skipped: `could not edit it safely: change it to ${to} by hand` };
    text = next;
    return { server, from: pkg.spec, to };
  });
  if (write && text !== original) writeFileSync(config.path, text);
  return results;
}
