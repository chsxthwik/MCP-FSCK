import { parseTomlSubset } from "./toml.js";
import { parseTolerantJson } from "./util.js";
import type { ConfigFile, ParsedServer, SkippedServer } from "./types.js";

type Json = Record<string, unknown>;

interface ParseOutcome {
  servers: ParsedServer[];
  skipped: SkippedServer[];
  error?: string;
}

function isObject(value: unknown): value is Json {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function firstString(...values: unknown[]): string | undefined {
  return values.find((value): value is string => typeof value === "string" && value !== "");
}

/** Configs hold ports and booleans where strings are expected. */
function stringList(value: unknown): string[] | undefined {
  return Array.isArray(value) ? value.map(String) : undefined;
}

function stringMap(value: unknown): Record<string, string> | undefined {
  return isObject(value) ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, String(item)])) : undefined;
}

/**
 * One server entry in any client's dialect. Clients disagree on names:
 *   url      `url`, `serverUrl` (Windsurf), `httpUrl` (Gemini CLI), `server_url` (Zed)
 *   command  a string, `["npx", "-y", …]` (opencode), or `{ path, args, env }` (Zed)
 *   env      `env` or `environment` (opencode)
 *   headers  `headers` or `http_headers` (Codex)
 */
function normalizeEntry(entry: Json): Omit<ParsedServer, "name" | "source" | "client" | "raw"> | null {
  const url = firstString(entry["url"], entry["serverUrl"], entry["httpUrl"], entry["server_url"]);
  if (url !== undefined) {
    return {
      transport: entry["type"] === "sse" ? "sse" : "http",
      url,
      headers: stringMap(entry["headers"]) ?? stringMap(entry["http_headers"]),
    };
  }
  const nested = isObject(entry["command"]) ? entry["command"] : undefined;
  const list = stringList(entry["command"]);
  const command = firstString(entry["command"], list?.[0], nested?.["path"], nested?.["command"]);
  if (command === undefined) return null;
  return {
    transport: "stdio",
    command,
    args: list?.slice(1) ?? stringList(nested?.["args"]) ?? stringList(entry["args"]),
    env: stringMap(nested?.["env"]) ?? stringMap(entry["env"]) ?? stringMap(entry["environment"]),
    cwd: firstString(entry["cwd"]),
  };
}

function looksLikeServer(value: unknown): boolean {
  return isObject(value) && normalizeEntry(value) !== null;
}

/** Every `{ name: entry }` map in the file, with a label for the ones scoped to a project. */
function serverMaps(root: Json): Array<{ map: unknown; key: string; scope?: string }> {
  const maps: Array<{ map: unknown; key: string; scope?: string }> = [];
  // Amp writes the dotted name as one literal key
  for (const key of ["mcpServers", "servers", "context_servers", "mcp_servers", "amp.mcpServers"]) {
    if (root[key] !== undefined && root[key] !== null) maps.push({ map: root[key], key });
  }
  // VS Code settings.json nests under mcp.servers. opencode puts the entries directly under mcp.
  const mcp = root["mcp"];
  if (isObject(mcp)) {
    if (isObject(mcp["servers"])) maps.push({ map: mcp["servers"], key: "mcp.servers" });
    else if (Object.values(mcp).some(looksLikeServer)) maps.push({ map: mcp, key: "mcp" });
  }
  // ~/.claude.json keeps per-project servers under projects.<path>.mcpServers
  if (isObject(root["projects"])) {
    for (const [path, project] of Object.entries(root["projects"])) {
      if (!isObject(project) || !isObject(project["mcpServers"])) continue;
      maps.push({ map: project["mcpServers"], key: "mcpServers", scope: path.split(/[/\\]/).filter(Boolean).pop() ?? "project" });
    }
  }
  // Claude Code plugins may leave the wrapper out
  const values = Object.values(root);
  if (maps.length === 0 && values.length > 0 && values.every(looksLikeServer)) maps.push({ map: root, key: "top level" });
  return maps;
}

export function parseConfigContents(path: string, client: string, text: string): ParseOutcome {
  const outcome: ParseOutcome = { servers: [], skipped: [] };
  const toml = client === "codex" || path.endsWith(".toml");
  let root: unknown;
  try {
    root = toml ? parseTomlSubset(text.replace(/^\uFEFF/, "")) : parseTolerantJson(text);
  } catch (err) {
    return { ...outcome, error: `not valid ${toml ? "TOML" : "JSON"}: ${(err as Error).message}` };
  }
  if (!isObject(root)) return { ...outcome, error: "top level is not an object" };

  const taken = new Set<string>();
  for (const { map, key, scope } of serverMaps(root)) {
    if (!isObject(map)) {
      outcome.error = `"${key}" is not an object`;
      continue;
    }
    for (const [name, raw] of Object.entries(map)) {
      const label = scope === undefined ? name : `${name} @ ${scope}`;
      if (isObject(raw) && (raw["enabled"] === false || raw["disabled"] === true)) {
        outcome.skipped.push({ name: label, reason: "disabled" });
        continue;
      }
      const entry = isObject(raw) ? normalizeEntry(raw) : null;
      if (entry === null) {
        outcome.skipped.push({ name: label, reason: "no command or url" });
        continue;
      }
      let unique = label;
      for (let n = 2; taken.has(unique); n += 1) unique = `${label} #${n}`;
      taken.add(unique);
      outcome.servers.push({ name: unique, ...entry, source: path, client, raw });
    }
  }
  return outcome;
}

export function parseConfigFile(path: string, client: string, contents: string): ConfigFile {
  const { servers, skipped, error } = parseConfigContents(path, client, contents);
  return { path, client, exists: true, servers, skipped, error };
}
