import { createHash } from "node:crypto";
import { resolve } from "node:path";
import { expandSource, portableSource } from "./baseline.js";
import type { DeepResult, DeepTool, ParsedServer, ToolLock } from "./types.js";

function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical((value as Record<string, unknown>)[key])]));
}

/** Changes when the text or the parameters an agent sees change. Key order does not matter. */
export function toolHash(tool: DeepTool): string {
  const seen = { description: tool.description ?? "", inputSchema: tool.inputSchema ?? null };
  return createHash("sha256").update(JSON.stringify(canonical(seen))).digest("hex");
}

/** One lock per server that answered. Paths are stored the way baseline entries are, so the file can be committed. */
export function locksFrom(results: DeepResult[], cwd = process.cwd()): ToolLock[] {
  return results
    .filter((result) => result.status === "ok")
    .map((result) => ({
      server: result.server,
      source: portableSource(result.source, cwd),
      tools: Object.fromEntries(result.tools.map((tool) => [tool.name, toolHash(tool)])),
    }));
}

export function lockFor(server: ParsedServer, locks: ToolLock[], cwd = process.cwd()): Record<string, string> | undefined {
  const source = resolve(server.source);
  return locks.find((lock) => lock.server === server.name && expandSource(lock.source, cwd) === source)?.tools;
}
