import { ALL_RULES } from "../src/rules/index.js";
import type { ParsedServer, RawFinding, RuleContext, Severity } from "../src/types.js";

export function makeServer(overrides: Partial<ParsedServer> = {}): ParsedServer {
  return {
    name: "test-server",
    transport: overrides.url === undefined ? "stdio" : "http",
    source: "/test/config.json",
    client: "test",
    raw: {},
    ...overrides,
  };
}

/** Run one per-server rule and fill in its default severity. */
export function check(ruleId: string, server: ParsedServer, context: Partial<RuleContext> = {}): Array<RawFinding & { severity: Severity }> {
  const rule = ALL_RULES.find((entry) => entry.id === ruleId);
  if (rule?.run === undefined) throw new Error(`${ruleId} has no per-server check`);
  return rule.run(server, { allServers: [], deep: new Map(), ...context }).map((finding) => ({ ...finding, severity: finding.severity ?? rule.severity }));
}

/** `npx -y pkg` → a server with that command line. */
export function launch(line: string, overrides: Partial<ParsedServer> = {}): ParsedServer {
  const [command, ...args] = line.split(" ");
  return makeServer({ command, args, ...overrides });
}
