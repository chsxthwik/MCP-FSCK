import { describe, expect, it } from "vitest";
import { renderTerminal } from "../src/report.js";
import type { ScanResult } from "../src/types.js";

function stripAnsi(text: string): string {
  return text.replace(/\u001B\[[0-9;]*[a-zA-Z]/g, "");
}

function result(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    scannedAt: "2026-01-01T00:00:00.000Z",
    deepUsed: false,
    onlineUsed: false,
    configs: [
      {
        path: "/work/mcp.json",
        client: "explicit",
        exists: true,
        servers: [
          { name: "local", transport: "stdio", command: "node", args: ["srv.js"], source: "/work/mcp.json", client: "explicit", raw: {} },
        ],
        skipped: [{ name: "old", reason: "disabled" }],
      },
    ],
    deep: [],
    findings: [],
    suppressed: [],
    warnings: [],
    grades: [
      { source: "/work/mcp.json", grade: "A", score: 0, findings: 0 },
      { source: "/work/mcp.json", server: "local", grade: "A", score: 0, findings: 0, tools: 2 },
    ],
    summary: {
      configsScanned: 1,
      serversFound: 1,
      findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      suppressed: 0,
      grade: "A",
      score: 0,
      disabled: 1,
    },
    ...overrides,
  };
}

describe("renderTerminal", () => {
  it("names clean, disabled and deep-checked servers", () => {
    const text = stripAnsi(renderTerminal({ ...result(), deepUsed: true }));
    expect(text).toContain("A  1 server, nothing to report");
    expect(text).toContain("local (2 tools)");
    expect(text).toContain("disabled, not checked: old");
  });

  it("explains a problem once, however many servers have it", () => {
    const names = ["a", "b", "c"];
    const base = result();
    const text = stripAnsi(
      renderTerminal({
        ...base,
        findings: names.map((server) => ({
          ruleId: "MCP004", ruleName: "unpinned-package", severity: "medium", title: "Runs whatever version is newest",
          detail: "why", remediation: "how", evidence: `npx ${server}`, source: "/work/mcp.json", server,
        })),
        grades: names.map((server) => ({ source: "/work/mcp.json", server, grade: "B", score: 10, findings: 1 })),
      }),
    );
    for (const name of names) expect(text).toContain(`npx ${name}`);
    expect(text.split("Fix: how")).toHaveLength(2);
  });

  it("does not grade a scan that found nothing to check", () => {
    const base = result();
    const text = stripAnsi(renderTerminal({ ...base, configs: [{ ...base.configs[0]!, servers: [], skipped: [] }], grades: [], summary: { ...base.summary, serversFound: 0, grade: null } }));
    expect(text).toContain("No MCP servers to check");
  });
});
