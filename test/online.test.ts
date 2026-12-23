import { describe, expect, it } from "vitest";
import { scan } from "../src/scan.js";
import type { ParsedServer } from "../src/types.js";
import { launch } from "./helpers.js";

const GHSA = { id: "GHSA-aaaa-bbbb-cccc", aliases: ["CVE-2025-0001"], summary: "Command injection\u001b[31m in the proxy", database_specific: { severity: "CRITICAL" } };
const DUPLICATE = { id: "PYSEC-2025-9", aliases: ["CVE-2025-0001", "GHSA-aaaa-bbbb-cccc"], summary: "same problem" };
const LOW = { id: "GHSA-low0-low0-low0", summary: "Minor", database_specific: { severity: "LOW" } };
const MALWARE = { id: "MAL-2025-77", summary: "Malicious code in evil-mcp" };

/** A registry where every listed package exists at the given newest version, and OSV knows the listed advisories. */
function network(registry: Record<string, string>, osv: Record<string, unknown[]> = {}) {
  const calls: string[] = [];
  const reply = (status: number, body: unknown = {}) => new Response(JSON.stringify(body), { status });
  const fetcher = async (url: string, init?: RequestInit): Promise<Response> => {
    if (url.includes("osv.dev")) {
      const { package: pkg, version } = JSON.parse(String(init?.body)) as { package: { name: string; ecosystem: string }; version: string };
      calls.push(`osv ${pkg.ecosystem} ${pkg.name}@${version}`);
      return reply(200, { vulns: osv[`${pkg.name}@${version}`] ?? [] });
    }
    calls.push(url);
    const npm = /registry\.npmjs\.org\/(.+)\/([^/]+)$/.exec(url);
    const pypi = /pypi\.org\/pypi\/([^/]+)(?:\/([^/]+))?\/json$/.exec(url);
    // PyPI treats Git_MCP and git-mcp as one name
    const name = npm ? decodeURIComponent(npm[1]!) : decodeURIComponent(pypi![1]!).toLowerCase().replace(/[-_.]+/g, "-");
    const asked = (npm ?? pypi)![2];
    const newest = registry[name];
    if (newest === undefined) return reply(404);
    const version = asked === undefined || asked === "latest" ? newest : decodeURIComponent(asked);
    if (version !== newest && version !== "1.0.0") return reply(404);
    return reply(200, npm ? { version } : { info: { version } });
  };
  return { fetcher, calls };
}

async function online(servers: ParsedServer[], net: ReturnType<typeof network>) {
  const named = servers.map((server, i) => ({ ...server, name: `s${i}` }));
  const result = await scan({ deep: false, timeoutMs: 1_000, online: true, fetcher: net.fetcher }, [{ path: "/test/config.json", client: "test", exists: true, servers: named }]);
  return { ...result, online: result.findings.filter((finding) => finding.ruleId === "MCP020" || finding.ruleId === "MCP021") };
}

describe("--online", () => {
  it("reports a vulnerable pinned version once, with the rated severity", async () => {
    const net = network({ proxy: "2.0.0" }, { "proxy@1.0.0": [DUPLICATE, GHSA, LOW] });
    const { online: found } = await online([launch("npx -y proxy@1.0.0")], net);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ ruleId: "MCP021", severity: "critical", title: "This version has a known vulnerability" });
    expect(found[0]!.evidence).toBe("proxy@1.0.0: GHSA-aaaa-bbbb-cccc (CVE-2025-0001), GHSA-low0-low0-low0");
    expect(found[0]!.detail).not.toContain("\u001b");
  });

  it("checks the version that would run today when nothing is pinned", async () => {
    const net = network({ proxy: "2.0.0", "git-mcp": "3.1.0" }, { "proxy@2.0.0": [LOW], "git-mcp@3.1.0": [] });
    const { online: found } = await online([launch("npx -y proxy"), launch("npx proxy@latest"), launch("uvx Git_MCP")], net);
    expect(found.map((finding) => [finding.server, finding.severity, finding.title])).toEqual([
      ["s0", "low", "The newest release has a known vulnerability"],
      ["s1", "low", "The newest release has a known vulnerability"],
    ]);
    expect(net.calls).toContain("osv PyPI git-mcp@3.1.0");
  });

  it("calls malware critical", async () => {
    const { online: found } = await online([launch("npx -y evil-mcp")], network({ "evil-mcp": "1.0.0" }, { "evil-mcp@1.0.0": [MALWARE] }));
    expect(found[0]).toMatchObject({ severity: "critical", title: "Package is reported as malware" });
  });

  it("reports names that nobody has registered", async () => {
    const { online: found } = await online(
      [launch("npx -y no-such-server"), launch("npx -y @owned/no-such-server"), launch("uvx no-such-server"), launch("npx -y proxy@9.9.9")],
      network({ proxy: "2.0.0" }),
    );
    expect(found.map((finding) => [finding.ruleId, finding.severity, finding.title])).toEqual([
      ["MCP020", "high", "Package does not exist on npm"],
      ["MCP020", "high", "Package does not exist on PyPI"],
      ["MCP020", "medium", "Package does not exist on npm"],
      ["MCP020", "low", "Version does not exist on npm"],
    ]);
  });

  it("looks a package up once and sends nothing for sources it cannot judge", async () => {
    const net = network({ proxy: "2.0.0" });
    const servers = [
      "npx -y proxy", "npx -y proxy", "node server.js", "npx -y ./local", "npx -y github:owner/repo", "npx -y proxy@^1.0.0",
      "npx -y --registry https://npm.corp.example internal-mcp", "npx -y ${PACKAGE}", "uvx --from git+https://github.com/o/r r", "docker run mcp/fetch",
    ].map((line) => launch(line));
    const { online: found } = await online(servers, net);
    expect(found).toHaveLength(0);
    expect(net.calls).toEqual(["https://registry.npmjs.org/proxy/latest", "osv npm proxy@2.0.0"]);
  });

  it("says so when a lookup fails, and reports nothing", async () => {
    const result = await online([launch("npx -y proxy")], { calls: [], fetcher: async () => new Response("", { status: 503 }) });
    expect(result.online).toHaveLength(0);
    expect(result.warnings).toEqual(["could not look up proxy: registry.npmjs.org answered 503"]);
  });

  it("stays offline without the flag", async () => {
    const net = network({ proxy: "2.0.0" });
    await scan({ deep: false, timeoutMs: 1_000, fetcher: net.fetcher }, [{ path: "/c.json", client: "test", exists: true, servers: [launch("npx -y proxy")] }]);
    expect(net.calls).toHaveLength(0);
  });
});
