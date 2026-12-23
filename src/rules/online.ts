import type { ParsedServer, RawFinding, Rule, RuleContext } from "../types.js";
import { SEVERITY_ORDER } from "../types.js";
import { packageSpec } from "../packages.js";
import { serverKey } from "./deep.js";

function missingRule(server: ParsedServer, context: RuleContext): RawFinding[] {
  const report = context.packages?.get(serverKey(server));
  if (report?.missing === undefined) return [];
  const pkg = packageSpec(server)!;
  const registry = pkg.ecosystem === "npm" ? "npm" : "PyPI";
  if (report.missing === "version") {
    return [{ severity: "low", title: `Version does not exist on ${registry}`, detail: "The server cannot start as written.", evidence: report.checked, remediation: "Use a version that exists." }];
  }
  // Nobody else can publish inside an npm scope that is already owned
  const open = pkg.ecosystem === "pypi" || !pkg.name.startsWith("@");
  return [
    {
      severity: open ? "high" : "medium",
      title: `Package does not exist on ${registry}`,
      detail: open ? "Anyone can publish a package under this name. This entry would then download it and run it." : "The server cannot start as written. If the scope has no owner yet, whoever registers it decides what this entry runs.",
      evidence: report.checked,
    },
  ];
}

function vulnerableRule(server: ParsedServer, context: RuleContext): RawFinding[] {
  const report = context.packages?.get(serverKey(server));
  if (report === undefined || report.advisories.length === 0) return [];
  const sorted = [...report.advisories].sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
  const worst = sorted[0]!;
  const ids = sorted.slice(0, 3).map((advisory) => (advisory.cve === undefined ? advisory.id : `${advisory.id} (${advisory.cve})`));
  const evidence = `${report.checked}: ${ids.join(", ")}${sorted.length > 3 ? ` and ${sorted.length - 3} more` : ""}`;
  const detail = worst.summary === "" ? "See the advisory for details." : worst.summary;
  const advisory = `https://osv.dev/vulnerability/${worst.id}`;
  if (worst.malware) {
    return [{ severity: "critical", title: "Package is reported as malware", detail, evidence, remediation: `Remove this server and treat everything it could reach as compromised. Report: ${advisory}` }];
  }
  return [
    {
      severity: worst.severity,
      title: report.newest ? "The newest release has a known vulnerability" : "This version has a known vulnerability",
      detail,
      evidence,
      remediation: report.newest ? `Read ${advisory} and decide whether to keep this server.` : `Move to a release without the problem, then check again with --online. Advisory: ${advisory}`,
    },
  ];
}

export const onlineRules: Rule[] = [
  {
    id: "MCP020", name: "missing-package", severity: "high", scope: "online", run: missingRule,
    description: "Packages that are not on npm or PyPI. Someone else could publish the name.",
    remediation: "Check the name against the server's own documentation. If it lives in a private registry, name that registry in the entry.",
  },
  {
    id: "MCP021", name: "known-vulnerability", severity: "high", scope: "online", run: vulnerableRule,
    description: "Packages with a published vulnerability or malware report in the OSV database.",
    remediation: "Move to a release without the problem.",
  },
];
