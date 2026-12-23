import { applyBaseline } from "./baseline.js";
import { enumerateTools, mapPool } from "./deep.js";
import { lockFor } from "./lock.js";
import { checkPackages, type PackageReport } from "./online.js";
import { serverKey } from "./rules/deep.js";
import { ALL_RULES } from "./rules/index.js";
import { scoreOf, worstOf, type Score } from "./score.js";
import {
  SEVERITY_ORDER, type ConfigFile, type DeepResult, type Finding, type GradedTarget, type RawFinding, type Rule,
  type RuleContext, type ScanOptions, type ScanResult, type ScanSummary, type Severity,
} from "./types.js";

export async function scan(options: ScanOptions, configs: ConfigFile[]): Promise<ScanResult> {
  const allServers = configs.flatMap((c) => c.servers);

  const deep = new Map<string, DeepResult>();
  if (options.deep) {
    const version = options.clientVersion ?? "0.0.0";
    const results = await mapPool(allServers, 4, (server) => enumerateTools(server, options.timeoutMs, version));
    for (let i = 0; i < allServers.length; i += 1) {
      deep.set(serverKey(allServers[i]!), results[i]!);
    }
  }

  const packages: Map<string, PackageReport> = options.online ? await checkPackages(allServers, serverKey, options.fetcher) : new Map();
  const locks = new Map<string, Record<string, string>>();
  for (const server of allServers) {
    const approved = lockFor(server, options.locks ?? []);
    if (approved !== undefined) locks.set(serverKey(server), approved);
  }

  const context: RuleContext = { allServers, deep, packages, locks };
  const findings: Finding[] = [];
  const warnings: string[] = [];
  for (const report of new Set(packages.values())) {
    if (report.error !== undefined) warnings.push(`could not look up ${report.checked}: ${report.error}`);
  }
  for (const probed of deep.values()) {
    if (probed.warning !== undefined) warnings.push(`${probed.server}: ${probed.warning}`);
  }

  const run = (rule: Rule, where: string, base: { source: string; server?: string }, call: () => RawFinding[]): void => {
    try {
      for (const raw of call()) {
        findings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: raw.severity ?? rule.severity,
          title: raw.title,
          detail: raw.detail,
          evidence: raw.evidence,
          remediation: raw.remediation ?? rule.remediation,
          ...(rule.scope === "deep" ? { deep: true } : {}),
          ...base,
        });
      }
    } catch (err) {
      warnings.push(`${rule.id} failed on ${where}: ${err instanceof Error ? err.message : String(err)}`);
    }
  };
  for (const config of configs) {
    if (!config.exists) continue;
    for (const rule of ALL_RULES) {
      if (rule.runConfig !== undefined) run(rule, config.path, { source: config.path }, () => rule.runConfig!(config));
      if (rule.run === undefined) continue;
      for (const server of config.servers) {
        run(rule, `${server.name} (${config.path})`, { source: config.path, server: server.name }, () => rule.run!(server, context));
      }
    }
  }

  findings.sort((a, b) => {
    const bySeverity = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (bySeverity !== 0) return bySeverity;
    const bySource = a.source.localeCompare(b.source);
    if (bySource !== 0) return bySource;
    const byServer = (a.server ?? "").localeCompare(b.server ?? "");
    if (byServer !== 0) return byServer;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const { kept, suppressed } = applyBaseline(findings, options.baseline ?? []);

  const grades: GradedTarget[] = [];
  const fileScores: Score[] = [];
  for (const config of configs) {
    if (!config.exists) continue;
    const inFile = kept.filter((finding) => finding.source === config.path);
    const servers = config.servers.map((server): GradedTarget => {
      const own = inFile.filter((finding) => finding.server === server.name);
      const probed = deep.get(serverKey(server));
      return {
        source: config.path,
        server: server.name,
        ...scoreOf(own),
        findings: own.length,
        ...(probed?.status === "ok" ? { tools: probed.tools.length } : {}),
      };
    });
    const file = worstOf([scoreOf(inFile.filter((finding) => finding.server === undefined)), ...servers]);
    grades.push({ source: config.path, grade: file.grade, score: file.score, findings: inFile.length }, ...servers);
    if (config.servers.length > 0 || inFile.length > 0) fileScores.push(file);
  }

  const overall = worstOf(fileScores);
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of kept) counts[finding.severity] += 1;
  const summary: ScanSummary = {
    configsScanned: configs.filter((config) => config.exists).length,
    serversFound: allServers.length,
    findings: counts,
    suppressed: suppressed.length,
    grade: fileScores.length === 0 ? null : overall.grade,
    score: overall.score,
    disabled: configs.flatMap((config) => config.skipped ?? []).filter((entry) => entry.reason === "disabled").length,
  };

  return {
    scannedAt: new Date().toISOString(),
    deepUsed: options.deep,
    onlineUsed: options.online === true,
    configs,
    deep: [...deep.values()],
    findings: kept,
    suppressed,
    warnings,
    ...(options.baselinePath !== undefined ? { baselinePath: options.baselinePath } : {}),
    grades,
    summary,
  };
}
