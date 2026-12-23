import { homedir } from "node:os";
import { styleText } from "node:util";
import { redactText } from "./secrets.js";
import type { ConfigFile, Finding, GradeLetter, ScanResult, Severity } from "./types.js";

const WIDTH = 96;
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

function severityLabel(severity: Severity): string {
  const label = severity.toUpperCase().padEnd(8);
  if (severity === "critical") return styleText(["bold", "red", "inverse"], label);
  if (severity === "high") return styleText(["bold", "red"], label);
  if (severity === "medium") return styleText(["bold", "yellow"], label);
  if (severity === "low") return styleText("blue", label);
  return styleText("gray", label);
}

function gradeBadge(grade: GradeLetter): string {
  const color = grade === "A" || grade === "B" ? "bgGreen" : grade === "C" || grade === "D" ? "bgYellow" : "bgRed";
  return styleText(["bold", grade === "F" ? "white" : "black", color], ` ${grade} `);
}

const dim = (text: string): string => styleText("dim", text);
const bold = (text: string): string => styleText("bold", text);

export function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

function shortPath(path: string): string {
  const home = homedir();
  return home.length > 1 && path.startsWith(`${home}/`) ? `~${path.slice(home.length)}` : path;
}

function wrap(text: string, indent: string): string[] {
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(/\s+/)) {
    if (line !== "" && indent.length + line.length + 1 + word.length > WIDTH) {
      lines.push(line);
      line = word;
    } else {
      line = line === "" ? word : `${line} ${word}`;
    }
  }
  return [...lines, line];
}

function countBySeverity(counts: Record<Severity, number>): string {
  return SEVERITIES.filter((severity) => counts[severity] > 0).map((severity) => `${counts[severity]} ${severity}`).join(", ");
}

/** `explained` holds the rules whose reason and fix are already on screen, so they are printed once. */
function findingLines(finding: Finding, explained: Set<string>): string[] {
  const indent = " ".repeat(15);
  const lines = [`      ${severityLabel(finding.severity)} ${bold(finding.title)} ${dim(finding.ruleId)}`];
  if (finding.evidence !== undefined) lines.push(...wrap(finding.evidence, indent).map((line) => indent + styleText("cyan", line)));
  const key = `${finding.title}\n${finding.detail}`;
  if (explained.has(key)) return lines;
  explained.add(key);
  lines.push(...wrap(finding.detail, indent).map((line) => indent + dim(line)));
  lines.push(...wrap(`Fix: ${finding.remediation}`, indent).map((line) => indent + line));
  return lines;
}

function configLines(config: ConfigFile, result: ScanResult, explained: Set<string>): string[] {
  const client = config.client === "explicit" ? "" : `  ${dim(config.client)}`;
  const lines = [`  ${bold(shortPath(config.path))}${client}`, ""];
  const inFile = result.findings.filter((finding) => finding.source === config.path);
  for (const finding of inFile.filter((entry) => entry.server === undefined)) lines.push(...findingLines(finding, explained), "");

  const rows = result.grades
    .filter((row) => row.source === config.path && row.server !== undefined)
    .sort((a, b) => b.score - a.score || a.server!.localeCompare(b.server!));
  for (const row of rows.filter((entry) => entry.findings > 0)) {
    const tools = row.tools === undefined ? "" : `  ${dim(plural(row.tools, "tool"))}`;
    lines.push(`  ${gradeBadge(row.grade)} ${bold(row.server!)}${tools}`);
    for (const finding of inFile.filter((entry) => entry.server === row.server)) lines.push(...findingLines(finding, explained));
    lines.push("");
  }
  const clean = rows.filter((row) => row.findings === 0);
  if (clean.length > 0) {
    const names = clean.map((row) => (row.tools === undefined ? row.server! : `${row.server} (${plural(row.tools, "tool")})`));
    const [first, ...rest] = wrap(names.join(", "), "      ");
    lines.push(`  ${gradeBadge("A")} ${first}`, ...rest.map((line) => `      ${line}`), "");
  }
  const disabled = (config.skipped ?? []).filter((entry) => entry.reason === "disabled").map((entry) => entry.name);
  if (disabled.length > 0) lines.push(`      ${dim(`disabled, not checked: ${disabled.join(", ")}`)}`, "");
  return lines;
}

export function renderTerminal(result: ScanResult): string {
  const { summary } = result;
  const existing = result.configs.filter((config) => config.exists);
  if (existing.length === 0) {
    return "\n  No MCP configs found here or in your home folder.\n  Check a file directly: mcp-fsck path/to/mcp.json\n";
  }

  const total = plural(summary.serversFound, "server");
  const found = countBySeverity(summary.findings);
  const verdict = found !== "" ? `${found} in ${total}` : summary.serversFound === 0 ? "No MCP servers to check" : `${total}, nothing to report`;
  const suppressed = summary.suppressed === 0 ? "" : dim(`  (${summary.suppressed} accepted in ${shortPath(result.baselinePath ?? "the baseline")})`);
  const lines = ["", `  ${summary.grade === null ? "" : `${gradeBadge(summary.grade)} `}${bold(verdict)}${suppressed}`, ""];

  const explained = new Set<string>();
  const score = (config: ConfigFile): number => result.grades.find((row) => row.source === config.path && row.server === undefined)?.score ?? 0;
  const isEmpty = (config: ConfigFile): boolean =>
    config.servers.length === 0 && (config.skipped ?? []).length === 0 && !result.findings.some((finding) => finding.source === config.path);
  for (const config of existing.filter((entry) => !isEmpty(entry)).sort((a, b) => score(b) - score(a) || a.path.localeCompare(b.path))) {
    lines.push(...configLines(config, result, explained));
  }
  const empty = existing.filter(isEmpty).map((config) => shortPath(config.path));
  if (empty.length > 0) lines.push(`  ${dim(`No MCP servers in: ${empty.join(", ")}`)}`, "");

  for (const warning of result.warnings) lines.push(`  ${styleText("yellow", "warning")} ${redactText(warning)}`);
  if (result.warnings.length > 0) lines.push("");
  return lines.join("\n");
}

export function renderJson(result: ScanResult, version: string): string {
  return JSON.stringify({ tool: "mcp-fsck", version, ...result }, null, 2);
}
