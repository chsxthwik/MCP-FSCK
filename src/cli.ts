import { writeFileSync } from "node:fs";
import { parseArgs, styleText } from "node:util";
import { baselineFrom, DEFAULT_BASELINE_NAME, existingBaseline, loadBaseline, resolveBaselinePath, writeBaseline } from "./baseline.js";
import { DEFAULT_TIMEOUT_MS } from "./deep.js";
import { discoverConfigs, loadExplicitConfigs } from "./discovery.js";
import { locksFrom } from "./lock.js";
import { pinConfig } from "./pin.js";
import { plural, renderJson, renderTerminal } from "./report.js";
import { ALL_RULES } from "./rules/index.js";
import { commandLine } from "./rules/static.js";
import { renderSarif } from "./sarif.js";
import { scan } from "./scan.js";
import { severityAtLeast } from "./score.js";
import { mayContainSecret, matchKnownSecret, redactArgs, redactText } from "./secrets.js";
import { isCredentialHeaderName, looksLikePlaceholder, redactSecret } from "./util.js";
import type { ConfigFile, ScanResult, Severity } from "./types.js";

// Set when the file is bundled, so the one-file download knows its version without package.json
declare const __VERSION__: string;
const version = __VERSION__;

const HELP = `mcp-fsck ${version}
Checks the MCP servers your AI tools are set up to run.

Usage
  mcp-fsck [files...]        check these configs, or every config it can find
  mcp-fsck pin [files...]    show exact versions for unpinned packages
  mcp-fsck lock [files...]   start each server and approve the tools it offers now
  mcp-fsck list [files...]   show configs and servers without checking them
  mcp-fsck rules [id]        explain the rules, or one rule

Options
  --fail-on <severity>       exit 1 at this severity or worse: critical, high (default),
                             medium, low, info, none
  --deep                     start each server and check the tools it offers.
                             This runs the commands in the config
  --online                   look packages up on npm, PyPI and osv.dev: known vulnerabilities,
                             malware, and names that nobody has registered
  --timeout <ms>             how long --deep waits for a server (default ${DEFAULT_TIMEOUT_MS})
  --json                     print JSON
  --sarif <file>             also write SARIF for GitHub code scanning
  --write-baseline [file]    accept the current findings (default ${DEFAULT_BASELINE_NAME})
  --baseline <file>          read accepted findings and approved tools from this file
  --write                    with pin: change the files
  -v, --version
  -h, --help

Exit codes: 0 passed, 1 findings, 2 wrong usage`;

const FAIL_ON = ["critical", "high", "medium", "low", "info", "none"];

class UsageError extends Error {}

function readOptions(argv: string[]) {
  // parseArgs has no optional values, so give --write-baseline its default here
  const args = argv.flatMap((arg, i) => {
    if (arg === "--write-baseline") {
      const next = argv[i + 1];
      return next === undefined || next.startsWith("-") ? [`${arg}=${DEFAULT_BASELINE_NAME}`] : [arg];
    }
    return [arg];
  });
  try {
    return parseArgs({
      args,
      allowPositionals: true,
      options: {
        "fail-on": { type: "string", default: "high" },
        deep: { type: "boolean", default: false },
        online: { type: "boolean", default: false },
        timeout: { type: "string", default: String(DEFAULT_TIMEOUT_MS) },
        json: { type: "boolean", default: false },
        sarif: { type: "string" },
        baseline: { type: "string" },
        "write-baseline": { type: "string" },
        write: { type: "boolean", default: false },
        version: { type: "boolean", short: "v", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    });
  } catch (err) {
    throw new UsageError((err as Error).message.split(". ")[0]);
  }
}

type Options = ReturnType<typeof readOptions>["values"];

function loadConfigs(paths: string[]): ConfigFile[] {
  if (paths.length === 0) return discoverConfigs();
  const configs = loadExplicitConfigs(paths);
  const missing = configs.filter((config) => !config.exists).map((config) => config.path);
  if (missing.length > 0) throw new UsageError(`file not found: ${missing.join(", ")}`);
  return configs;
}

function redactPairs(record: Record<string, string> | undefined, isSecret: (key: string, value: string) => boolean) {
  if (record === undefined) return undefined;
  return Object.fromEntries(
    Object.entries(record).map(([key, value]) => [key, isSecret(key, value) ? redactSecret(matchKnownSecret(value)?.secret ?? value) : redactText(value)]),
  );
}

/** JSON output ends up in CI logs and issues, so credentials are masked and raw entries dropped. */
function sanitize(result: ScanResult): ScanResult {
  return {
    ...result,
    warnings: result.warnings.map(redactText),
    deep: result.deep.map((entry) => ({ ...entry, error: entry.error && redactText(entry.error), warning: entry.warning && redactText(entry.warning) })),
    configs: result.configs.map((config) => ({
      ...config,
      servers: config.servers.map((server) => ({
        ...server,
        command: server.command && redactText(server.command),
        args: server.args && redactArgs(server.args),
        env: redactPairs(server.env, mayContainSecret),
        headers: redactPairs(server.headers, (key, value) => mayContainSecret(key, value) || (isCredentialHeaderName(key) && value.length >= 8 && !looksLikePlaceholder(value))),
        url: server.url && redactText(server.url),
        raw: undefined,
      })),
    })),
  };
}

async function runScan(paths: string[], options: Options, lock = false): Promise<number> {
  const failOn = options["fail-on"];
  if (!FAIL_ON.includes(failOn)) throw new UsageError(`--fail-on takes one of ${FAIL_ON.join(", ")}, not "${failOn}"`);
  const timeoutMs = Number(options.timeout);
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) throw new UsageError("--timeout takes a positive number of milliseconds");

  const baselinePath = resolveBaselinePath(options.baseline);
  let baseline: ReturnType<typeof loadBaseline> = { ignore: [], tools: [] };
  if (baselinePath !== null) {
    try {
      baseline = loadBaseline(baselinePath);
    } catch (err) {
      throw new UsageError(`cannot load baseline ${baselinePath}: ${(err as Error).message}`);
    }
  }

  const result = await scan(
    {
      deep: options.deep || lock,
      online: options.online,
      timeoutMs,
      baseline: baseline.ignore,
      // Approving again starts from what the servers offer now, not from the last approval
      locks: lock ? [] : baseline.tools,
      clientVersion: version,
      ...(baselinePath === null ? {} : { baselinePath }),
    },
    loadConfigs(paths),
  );
  console.log(options.json ? renderJson(sanitize(result), version) : renderTerminal(result));
  if (options.sarif !== undefined) writeFileSync(options.sarif, renderSarif(result, version));

  if (lock) {
    const file = baselinePath ?? DEFAULT_BASELINE_NAME;
    const locks = locksFrom(result.deep);
    const failed = result.deep.length - locks.length;
    if (locks.length === 0) {
      console.error(`  Nothing to approve: ${result.deep.length === 0 ? "no servers found" : "no server returned its tools"}.`);
      return 1;
    }
    writeBaseline(file, { ignore: baseline.ignore, tools: locks });
    const tools = locks.reduce((sum, entry) => sum + Object.keys(entry.tools).length, 0);
    console.error(`  Approved ${plural(tools, "tool")} from ${plural(locks.length, "server")} in ${file}. Scans with --deep now report any change.`);
    if (failed > 0) console.error(`  ${plural(failed, "server")} did not answer and ${failed === 1 ? "was" : "were"} left out.`);
    return 0;
  }
  const target = options["write-baseline"];
  if (target !== undefined) {
    const accepted = [...result.findings, ...(result.suppressed ?? [])];
    writeBaseline(target, { ignore: baselineFrom(accepted), tools: existingBaseline(target).tools });
    console.error(`  Accepted ${plural(accepted.length, "finding")} in ${target}. Later scans report only new ones.`);
    return 0;
  }
  if (!options.json && result.findings.some((finding) => finding.ruleId === "MCP004")) {
    console.log(`  ${styleText("dim", "Pin packages to their current versions:")} mcp-fsck pin\n`);
  }
  if (failOn === "none") return 0;
  const failing = result.findings.filter((finding) => severityAtLeast(finding.severity, failOn as Severity)).length;
  if (failing === 0) return 0;
  console.error(`  Failed: ${plural(failing, "finding")} at ${failOn}${failOn === "critical" ? "" : " or worse"}. Accept known ones with --write-baseline.`);
  return 1;
}

async function runPin(paths: string[], write: boolean): Promise<number> {
  let changes = 0;
  let left = 0;
  for (const config of loadConfigs(paths)) {
    const results = await pinConfig(config, write);
    if (results.length === 0) continue;
    console.log(`\n  ${styleText("bold", config.path)}`);
    for (const { server, from, to, skipped } of results) {
      if (to === undefined) left += 1;
      else changes += 1;
      const outcome = to === undefined ? styleText("yellow", `left alone, ${skipped}`) : styleText("green", to);
      console.log(`    ${server}: ${redactText(from)} -> ${redactText(outcome)}`);
    }
  }
  if (changes + left === 0) console.log("\n  Nothing to pin.\n");
  else if (changes === 0) console.log("\n  Nothing changed.\n");
  else if (write) console.log(`\n  Pinned ${plural(changes, "package")}.\n`);
  else console.log(`\n  Nothing was changed yet. Run it again with --write to pin ${plural(changes, "package")}.\n`);
  return 0;
}

function runList(paths: string[]): number {
  const configs = loadConfigs(paths);
  if (configs.length === 0) console.log("No MCP configs found.");
  for (const config of configs) {
    console.log(`${config.path}${config.client === "explicit" ? "" : `  (${config.client})`}`);
    if (config.error !== undefined) console.log(`  could not be read: ${config.error}`);
    for (const server of config.servers) console.log(`  ${server.name}: ${server.url === undefined ? commandLine(server).slice(0, 300) : redactText(server.url)}`);
    for (const entry of config.skipped ?? []) console.log(`  ${entry.name}: ${entry.reason}`);
    if (config.error === undefined && config.servers.length + (config.skipped ?? []).length === 0) console.log("  no servers");
  }
  return 0;
}

function runRules(id: string | undefined): number {
  if (id === undefined) {
    for (const rule of ALL_RULES) {
      console.log(`${rule.id}  ${rule.severity.padEnd(8)}  ${rule.name.padEnd(22)}  ${rule.description}${rule.scope === "static" ? "" : ` (--${rule.scope})`}`);
    }
    return 0;
  }
  const rule = ALL_RULES.find((entry) => entry.id === id.toUpperCase() || entry.name === id.toLowerCase());
  if (rule === undefined) throw new UsageError(`unknown rule "${id}". List them with: mcp-fsck rules`);
  console.log(`${rule.id} ${rule.name}\n${rule.severity}${rule.scope === "static" ? "" : `, needs --${rule.scope}`}\n\n${rule.description}\nFix: ${rule.remediation}`);
  return 0;
}

async function main(argv: string[]): Promise<number> {
  const { values, positionals } = readOptions(argv);
  if (values.version) {
    console.log(version);
    return 0;
  }
  if (values.help) {
    console.log(HELP);
    return 0;
  }
  const [command, ...rest] = positionals;
  if (command === "pin") return runPin(rest, values.write);
  if (command === "lock") return runScan(rest, values, true);
  if (command === "list") return runList(rest);
  if (command === "rules") return runRules(rest[0]);
  return runScan(command === "scan" ? rest : positionals, values);
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (err: Error) => {
    console.error(`mcp-fsck: ${err.message}${err instanceof UsageError ? "\nSee mcp-fsck --help" : ""}`);
    process.exitCode = 2;
  },
);
