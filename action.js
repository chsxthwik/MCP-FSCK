// Entry point of the GitHub Action: runs the check, marks the lines in the pull request and writes the job summary.
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const input = (name) => (process.env[`INPUT_${name.toUpperCase()}`] ?? "").trim();
const files = input("files").split("\n").map((line) => line.trim()).filter(Boolean);
const sarif = input("sarif") || join(mkdtempSync(join(process.env.RUNNER_TEMP ?? tmpdir(), "mcp-fsck-")), "results.sarif");

const args = [fileURLToPath(new URL("dist/cli.js", import.meta.url)), "--fail-on", input("fail-on") || "high", "--sarif", sarif];
if (input("online") === "true") args.push("--online");
const run = spawnSync(process.execPath, [...args, "--", ...files], {
  encoding: "utf8",
  maxBuffer: 64 * 1024 * 1024,
  env: { ...process.env, FORCE_COLOR: "1" },
});
const report = `${run.stdout ?? ""}${run.stderr ?? ""}`;

// The report quotes text from the configs under review. Switch workflow commands off while it prints,
// so that a line starting with "::" in a pull request cannot give orders to the runner.
const pause = randomUUID();
console.log(`::stop-commands::${pause}\n${report}\n::${pause}::`);

const data = (text) => text.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const property = (text) => data(text).replace(/:/g, "%3A").replace(/,/g, "%2C");
const LEVEL = { error: "error", warning: "warning", note: "notice" };
try {
  for (const result of JSON.parse(readFileSync(sarif, "utf8")).runs[0].results) {
    if (result.suppressions !== undefined) continue;
    const place = result.locations[0].physicalLocation;
    const file = relative(process.env.GITHUB_WORKSPACE ?? process.cwd(), fileURLToPath(place.artifactLocation.uri));
    const where = file.startsWith("..") ? "" : `file=${property(file)},line=${place.region?.startLine ?? 1},`;
    console.log(`::${LEVEL[result.level] ?? "warning"} ${where}title=${property(`mcp-fsck ${result.ruleId}`)}::${data(result.message.text)}`);
  }
} catch {
  // no report was written: the exit code below says why
}

if (process.env.GITHUB_STEP_SUMMARY) {
  const plain = report.replace(/\u001B\[[0-9;]*[a-zA-Z]/g, "").trim().slice(0, 60_000);
  // A fence longer than any run of backticks in the report cannot be closed from inside it
  const fence = "`".repeat(Math.max(3, ...(plain.match(/`+/g) ?? []).map((ticks) => ticks.length + 1)));
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### mcp-fsck\n\n${fence}text\n${plain}\n${fence}\n`);
}
process.exitCode = run.status ?? 2;
