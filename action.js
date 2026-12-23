// Entry point of the GitHub Action: turns its inputs into a command line.
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const input = (name) => (process.env[`INPUT_${name.toUpperCase()}`] ?? "").trim();
const files = input("files").split("\n").map((line) => line.trim()).filter(Boolean);

const args = [fileURLToPath(new URL("dist/cli.js", import.meta.url)), "--fail-on", input("fail-on") || "high"];
if (input("sarif")) args.push("--sarif", input("sarif"));

const { status } = spawnSync(process.execPath, [...args, "--", ...files], {
  stdio: "inherit",
  env: { ...process.env, FORCE_COLOR: "1" },
});
process.exitCode = status ?? 2;
