import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadExplicitConfigs } from "../src/discovery.js";
import { pinConfig } from "../src/pin.js";

function file(name: string, text: string): string {
  const path = join(mkdtempSync(join(tmpdir(), "mcp-fsck-pin-")), name);
  writeFileSync(path, text);
  return path;
}

const pin = (path: string, write = true) => pinConfig(loadExplicitConfigs([path])[0]!, write, async () => "1.2.3");

describe("pin", () => {
  it("changes only the package argument and keeps comments and layout", async () => {
    const before = `{
  // "npx", "pkg" in a comment
  "mcpServers": {
    "pkg": { "command": "npx", "args": ["-y", "pkg"], "env": { "NAME": "pkg" } },
    "two":   { "command": "cmd", "args": ["/c", "npx", "-y", "@s/two@latest", "pkg"] },
  },
}
`;
    const path = file("mcp.json", before);
    const results = await pin(path);
    expect(results.map((result) => result.to)).toEqual(["pkg@1.2.3", "@s/two@1.2.3"]);
    expect(readFileSync(path, "utf8")).toBe(before.replace('["-y", "pkg"]', '["-y", "pkg@1.2.3"]').replace("@s/two@latest", "@s/two@1.2.3"));
  });

  it("writes nothing without --write", async () => {
    const before = '{"mcpServers":{"a":{"command":"npx","args":["-y","pkg"]}}}';
    const path = file("mcp.json", before);
    expect((await pin(path, false))[0]!.to).toBe("pkg@1.2.3");
    expect(readFileSync(path, "utf8")).toBe(before);
  });

  it("uses the right syntax for uvx, and edits TOML", async () => {
    const path = file("config.toml", `[mcp_servers.a]\ncommand = "uvx"\nargs = ["git-mcp"]\n\n[mcp_servers.b]\ncommand = "uvx"\nargs = ["--from", 'tool[cli]', "tool"]\n`);
    expect((await pin(path)).map((result) => result.to)).toEqual(["git-mcp@1.2.3", "tool[cli]==1.2.3"]);
    expect(readFileSync(path, "utf8")).toContain(`args = ["--from", 'tool[cli]==1.2.3', "tool"]`);
  });

  it("explains what it leaves alone", async () => {
    const path = file(
      "mcp.json",
      JSON.stringify({
        mcpServers: {
          git: { command: "uvx", args: ["--from", "git+https://github.com/o/r", "r"] },
          range: { command: "npx", args: ["-y", "pkg@^1.0.0"] },
          private: { command: "npx", args: ["-y", "--registry", "https://npm.corp.example", "pkg"] },
          quoted: { command: "bash", args: ["-c", "npx -y pkg"] },
          done: { command: "npx", args: ["-y", "pkg@1.0.0"] },
        },
      }),
    );
    const before = readFileSync(path, "utf8");
    const results = await pin(path);
    expect(results.map((result) => result.server)).toEqual(["git", "range", "private", "quoted"]);
    for (const result of results) expect(result.skipped).toBeTruthy();
    expect(readFileSync(path, "utf8")).toBe(before);
  });

  it("does not send a scoped package to npmjs.org when .npmrc points elsewhere", async () => {
    const path = file("mcp.json", '{"mcpServers":{"a":{"command":"npx","args":["-y","@corp/mcp"]}}}');
    writeFileSync(join(path, "..", ".npmrc"), "@corp:registry=https://npm.corp.example/\n");
    expect((await pin(path))[0]!.skipped).toContain("private registry");
  });

  it("reports a failed lookup", async () => {
    const path = file("mcp.json", '{"mcpServers":{"a":{"command":"npx","args":["-y","pkg"]}}}');
    const results = await pinConfig(loadExplicitConfigs([path])[0]!, true, async () => {
      throw new Error("not found on npm");
    });
    expect(results).toEqual([{ server: "a", from: "pkg", skipped: "not found on npm" }]);
  });
});
