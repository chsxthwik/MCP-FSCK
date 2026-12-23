import { describe, expect, it } from "vitest";
import { parseConfigContents } from "../src/parse.js";

describe("parseConfigContents", () => {
  it("parses the mcpServers shape", () => {
    const text = JSON.stringify({
      mcpServers: {
        fs: { command: "npx", args: ["-y", "server-fs"], env: { K: "v" } },
        remote: { type: "http", url: "https://example.com/mcp", headers: { Authorization: "Bearer x" } },
        sse: { type: "sse", url: "https://example.com/sse" },
      },
    });
    const { servers, error } = parseConfigContents("/p", "test", text);
    expect(error).toBeUndefined();
    expect(servers).toHaveLength(3);
    expect(servers[0]).toMatchObject({ name: "fs", transport: "stdio", command: "npx" });
    expect(servers[1]).toMatchObject({ name: "remote", transport: "http", url: "https://example.com/mcp" });
    expect(servers[2]).toMatchObject({ name: "sse", transport: "sse" });
  });

  it("parses the VS Code servers shape", () => {
    const text = JSON.stringify({
      servers: { fs: { type: "stdio", command: "node", args: ["server.js"] } },
    });
    const { servers } = parseConfigContents("/p", "vscode", text);
    expect(servers).toHaveLength(1);
    expect(servers[0]).toMatchObject({ name: "fs", transport: "stdio", command: "node" });
  });

  it("tolerates comments and trailing commas (JSONC)", () => {
    const text = `{
      // a comment
      "mcpServers": {
        "fs": { "command": "node", "args": ["a.js"], /* inline */ },
      },
    }`;
    const { servers, error } = parseConfigContents("/p", "test", text);
    expect(error).toBeUndefined();
    expect(servers).toHaveLength(1);
  });

  it("parses Claude Code project servers nested in ~/.claude.json", () => {
    const text = JSON.stringify({
      mcpServers: { hub: { command: "node", args: ["user.js"] } },
      projects: {
        "/work/app": {
          mcpServers: {
            hub: { command: "node", args: ["local.js"] },
            docs: { type: "streamable-http", url: "https://example.com/mcp" },
            off: { command: "node", disabled: true },
          },
        },
      },
    });
    const { servers, skipped, error } = parseConfigContents("/home/me/.claude.json", "claude-code", text);
    expect(error).toBeUndefined();
    expect(servers.map((server) => server.name)).toEqual(["hub", "hub @ app", "docs @ app"]);
    expect(skipped).toEqual([{ name: "off @ app", reason: "disabled" }]);
    expect(servers[1]).toMatchObject({ command: "node", args: ["local.js"] });
    expect(servers[2]).toMatchObject({ transport: "http", url: "https://example.com/mcp" });
  });

  it("reports invalid JSON as an error", () => {
    const { servers, error } = parseConfigContents("/p", "test", "{ not json ]");
    expect(servers).toHaveLength(0);
    expect(error).toContain("not valid JSON");
  });

  it("names entries it cannot check instead of dropping them", () => {
    const text = JSON.stringify({ mcpServers: { broken: { args: ["no command"] }, ok: { command: "node" } } });
    const { servers, skipped } = parseConfigContents("/p", "test", text);
    expect(servers.map((s) => s.name)).toEqual(["ok"]);
    expect(skipped).toEqual([{ name: "broken", reason: "no command or url" }]);
  });

  // Before 0.4.0 each of these parsed to zero servers and got an A.
  it.each([
    ["VS Code settings.json", { mcp: { servers: { a: { command: "npx", args: ["pkg"] } } } }, { command: "npx", args: ["pkg"] }],
    ["opencode local", { mcp: { a: { type: "local", command: ["npx", "pkg"], environment: { K: "v" } } } }, { command: "npx", args: ["pkg"], env: { K: "v" } }],
    ["opencode remote", { mcp: { a: { type: "remote", url: "https://x.example" } } }, { url: "https://x.example", transport: "http" }],
    ["Windsurf serverUrl", { mcpServers: { a: { serverUrl: "https://x.example" } } }, { url: "https://x.example", transport: "http" }],
    ["Gemini httpUrl", { mcpServers: { a: { httpUrl: "https://x.example" } } }, { url: "https://x.example", transport: "http" }],
    ["a plugin without a wrapper", { a: { command: "npx", args: ["pkg"] } }, { command: "npx", args: ["pkg"] }],
  ])("reads %s", (_name, config, expected) => {
    const { servers, error } = parseConfigContents("/p", "test", JSON.stringify(config));
    expect(error).toBeUndefined();
    expect(servers).toHaveLength(1);
    expect(servers[0]).toMatchObject(expected);
  });

  it("reads files saved with a byte order mark", () => {
    const { servers, error } = parseConfigContents("/p", "test", '\uFEFF{"mcpServers":{"a":{"command":"node"}}}');
    expect(error).toBeUndefined();
    expect(servers).toHaveLength(1);
  });

  it("does not mistake other settings for servers", () => {
    expect(parseConfigContents("/p", "test", '{"theme":"dark","mcp":{"enabled":true}}')).toEqual({ servers: [], skipped: [] });
  });

  it("skips enabled:false / disabled:true entries in mcpServers", () => {
    const text = JSON.stringify({
      mcpServers: {
        off: { command: "node", disabled: true },
        off2: { command: "node", enabled: false },
        on: { command: "node" },
      },
    });
    const { servers, skipped } = parseConfigContents("/p", "test", text);
    expect(servers.map((s) => s.name)).toEqual(["on"]);
    expect(skipped).toEqual([
      { name: "off", reason: "disabled" },
      { name: "off2", reason: "disabled" },
    ]);
  });

  it("coerces non-string args and env values instead of dropping the server", () => {
    const text = JSON.stringify({
      mcpServers: { srv: { command: "node", args: ["server.js", 3000], env: { DEBUG: true, PORT: 8080 } } },
    });
    const { servers } = parseConfigContents("/p", "test", text);
    expect(servers).toHaveLength(1);
    expect(servers[0]!.args).toEqual(["server.js", "3000"]);
    expect(servers[0]!.env).toEqual({ DEBUG: "true", PORT: "8080" });
  });

  it("parses Zed context_servers entries", () => {
    const text = JSON.stringify({
      context_servers: {
        fs: { command: { path: "npx", args: ["-y", "server-fs"], env: { A: "1" } } },
        remote: { url: "https://mcp.example.com" },
        off: { enabled: false, command: { path: "gone" } },
      },
    });
    const { servers } = parseConfigContents("/p", "zed", text);
    expect(servers).toHaveLength(2);
    expect(servers[0]).toMatchObject({ name: "fs", command: "npx", args: ["-y", "server-fs"] });
    expect(servers[1]).toMatchObject({ name: "remote", transport: "http" });
  });

  it("parses Codex config.toml mcp_servers tables", () => {
    const text = `
# comment
[mcp_servers.docs]
command = "npx"
args = ["-y", "@org/mcp-docs@1.2.3"]
env = { API_KEY = "abc" }

[mcp_servers.remote]
url = "https://mcp.example.com"
http_headers = { Authorization = "Bearer tok" }
`;
    const { servers, error } = parseConfigContents("/x/config.toml", "codex", text);
    expect(error).toBeUndefined();
    expect(servers).toHaveLength(2);
    expect(servers[0]).toMatchObject({ name: "docs", command: "npx", args: ["-y", "@org/mcp-docs@1.2.3"], env: { API_KEY: "abc" } });
    expect(servers[1]).toMatchObject({ name: "remote", transport: "http", headers: { Authorization: "Bearer tok" } });
  });

  it("parses nested [mcp_servers.name.env] tables", () => {
    const text = `
[mcp_servers.srv]
command = "node"
[mcp_servers.srv.env]
TOKEN = "x"
`;
    const { servers } = parseConfigContents("/x/config.toml", "codex", text);
    expect(servers[0]!.env).toEqual({ TOKEN: "x" });
  });

  it("skips Codex servers with enabled = false", () => {
    const text = `
[mcp_servers.off]
command = "npx"
enabled = false

[mcp_servers.on]
command = "node"
args = ["ok.js"]
`;
    const { servers, skipped } = parseConfigContents("/x/config.toml", "codex", text);
    expect(servers.map((s) => s.name)).toEqual(["on"]);
    expect(skipped).toEqual([{ name: "off", reason: "disabled" }]);
  });

  it("keeps Codex credential references out of headers", () => {
    const text = `
[mcp_servers.remote]
url = "https://mcp.example.com"
bearer_token_env_var = "MCP_TOKEN"
env_http_headers = { X-Tenant = "MCP_TENANT" }
`;
    const { servers } = parseConfigContents("/x/config.toml", "codex", text);
    expect(servers).toHaveLength(1);
    // references resolve at request time (deep mode), never into headers
    expect(servers[0]!.headers).toBeUndefined();
  });

  it("reports invalid TOML as an error", () => {
    const { servers, error } = parseConfigContents("/x/config.toml", "codex", "[unterminated");
    expect(servers).toHaveLength(0);
    expect(error).toContain("TOML");
  });
});
