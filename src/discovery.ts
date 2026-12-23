import { existsSync, realpathSync, readFileSync, readdirSync, statSync } from "node:fs";
import { homedir, platform } from "node:os";
import { dirname, join, resolve } from "node:path";
import { parseConfigFile } from "./parse.js";
import { parseTolerantJson } from "./util.js";
import type { ConfigFile } from "./types.js";

interface Candidate {
  client: string;
  paths: string[];
}

function claudeDesktopPath(): string {
  const p = platform();
  if (p === "darwin") {
    return join(homedir(), "Library", "Application Support", "Claude", "claude_desktop_config.json");
  }
  if (p === "win32") {
    const appData = process.env.APPDATA ?? join(homedir(), "AppData", "Roaming");
    return join(appData, "Claude", "claude_desktop_config.json");
  }
  return join(homedir(), ".config", "Claude", "claude_desktop_config.json");
}

function editorConfigDir(editor: string): string {
  const p = platform();
  if (p === "darwin") {
    return join(homedir(), "Library", "Application Support", editor, "User");
  }
  if (p === "win32") {
    const appData = process.env.APPDATA ?? join(homedir(), "AppData", "Roaming");
    return join(appData, editor, "User");
  }
  return join(homedir(), ".config", editor, "User");
}

/** `mcp.json` in a VS Code-style user dir, plus each profile's copy. */
export function mcpJsonUnderUserDir(userDir: string): string[] {
  const out = [join(userDir, "mcp.json")];
  try {
    for (const entry of readdirSync(join(userDir, "profiles"), { withFileTypes: true })) {
      if (entry.isDirectory()) out.push(join(userDir, "profiles", entry.name, "mcp.json"));
    }
  } catch {
    // the editor has no profiles directory
  }
  return out;
}

function vscodeUserPaths(): string[] {
  const variants = ["Code", "Code - OSS", "Code - Insiders", "Cursor", "VSCodium"];
  return variants.flatMap((variant) => mcpJsonUnderUserDir(editorConfigDir(variant)));
}

function claudeCodePaths(): string[] {
  const paths = [join(homedir(), ".claude.json")];
  const override = process.env.CLAUDE_CONFIG_DIR;
  if (override !== undefined && override.trim() !== "") paths.push(join(override, ".claude.json"));
  return paths;
}

/** Cline / Roo Code / Kilo Code store MCP settings in the editor's globalStorage. */
function vscodeForkExtensionMcpPaths(): Array<{ client: string; path: string }> {
  const editors = ["Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium"];
  const extensions: Array<[string, string, string]> = [
    ["cline", "saoudrizwan.claude-dev", "cline_mcp_settings.json"],
    ["cline", "cline.cline", "cline_mcp_settings.json"],
    ["roo-code", "rooveterinaryinc.roo-cline", "mcp_settings.json"],
    ["kilo-code", "kilocode.Kilo-Code", "mcp_settings.json"],
  ];
  const out: Array<{ client: string; path: string }> = [];
  for (const editor of editors) {
    for (const [client, extId, file] of extensions) {
      out.push({ client, path: join(editorConfigDir(editor), "globalStorage", extId, "settings", file) });
    }
  }
  return out;
}

function zedSettingsPaths(): string[] {
  const p = platform();
  if (p === "win32") {
    const appData = process.env.APPDATA ?? join(homedir(), "AppData", "Roaming");
    return [join(appData, "Zed", "settings.json")];
  }
  const xdg = process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config");
  const paths = [join(xdg, "zed", "settings.json")];
  if (p === "darwin") {
    paths.push(join(homedir(), "Library", "Application Support", "Zed", "settings.json"));
  }
  return paths;
}

/** Nearest directory containing a `.git` file or directory, or null when `start` is not in a work tree. */
function findGitRoot(start: string): string | null {
  let current = resolve(start);
  while (true) {
    if (existsSync(join(current, ".git"))) return current;
    const parent = dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

/**
 * Project directories that belong to the same work tree as `start`:
 * the start directory, then each parent, stopping at the git root.
 * Outside a work tree this is just `start`, so a scan does not wander into unrelated parents.
 */
export function projectSearchDirs(start: string): string[] {
  const resolved = resolve(start);
  const root = findGitRoot(resolved);
  if (root === null) return [resolved];
  const dirs: string[] = [];
  let current = resolved;
  while (true) {
    dirs.push(current);
    if (current === root) break;
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return dirs;
}

function childDirs(dir: string): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true }).filter((entry) => entry.isDirectory()).map((entry) => join(dir, entry.name));
  } catch {
    return [];
  }
}

function jsonFilesIn(dir: string): string[] {
  try {
    return readdirSync(dir).filter((name) => name.endsWith(".json")).sort().map((name) => join(dir, name));
  } catch {
    return [];
  }
}

/** Every `installPath` in Claude Code's installed_plugins.json, whatever version of the format it is. */
function installPaths(node: unknown, depth = 0): string[] {
  if (node === null || typeof node !== "object" || depth > 6) return [];
  return Object.entries(node).flatMap(([key, value]) => (key === "installPath" && typeof value === "string" ? [value] : installPaths(value, depth + 1)));
}

/** MCP servers that installed Claude Code plugins bring with them. */
function claudePluginPaths(): string[] {
  const roots = [process.env.CLAUDE_CODE_PLUGIN_CACHE_DIR, process.env.CLAUDE_CONFIG_DIR && join(process.env.CLAUDE_CONFIG_DIR, "plugins"), join(homedir(), ".claude", "plugins")];
  const down = (dirs: string[], levels: number): string[] => (levels === 0 ? dirs : down(dirs.flatMap(childDirs), levels - 1));
  const plugins = roots.flatMap((root) => {
    if (!root) return [];
    let installed: string[];
    try {
      installed = installPaths(parseTolerantJson(readFileSync(join(root, "installed_plugins.json"), "utf8")));
    } catch {
      // No list of what is installed: look at every cached copy, cache/<marketplace>/<plugin>/<version>
      installed = down([join(root, "cache")], 3);
    }
    return [...installed, ...down([join(root, "synced")], 2)];
  });
  return plugins.flatMap((dir) => [join(dir, ".mcp.json"), join(dir, ".claude-plugin", "plugin.json")]);
}

/** A plugin manifest counts only when it lists servers itself. A path to another file is found on its own. */
function manifestListsServers(path: string): boolean {
  try {
    const manifest = parseTolerantJson(readFileSync(path, "utf8")) as { mcpServers?: unknown } | null;
    return typeof manifest?.mcpServers === "object" && manifest.mcpServers !== null;
  } catch {
    return false;
  }
}

/** Configs that live inside a project. */
function projectCandidates(dir: string): Candidate[] {
  return [
    { client: "claude-code-project", paths: [join(dir, ".mcp.json")] },
    { client: "cursor-project", paths: [join(dir, ".cursor", "mcp.json")] },
    { client: "vscode-project", paths: [join(dir, ".vscode", "mcp.json")] },
    { client: "gemini-cli", paths: [join(dir, ".gemini", "settings.json")] },
    { client: "codex", paths: [join(dir, ".codex", "config.toml")] },
    { client: "opencode-project", paths: [join(dir, "opencode.json"), join(dir, "opencode.jsonc")] },
    { client: "junie-project", paths: [join(dir, ".junie", "mcp", "mcp.json")] },
    { client: "amazon-q-project", paths: [join(dir, ".amazonq", "mcp.json")] },
    { client: "zed-project", paths: [join(dir, ".zed", "settings.json")] },
    { client: "kiro-project", paths: [join(dir, ".kiro", "settings", "mcp.json")] },
    { client: "antigravity-project", paths: [join(dir, ".agents", "mcp_config.json")] },
    { client: "qwen-code", paths: [join(dir, ".qwen", "settings.json")] },
    { client: "amp-project", paths: [join(dir, ".amp", "settings.json"), join(dir, ".amp", "settings.jsonc")] },
    { client: "crush-project", paths: [join(dir, ".crush.json"), join(dir, "crush.json")] },
    { client: "factory-project", paths: [join(dir, ".factory", "mcp.json")] },
    { client: "continue-project", paths: jsonFilesIn(join(dir, ".continue", "mcpServers")) },
    { client: "augment-project", paths: [join(dir, ".augment", "settings.json"), join(dir, ".augment", "settings.local.json")] },
    { client: "trae-project", paths: [join(dir, ".trae", "mcp.json")] },
    { client: "visual-studio-project", paths: [join(dir, ".vs", "mcp.json")] },
  ];
}

/** Configs that belong to the current user. */
function userCandidates(): Candidate[] {
  const home = homedir();
  const xdg = process.env.XDG_CONFIG_HOME ?? join(home, ".config");
  const opencode = join(xdg, "opencode");
  return [
    { client: "claude-desktop", paths: [claudeDesktopPath()] },
    { client: "claude-code", paths: claudeCodePaths() },
    { client: "cursor", paths: [join(home, ".cursor", "mcp.json")] },
    { client: "vscode-user", paths: vscodeUserPaths() },
    { client: "copilot-cli", paths: [join(home, ".copilot", "mcp-config.json")] },
    { client: "windsurf", paths: [join(home, ".codeium", "windsurf", "mcp_config.json")] },
    { client: "gemini-cli", paths: [join(home, ".gemini", "settings.json")] },
    { client: "codex", paths: [join(home, ".codex", "config.toml")] },
    { client: "opencode", paths: [join(opencode, "opencode.json"), join(opencode, "opencode.jsonc")] },
    { client: "junie", paths: [join(home, ".junie", "mcp", "mcp.json")] },
    { client: "amazon-q", paths: [join(home, ".aws", "amazonq", "mcp.json")] },
    { client: "lm-studio", paths: [join(home, ".lmstudio", "mcp.json")] },
    { client: "zed", paths: zedSettingsPaths() },
    { client: "kiro", paths: [join(home, ".kiro", "settings", "mcp.json")] },
    { client: "antigravity", paths: [join(home, ".gemini", "config", "mcp_config.json")] },
    { client: "qwen-code", paths: [join(process.env.QWEN_HOME ?? join(home, ".qwen"), "settings.json")] },
    { client: "amp", paths: [join(home, ".config", "amp", "settings.json"), join(home, ".config", "amp", "settings.jsonc")] },
    { client: "crush", paths: [join(xdg, "crush", "crush.json")] },
    { client: "factory", paths: [join(home, ".factory", "mcp.json")] },
    { client: "continue", paths: jsonFilesIn(join(home, ".continue", "mcpServers")) },
    { client: "augment", paths: [join(home, ".augment", "settings.json")] },
    { client: "visual-studio", paths: [join(home, ".mcp.json")] },
    { client: "claude-code-plugin", paths: claudePluginPaths() },
    ...vscodeForkExtensionMcpPaths().map(({ client, path }) => ({ client, paths: [path] })),
  ];
}

/** Every known config location for this user and platform, plus the project at `cwd`. */
export function candidateConfigFiles(cwd: string): Candidate[] {
  return [...projectCandidates(cwd), ...userCandidates()];
}

function readConfig(path: string, client: string): ConfigFile {
  const failed = (error: string): ConfigFile => ({ path, client, exists: true, servers: [], error });
  try {
    if (!statSync(path).isFile()) return failed("not a regular file");
    return parseConfigFile(path, client, readFileSync(path, "utf8"));
  } catch (err) {
    return failed(`unreadable: ${(err as Error).message}`);
  }
}

/** Locate and parse every known MCP config that exists on disk. */
export function discoverConfigs(cwd: string = process.cwd()): ConfigFile[] {
  const configs: ConfigFile[] = [];
  const seen = new Set<string>();
  const consider = (client: string, path: string): void => {
    if (!existsSync(path)) return;
    if (client === "claude-code-plugin" && path.endsWith("plugin.json") && !manifestListsServers(path)) return;
    let key: string;
    try {
      key = realpathSync(path);
    } catch {
      key = resolve(path);
    }
    if (seen.has(key)) return;
    seen.add(key);
    configs.push(readConfig(path, client));
  };

  const dirs = projectSearchDirs(cwd);
  for (const candidate of candidateConfigFiles(dirs[0] ?? resolve(cwd))) {
    for (const path of candidate.paths) consider(candidate.client, path);
  }
  // A scan started in a package subdirectory still sees the repo's project configs.
  for (const dir of dirs.slice(1)) {
    for (const candidate of projectCandidates(dir)) {
      for (const path of candidate.paths) consider(candidate.client, path);
    }
  }
  return configs;
}

/** Parse config files explicitly passed by the user on the command line. */
export function loadExplicitConfigs(paths: string[]): ConfigFile[] {
  return paths.map((path) => {
    if (!existsSync(path)) {
      return { path, client: "explicit", exists: false, servers: [] };
    }
    return readConfig(path, "explicit");
  });
}
