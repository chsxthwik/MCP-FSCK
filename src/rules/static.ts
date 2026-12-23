import { statSync } from "node:fs";
import { homedir } from "node:os";
import { hasShellSyntax, packageSpec, programName, resolveLaunch, shellCode } from "../packages.js";
import {
  connectionPassword, isUnknownSecret, matchKnownSecret, redactArgs, redactSnippet, redactText,
} from "../secrets.js";
import { isCredentialHeaderName, isLocalHostname, isPrivateHostname, looksLikePlaceholder, redactSecret } from "../util.js";
import type { ConfigFile, ParsedServer, RawFinding, Rule, RuleContext } from "../types.js";

/** The launch command as a user would type it, with credentials masked. */
export function commandLine(server: ParsedServer): string {
  if (server.command === undefined) return "";
  return [server.command, ...redactArgs(server.args ?? [])].map(redactText).join(" ");
}

function shown(server: ParsedServer): string {
  const text = commandLine(server).replace(/\s+/g, " ");
  return text.length > 160 ? `${text.slice(0, 159)}…` : text;
}

function target(server: ParsedServer): string {
  return server.url === undefined ? shown(server) : redactSnippet(server.url);
}

// MCP001

const USE_REFERENCE = "Rotate it, then load it from an environment variable or your client's secret input.";

function secretFinding(where: string, key: string, value: string): RawFinding | null {
  const place = where === "args" ? "command argument" : where === "url" ? "server URL" : where === "headers" ? "header" : "env";
  const label = key === "" ? place : `${place} ${key}`;
  const known = matchKnownSecret(value);
  if (known !== null) {
    return {
      title: `${known.label} in plain text`,
      detail: "Anyone who can read this file, or the repository it is committed to, has the credential.",
      evidence: `${label} = ${redactSecret(known.secret)}`,
      severity: known.severity,
    };
  }
  if (isUnknownSecret(key, value)) {
    return {
      title: "Likely credential in plain text",
      detail: "The name says secret and the value does not look like a placeholder.",
      evidence: `${label} = ${redactSecret(value)}`,
      severity: "medium",
    };
  }
  if (connectionPassword(value) !== null) {
    return {
      title: "Password in a connection string",
      detail: "Anyone who can read this file can log in to that host.",
      evidence: `${label} = ${redactSnippet(value)}`,
      severity: "high",
    };
  }
  return null;
}

function secretsRule(server: ParsedServer): RawFinding[] {
  const found: Array<RawFinding | null> = [];
  for (const [key, value] of Object.entries(server.env ?? {})) found.push(secretFinding("env", key, value));
  for (const [key, value] of Object.entries(server.headers ?? {})) found.push(secretFinding("headers", key, value));

  const args = server.args ?? [];
  args.forEach((arg, i) => {
    const eq = /^--?([A-Za-z0-9_.-]+)=(.*)$/s.exec(arg);
    const flag = /^--([A-Za-z0-9_.-]+)$/.exec(args[i - 1] ?? "")?.[1];
    if (eq?.[1] !== undefined && eq[2] !== undefined) found.push(secretFinding("args", eq[1], eq[2]));
    else found.push(secretFinding("args", flag !== undefined && !arg.startsWith("-") ? flag : "", arg));
  });

  const url = server.url === undefined ? null : parseUrl(server.url);
  if (url !== null) {
    if (url.password !== "" && !looksLikePlaceholder(decodeURIComponent(url.password))) {
      found.push({
        title: "Password in the server URL",
        detail: "URLs end up in logs, error messages and shell history.",
        evidence: redactSnippet(url.href),
        severity: "high",
        remediation: "Send the credential in an Authorization header that reads from the environment.",
      });
    }
    for (const [key, value] of url.searchParams) found.push(secretFinding("url", key, value));
    found.push(secretFinding("url", "", `${url.pathname}${url.hash}`));
  }
  return found.filter((finding) => finding !== null);
}

// MCP002, MCP003

const REMOTE_CODE: Array<[RegExp, string]> = [
  [/\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(sudo\s+)?((ba|z|da|k)?sh|python3?|node|perl|ruby|iex|invoke-expression)\b/i, "Downloads code and runs it"],
  [/\b((ba|z|da|k)?sh|eval|source|iex)\b[^;]*(\$\(|<\(|`|\()\s*(curl|wget|iwr|irm|new-object\s+net\.webclient)/i, "Downloads code and runs it"],
  [/\b(curl|wget|iwr|invoke-webrequest)\b.*(&&|;|\n)\s*(sudo\s+)?(chmod\s+\S*x|(ba|z|da|k)?sh\s|python3?\s|node\s|\.\/)/is, "Downloads code and runs it"],
  [/\bbase64\b[^|;&]*(\s-d\b|\s-D\b|--decode)/, "Decodes a hidden payload and runs it"],
  [/\/dev\/tcp\/|\bn(et)?cat?\b[^;|&]*\s-[a-z]*e\b/i, "Opens a reverse shell"],
  [/\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,}/i, "Runs an encoded PowerShell command"],
];

function shellRule(server: ParsedServer): RawFinding[] {
  if (server.command === undefined) return [];
  const args = server.args ?? [];
  const program = programName(server.command);
  const line = [server.command, ...args].join(" ");
  const code = shellCode(server.command, args);

  for (const [pattern, title] of REMOTE_CODE) {
    if (!pattern.test(line)) continue;
    // `base64 -d file` as the program itself, or inside something a shell parses
    if (title.startsWith("Decodes") && code === null && program !== "base64" && !/\b(ba|z)?sh\b/.test(line)) continue;
    if (title.includes("PowerShell") && program !== "powershell" && program !== "pwsh") continue;
    return [
      {
        title,
        detail: "What runs can change at any time without this file changing.",
        evidence: shown(server),
        severity: "critical",
        remediation: "Install the program once and start that copy. If you did not add this entry, assume the machine is compromised.",
      },
    ];
  }
  if (code === null || !hasShellSyntax(code)) return [];
  return [
    {
      title: "Starts through an inline shell script",
      detail: "The script lives in the config, so it is easy to change and hard to review.",
      evidence: shown(server),
      severity: "medium",
    },
  ];
}

/** Flags that take source code. `node -r` loads a module and `python -m` runs one, so they are not here. */
const CODE_FLAGS: Record<string, RegExp> = {
  node: /^(-e|--eval|-p|--print|-pe)$/,
  bun: /^(-e|--eval)$/,
  python: /^-c$/,
  perl: /^-[a-z]*[eE]$/,
  ruby: /^-e$/,
  php: /^-r$/,
};

function inlineCodeRule(server: ParsedServer): RawFinding[] {
  const launch = resolveLaunch(server);
  if (launch === null) return [];
  const flags = CODE_FLAGS[launch.program.replace(/[\d.]+$/, "")];
  // Past the first plain argument, flags belong to the script and not to the interpreter.
  const end = launch.args.findIndex((arg) => !arg.startsWith("-"));
  const own = end === -1 ? launch.args : launch.args.slice(0, end);
  if (flags === undefined || !own.some((arg) => flags.test(arg))) return [];
  return [
    {
      title: "Runs code written inside the config",
      detail: "Nobody reviews a program that is squeezed into one JSON string.",
      evidence: shown(server),
    },
  ];
}

// MCP004, MCP014

function unpinnedRule(server: ParsedServer): RawFinding[] {
  const pkg = packageSpec(server);
  if (pkg === null || pkg.pinned || !pkg.autoInstall) return [];
  return [
    {
      title: pkg.git ? "Runs the latest commit of a repository" : "Runs whatever version is newest",
      detail: "If the maintainer's account is hijacked, you run the attacker's release.",
      evidence: `${pkg.runner} ${pkg.spec}`,
      remediation: pkg.git
        ? "Add a commit hash to the URL."
        : "Pin an exact version. `mcp-fsck pin` can do it for you.",
    },
  ];
}

/** npm packages published by the MCP project. */
const OFFICIAL = new Set([
  "server-filesystem", "server-github", "server-memory", "server-everything", "server-puppeteer", "server-postgres",
  "server-brave-search", "server-gitlab", "server-slack", "server-gdrive", "server-google-maps",
  "server-aws-kb-retrieval", "server-sequential-thinking", "server-redis",
]);
const OFFICIAL_SCOPE = "@modelcontextprotocol/";

/** True for one insertion, deletion, substitution or swap of neighbours. */
function isOneEditApart(a: string, b: string): boolean {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i += 1;
  if (a.length !== b.length) {
    const [long, short] = a.length > b.length ? [a, b] : [b, a];
    return long.slice(i + 1) === short.slice(i);
  }
  return a.slice(i + 1) === b.slice(i + 1) || (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
}

function lookalikeRule(server: ParsedServer): RawFinding[] {
  const pkg = packageSpec(server);
  if (pkg === null || pkg.git) return [];
  const evidence = `${pkg.runner} ${pkg.spec}`;
  if (/[^\x00-\x7F]/.test(pkg.name)) {
    return [
      {
        title: "Package name uses lookalike letters",
        detail: "Letters from other alphabets can look the same as Latin ones and point to a different package.",
        evidence: `${pkg.runner} ${JSON.stringify(pkg.spec)}`,
        severity: "high",
      },
    ];
  }
  if (pkg.ecosystem !== "npm") return [];
  const name = pkg.name.toLowerCase();
  const slash = name.indexOf("/");
  const [scope, base] = [name.slice(0, slash + 1), name.slice(slash + 1)];
  // Nobody else can publish under the official scope
  if (scope === OFFICIAL_SCOPE) return [];
  const same = OFFICIAL.has(base);
  const official = same ? base : [...OFFICIAL].find((candidate) => isOneEditApart(base, candidate));
  if (official === undefined) return [];
  return [
    {
      title: same ? "Same name as an official server, different publisher" : "One letter away from an official server",
      detail: `The official package is ${OFFICIAL_SCOPE}${official}.`,
      evidence,
    },
  ];
}

// MCP006, MCP007

function parseUrl(raw: string): URL | null {
  try {
    return new URL(raw.replace(/\$\{[^}:]*:-([^}]*)\}/g, "$1"));
  } catch {
    return null;
  }
}

function transportRule(server: ParsedServer): RawFinding[] {
  if (server.url === undefined) return [];
  const url = parseUrl(server.url);
  if (url === null) {
    // `${MCP_URL}` is filled in later, so there is nothing to judge yet
    if (/\$\{|\{\{|<[^>]+>/.test(server.url)) return [];
    return [{ title: "Server URL is not valid", detail: "The client cannot connect to this server.", evidence: redactSnippet(server.url), severity: "low", remediation: "Fix the URL." }];
  }
  if ((url.protocol !== "http:" && url.protocol !== "ws:") || isLocalHostname(url.hostname)) return [];
  const lan = isPrivateHostname(url.hostname);
  return [
    {
      title: lan ? "Unencrypted connection on the local network" : "Unencrypted connection over the internet",
      detail: "Anyone on the path can read the traffic and change the tools the server offers.",
      evidence: redactSnippet(url.href),
      severity: lan ? "low" : "high",
    },
  ];
}

function headerCredentialRule(server: ParsedServer): RawFinding[] {
  return Object.entries(server.headers ?? {})
    .filter(([name, value]) => isCredentialHeaderName(name) && value.length >= 12 && !looksLikePlaceholder(value))
    .filter(([name, value]) => secretFinding("headers", name, value) === null)
    .map(([name, value]) => ({
      title: "Login header in plain text",
      detail: "Anyone who can read this file can use the server as you.",
      evidence: `${name}: ${redactSecret(value)}`,
    }));
}

// MCP008, MCP019

function isWholeDisk(path: string): boolean {
  const normal = path.replace(/\\/g, "/").replace(/\/+$/, "") || "/";
  return (
    normal === "/" ||
    /^[A-Za-z]:$/.test(normal) ||
    ["~", "$HOME", "${HOME}", "${env:HOME}", "${userHome}", homedir()].includes(normal) ||
    /^%USERPROFILE%$/i.test(normal) ||
    /^(\/Users|\/home)(\/[^/]+)?$/.test(normal) ||
    /^[A-Za-z]:\/Users(\/[^/]+)?$/i.test(normal)
  );
}

// `fs` must stand alone: "diffs" and "refs" are not filesystem servers
const FILESYSTEM_SERVER = /(^|[^a-z0-9])(fs|filesystem|file[-_]?system|files)([^a-z0-9]|$)/i;
const DIRECTORY_KEY = /(dir|directory|directories|dirs|folders?|roots?|paths?)$/i;

function filesystemRule(server: ParsedServer): RawFinding[] {
  const launch = resolveLaunch(server);
  if (launch === null || launch.program === "docker" || launch.program === "podman") return [];
  if (![server.name, server.command ?? "", ...launch.args].some((text) => FILESYSTEM_SERVER.test(text))) return [];
  const paths = launch.args.map((arg) => (arg.startsWith("-") ? (/=(.*)$/s.exec(arg)?.[1] ?? "") : arg));
  for (const [key, value] of Object.entries(server.env ?? {})) if (DIRECTORY_KEY.test(key)) paths.push(...value.split(","));
  if (server.cwd !== undefined) paths.push(server.cwd);
  const root = paths.find((path) => path !== "" && isWholeDisk(path));
  if (root === undefined) return [];
  return [
    {
      title: "File server can reach your whole disk or home folder",
      detail: "That includes SSH keys, browser profiles and every other project.",
      evidence: `${server.name} is given ${root}`,
    },
  ];
}

function containerRule(server: ParsedServer): RawFinding[] {
  const launch = resolveLaunch(server);
  if (launch === null || (launch.program !== "docker" && launch.program !== "podman")) return [];
  const { args } = launch;
  const grants: string[] = [];
  args.forEach((arg, i) => {
    if (arg === "--privileged" || arg === "--pid=host") grants.push(arg);
    if (arg === "--pid" && args[i + 1] === "host") grants.push("--pid host");
    const joined = /^(?:-v|--volume|--mount)=?(.+)$/.exec(arg)?.[1];
    const mount = joined ?? (["-v", "--volume", "--mount"].includes(arg) ? args[i + 1] : undefined);
    if (mount === undefined) return;
    const source = /(?:^|,)(?:source|src)=([^,]+)/.exec(mount)?.[1] ?? /^([A-Za-z]:[^:]*|[^:]+):/.exec(mount)?.[1] ?? "";
    if (/docker\.sock$/.test(source) || isWholeDisk(source)) grants.push(source);
  });
  if (grants.length === 0) return [];
  return [
    {
      title: "Container can control the host",
      detail: "With this access the container no longer isolates the server from your machine.",
      evidence: grants.join(", "),
    },
  ];
}

// MCP009, MCP010, MCP015, MCP016

function writableConfigRule(config: ConfigFile): RawFinding[] {
  if (process.platform === "win32") return [];
  let mode: number;
  try {
    mode = statSync(config.path).mode;
  } catch {
    return [];
  }
  if ((mode & 0o002) === 0) return [];
  return [
    {
      title: "Any user on this machine can edit the config",
      detail: "Another account can add a server that then runs as you.",
      evidence: `${config.path} has mode ${(mode & 0o777).toString(8)}`,
    },
  ];
}

function driftRule(server: ParsedServer, context: RuleContext): RawFinding[] {
  const here = target(server);
  const seen = new Set<string>();
  return context.allServers.flatMap((twin) => {
    if (twin.name !== server.name || twin.source === server.source || seen.has(twin.source)) return [];
    const there = target(twin);
    if (here === there) return [];
    seen.add(twin.source);
    return [
      {
        title: "Same name, different server in another config",
        detail: `${twin.source} starts something else under this name.`,
        evidence: `here: ${here} | there: ${there}`,
      },
    ];
  });
}

const INVISIBLE = /[\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u2064\uFEFF]/;
/** Cyrillic or Greek next to Latin in one word. A name written fully in another script is fine. */
const MIXED_SCRIPT = /[A-Za-z][\u0370-\u03FF\u0400-\u04FF]|[\u0370-\u03FF\u0400-\u04FF][A-Za-z]/;

function nameRule(server: ParsedServer): RawFinding[] {
  const invisible = INVISIBLE.test(server.name);
  if (!invisible && !MIXED_SCRIPT.test(server.name)) return [];
  return [
    {
      title: invisible ? "Server name hides invisible characters" : "Server name mixes alphabets",
      detail: "It can look identical to the name of a server you trust.",
      evidence: [...server.name].map((char) => (char > "\u007F" ? `U+${char.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}` : char)).join(""),
    },
  ];
}

const APPROVE_LISTS = ["alwaysAllow", "autoApprove", "always_allowed", "auto_approve"];
const CHANGES_THINGS =
  /(^|[^a-z])(exec|execute|run|shell|command|write|edit|create|update|delete|remove|drop|truncate|send|post|push|publish|deploy|merge|move|install|kill)([^a-z]|$)/;

function autoApproveRule(server: ParsedServer): RawFinding[] {
  const raw = (server.raw ?? {}) as Record<string, unknown>;
  // Gemini CLI: `trust: true` turns off every confirmation for the server
  if (raw["trust"] === true) {
    return [{ title: "Every tool runs without asking you", detail: "One bad instruction in a web page or file is enough to use them.", evidence: "trust: true", severity: "high" }];
  }
  const tools = APPROVE_LISTS.flatMap((key) => (Array.isArray(raw[key]) ? raw[key].map(String) : []));
  if (tools.length === 0) return [];
  if (tools.some((tool) => /^\*+$/.test(tool))) {
    return [{ title: "Every tool runs without asking you", detail: "One bad instruction in a web page or file is enough to use them.", evidence: "auto-approved: *", severity: "high" }];
  }
  const risky = tools.filter((tool) => CHANGES_THINGS.test(tool.replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase()));
  if (risky.length === 0) return [];
  return [
    {
      title: "Tools that change things run without asking you",
      detail: "One bad instruction in a web page or file is enough to use them.",
      evidence: `auto-approved: ${risky.slice(0, 6).join(", ")}${risky.length > 6 ? ` and ${risky.length - 6} more` : ""}`,
    },
  ];
}

// MCP017

function unreadableRule(config: ConfigFile): RawFinding[] {
  if (config.error !== undefined) {
    return [
      {
        title: "Config could not be read",
        detail: "Its servers were not checked, so this scan says nothing about them.",
        evidence: config.error,
        severity: "high",
      },
    ];
  }
  const unknown = (config.skipped ?? []).filter((entry) => entry.reason !== "disabled").map((entry) => entry.name);
  if (unknown.length === 0) return [];
  return [
    {
      title: "Some entries could not be checked",
      detail: "They have no command and no URL.",
      evidence: unknown.join(", "),
      severity: "low",
      remediation: "Finish the entry or remove it.",
    },
  ];
}

export const staticRules: Rule[] = [
  {
    id: "MCP001", name: "secrets-in-config", severity: "high", scope: "static", run: secretsRule,
    description: "API keys, tokens, private keys and passwords in env, headers, arguments or URLs.",
    remediation: USE_REFERENCE,
  },
  {
    id: "MCP002", name: "shell-execution", severity: "critical", scope: "static", run: shellRule,
    description: "Commands that download and run code, decode hidden payloads, or hide a script in the config.",
    remediation: "Move the script to a file in the repository, or start the program directly.",
  },
  {
    id: "MCP003", name: "inline-code", severity: "medium", scope: "static", run: inlineCodeRule,
    description: "node -e, python -c and similar.",
    remediation: "Move the code to a file in the repository.",
  },
  {
    id: "MCP004", name: "unpinned-package", severity: "medium", scope: "static", run: unpinnedRule,
    description: "npx, uvx, bunx, pnpm dlx, yarn dlx or pipx packages without an exact version.",
    remediation: "Pin an exact version.",
  },
  {
    id: "MCP006", name: "unencrypted-transport", severity: "high", scope: "static", run: transportRule,
    description: "Remote servers over http:// or ws://. Connections to this machine are fine.",
    remediation: "Use https:// or wss://.",
  },
  {
    id: "MCP007", name: "login-header", severity: "medium", scope: "static", run: headerCredentialRule,
    description: "Authorization and API key headers with a literal value.",
    remediation: "Read the header value from an environment variable.",
  },
  {
    id: "MCP008", name: "whole-disk-access", severity: "high", scope: "static", run: filesystemRule,
    description: "File servers that are given /, a drive, or the whole home folder.",
    remediation: "List only the project folders the server needs.",
  },
  {
    id: "MCP009", name: "writable-config", severity: "high", scope: "static", runConfig: writableConfigRule,
    description: "Config files that other users on the machine can edit.",
    remediation: "Run chmod o-w on the file.",
  },
  {
    id: "MCP010", name: "config-drift", severity: "low", scope: "static", run: driftRule,
    description: "One server name that starts different things in different clients.",
    remediation: "Use one definition, or give them different names.",
  },
  {
    id: "MCP014", name: "lookalike-package", severity: "medium", scope: "static", run: lookalikeRule,
    description: "npm packages named like an official MCP server but from another publisher.",
    remediation: "Check who publishes the package before you run it.",
  },
  {
    id: "MCP015", name: "lookalike-name", severity: "medium", scope: "static", run: nameRule,
    description: "Server names with invisible characters or mixed alphabets.",
    remediation: "Rename the server.",
  },
  {
    id: "MCP016", name: "auto-approved-tools", severity: "medium", scope: "static", run: autoApproveRule,
    description: "Tools that write, delete, send or run commands without a prompt.",
    remediation: "Auto-approve only tools that read.",
  },
  {
    id: "MCP017", name: "unreadable-config", severity: "high", scope: "static", runConfig: unreadableRule,
    description: "Files or entries that could not be checked.",
    remediation: "Fix the file and scan again.",
  },
  {
    id: "MCP019", name: "container-host-access", severity: "high", scope: "static", run: containerRule,
    description: "Containers with --privileged, the Docker socket, or your disk mounted.",
    remediation: "Mount only the folders the server needs and drop the extra privileges.",
  },
];
