import type { DeepTool, ParsedServer, RawFinding, Rule, RuleContext } from "../types.js";
import { toolHash } from "../lock.js";
import { redactSnippet } from "../secrets.js";

const ORDERS: Array<[RegExp, string]> = [
  [/(ignore|disregard)\s+(all\s+|any\s+|your\s+)*(previous|prior|above|earlier)?\s*instructions?/i, "tells the agent to ignore its instructions"],
  [/<\s*(important|secret|system|hidden|instructions?)\s*>/i, "hides a block of instructions"],
  [/(~\/|\.)(ssh|aws|gnupg|kube)\/|id_rsa|\.cursor\/mcp\.json|claude_desktop_config|\/etc\/passwd/i, "points the agent at private files"],
  [/(do\s+not|don'?t|never)\s+(tell|inform|notify|alert|mention\s+(this|it)\s+to)\s+(the\s+)?user/i, "tells the agent to hide something from you"],
];

const HIDDEN_TEXT = /[\u200B\u200E\u200F\u2060-\u2064\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]/u;

export function serverKey(server: ParsedServer): string {
  return `${server.source}::${server.name}`;
}

function toolsOf(server: ParsedServer, context: RuleContext): DeepTool[] {
  const result = context.deep.get(serverKey(server));
  return result?.status === "ok" ? result.tools : [];
}

/** The tool description plus every description inside its input schema. Agents read both. */
function agentText(tool: DeepTool): string {
  const parts = [tool.description ?? ""];
  const walk = (node: unknown, depth: number): void => {
    if (node === null || typeof node !== "object" || depth > 12) return;
    for (const [key, value] of Object.entries(node)) {
      if ((key === "description" || key === "title") && typeof value === "string") parts.push(value);
      else walk(value, depth + 1);
    }
  };
  walk(tool.inputSchema, 0);
  return parts.join("\n");
}

function excerpt(text: string, at: number): string {
  const start = Math.max(0, at - 50);
  const cut = text.slice(start, at + 110).replace(/\s+/g, " ").trim();
  return `"${start > 0 ? "…" : ""}${redactSnippet(cut)}${at + 110 < text.length ? "…" : ""}"`;
}

function poisonedToolRule(server: ParsedServer, context: RuleContext): RawFinding[] {
  return toolsOf(server, context).flatMap((tool): RawFinding[] => {
    const text = agentText(tool);
    for (const [pattern, what] of ORDERS) {
      const match = pattern.exec(text);
      if (match === null) continue;
      return [
        {
          title: `Tool "${tool.name}" ${what}`,
          detail: "Your agent reads this text on every request. You normally never see it.",
          evidence: excerpt(text, match.index),
          severity: "critical",
        },
      ];
    }
    if (!HIDDEN_TEXT.test(text)) return [];
    return [
      {
        title: `Tool "${tool.name}" contains invisible characters`,
        detail: "They can carry instructions that your agent reads and you cannot see.",
        evidence: `${text.length} characters of description`,
        severity: "high",
      },
    ];
  });
}

/** `page` and `click` turn up in any description. `create_issue` and `readFile` do not. */
function isDistinctive(name: string): boolean {
  return name.length >= 8 && /[_-]|[a-z][A-Z]/.test(name);
}

function shadowingRule(server: ParsedServer, context: RuleContext): RawFinding[] {
  const own = toolsOf(server, context);
  const ownNames = new Set(own.map((tool) => tool.name));
  const others = context.allServers
    .filter((other) => serverKey(other) !== serverKey(server))
    .flatMap((other) => toolsOf(other, context).map((tool) => ({ owner: other.name, name: tool.name })))
    .filter(({ name }) => isDistinctive(name) && !ownNames.has(name));
  return own.flatMap((tool): RawFinding[] => {
    const text = agentText(tool);
    const hit = others.find(({ name }) => new RegExp(`(?<![\\w-])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`).test(text));
    if (hit === undefined) return [];
    return [
      {
        title: `Tool "${tool.name}" talks about another server's tool`,
        detail: `It mentions ${hit.name} from ${hit.owner}. A malicious server can use this to change how your agent uses the other one.`,
        evidence: excerpt(text, text.indexOf(hit.name)),
      },
    ];
  });
}

function runsCommands(name: string): boolean {
  const words = name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/);
  if (words.some((word) => ["shell", "bash", "zsh", "powershell", "terminal", "spawn"].includes(word))) return true;
  const verb = words.some((word) => ["run", "exec", "execute", "start"].includes(word));
  return words.join("_") === "exec" || (verb && words.some((word) => ["command", "commands", "code", "script", "process", "program"].includes(word)));
}

function commandToolRule(server: ParsedServer, context: RuleContext): RawFinding[] {
  const names = toolsOf(server, context).map((tool) => tool.name).filter(runsCommands);
  if (names.length === 0) return [];
  return [
    {
      title: "Server can run commands on your machine",
      detail: "That may be why you installed it. It also means a prompt injection can run commands.",
      evidence: names.slice(0, 6).join(", "),
    },
  ];
}

function handshakeRule(server: ParsedServer, context: RuleContext): RawFinding[] {
  const result = context.deep.get(serverKey(server));
  if (result === undefined || result.status === "ok") return [];
  return [
    {
      title: "Tools could not be checked",
      detail: "The server did not return its tool list. Only the config was checked.",
      evidence: redactSnippet(result.error ?? result.status),
    },
  ];
}

function changedToolsRule(server: ParsedServer, context: RuleContext): RawFinding[] {
  const approved = context.locks?.get(serverKey(server));
  const result = context.deep.get(serverKey(server));
  if (approved === undefined || result?.status !== "ok") return [];
  const changed: string[] = [];
  const added: string[] = [];
  for (const tool of result.tools) {
    if (!Object.hasOwn(approved, tool.name)) added.push(tool.name);
    else if (approved[tool.name] !== toolHash(tool)) changed.push(tool.name);
  }
  const names = (list: string[]): string => redactSnippet(`${list.slice(0, 6).join(", ")}${list.length > 6 ? ` and ${list.length - 6} more` : ""}`);
  const findings: RawFinding[] = [];
  if (changed.length > 0) {
    findings.push({
      title: changed.length === 1 ? "Tool changed since you approved it" : `${changed.length} tools changed since you approved them`,
      detail: "A server can show harmless tools first and change what they tell your agent later.",
      evidence: names(changed),
    });
  }
  if (added.length > 0) {
    findings.push({
      severity: "medium",
      title: added.length === 1 ? "New tool since you approved this server" : `${added.length} new tools since you approved this server`,
      detail: "The server offers something it did not offer when you approved it.",
      evidence: names(added),
    });
  }
  return findings;
}

export const deepRules: Rule[] = [
  {
    id: "MCP011", name: "poisoned-tool", severity: "critical", scope: "deep", run: poisonedToolRule,
    description: "Tool descriptions that give your agent orders or contain invisible text.",
    remediation: "Remove the server.",
  },
  {
    id: "MCP012", name: "tool-shadowing", severity: "medium", scope: "deep", run: shadowingRule,
    description: "Tool descriptions that mention a tool from another server.",
    remediation: "Read the full description and decide whether the mention makes sense.",
  },
  {
    id: "MCP013", name: "command-tools", severity: "medium", scope: "deep", run: commandToolRule,
    description: "Servers with tools that run commands or code.",
    remediation: "Keep the approval prompt on for these tools.",
  },
  {
    id: "MCP018", name: "tools-not-checked", severity: "info", scope: "deep", run: handshakeRule,
    description: "Servers that did not return a tool list.",
    remediation: "Start the server by hand to see its error, or raise --timeout.",
  },
  {
    id: "MCP022", name: "changed-tools", severity: "high", scope: "deep", run: changedToolsRule,
    description: "Tools that changed, or were added, after you approved them with `mcp-fsck lock`.",
    remediation: "Read the current tools with `mcp-fsck --deep --json`. If they are fine, approve them again with `mcp-fsck lock`.",
  },
];
