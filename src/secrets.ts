import { isLocalHostname, looksLikePlaceholder, redactSecret, redactUrl } from "./util.js";
import type { Severity } from "./types.js";

/** Credential shapes, matched anywhere in a value. More specific prefixes come first. */
const CREDENTIAL_SHAPES: Array<[RegExp, string, Severity]> = [
  [/-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----/, "private key", "critical"],
  [/(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}/, "AWS access key id", "high"],
  [/(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}/, "Anthropic API key", "high"],
  [/(?<![A-Za-z0-9])sk-or-v1-[A-Za-z0-9_-]{20,}/, "OpenRouter API key", "high"],
  [/(?<![A-Za-z0-9])[sr]k_(?:live|test)_[A-Za-z0-9]{16,}/, "Stripe secret key", "high"],
  [/(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}/, "API key (sk-…)", "high"],
  [/(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/, "GitHub token", "high"],
  [/(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}/, "npm token", "high"],
  [/(?<![A-Za-z0-9])(?:xox[baprs]|xapp)-[A-Za-z0-9-]{10,}/, "Slack token", "high"],
  [/(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20,}/, "GitLab token", "high"],
  [/(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}/, "Google API key", "high"],
  [/(?<![A-Za-z0-9])lin_api_[A-Za-z0-9]{20,}/, "Linear API key", "high"],
  [/(?<![A-Za-z0-9])sbp_[a-f0-9]{32,}/, "Supabase access token", "high"],
  [/(?<![A-Za-z0-9])dop_v1_[a-f0-9]{64}/, "DigitalOcean token", "high"],
  [/(?<![A-Za-z0-9])figd_[A-Za-z0-9_-]{30,}/, "Figma token", "high"],
  [/(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}/, "Hugging Face token", "high"],
  [/(?<![A-Za-z0-9])gsk_[A-Za-z0-9]{40,}/, "Groq API key", "high"],
  [/(?<![A-Za-z0-9])pplx-[A-Za-z0-9]{40,}/, "Perplexity API key", "high"],
  [/(?<![A-Za-z0-9])tvly-[A-Za-z0-9_-]{20,}/, "Tavily API key", "high"],
  [/(?<![A-Za-z0-9])fc-[a-f0-9]{32}/, "Firecrawl API key", "high"],
  [/(?<![A-Za-z0-9])ntn_[A-Za-z0-9]{40,}/, "Notion token", "high"],
  [/(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/, "JWT", "medium"],
];

const SECRET_KEY = /(secret|token|password|passwd|api[-_]?key|access[-_]?key|private[-_]?key|credential|bearer)/i;

/** `PRIVATE_KEY_PATH`, `TOKEN_URL` and similar point at a secret. They do not hold one. */
const POINTER_KEY = /(path|file|url|uri|endpoint|dir|name|region|type|ttl|env|env[-_]?var|_id|-id)$/i;

interface KnownSecret {
  label: string;
  severity: Severity;
  secret: string;
}

/** Find a known credential shape, alone or inside a longer string. */
export function matchKnownSecret(value: string): KnownSecret | null {
  for (const [pattern, label, severity] of CREDENTIAL_SHAPES) {
    const secret = pattern.exec(value)?.[0];
    // AWS publishes AKIAIOSFODNN7EXAMPLE for documentation; other vendors use xxxx.
    if (secret !== undefined && !/EXAMPLE$|x{6,}/i.test(secret)) return { label, severity, secret };
  }
  return null;
}

/** A sensitive key holding something long enough to be real, in no known vendor format. */
export function isUnknownSecret(key: string, value: string): boolean {
  return SECRET_KEY.test(key) && !POINTER_KEY.test(key) && value.length >= 16 && !looksLikePlaceholder(value);
}

/** True when a key/value pair must not be printed. */
export function mayContainSecret(key: string, value: string): boolean {
  return matchKnownSecret(value) !== null || isUnknownSecret(key, value);
}

const CONNECTION_STRING = /^[a-z][a-z0-9+.-]*:\/\/[^\s:/@]*:([^\s@/]+)@([^\s/:?#,]+)/i;

/** `postgres://user:pass@host` with a password that is not a stand-in and a host that is not this machine. */
export function connectionPassword(value: string): string | null {
  const match = CONNECTION_STRING.exec(value);
  if (match?.[1] === undefined || match[2] === undefined) return null;
  if (isLocalHostname(match[2]) || looksLikePlaceholder(match[1]) || /^pass(wd)?$/i.test(match[1])) return null;
  return match[1];
}

/** Mask known tokens and credentials embedded in URLs. Does not truncate. */
export function redactText(text: string): string {
  let out = text.replace(/[a-z][a-z0-9+.-]*:\/\/[^\s'"]+/gi, (match) => redactUrl(match));
  for (const [pattern] of CREDENTIAL_SHAPES) {
    out = out.replace(new RegExp(pattern.source, "g"), (match) => redactSecret(match));
  }
  return out;
}

/** Mask tokens and URL userinfo, then cap the length of a printed snippet. */
export function redactSnippet(text: string): string {
  return redactText(text).slice(0, 300);
}

/** Redact argv, including the value that follows a secret flag (`--token <value>`). */
export function redactArgs(args: string[]): string[] {
  const redactFor = (key: string, value: string): string =>
    isUnknownSecret(key, value) && matchKnownSecret(value) === null ? redactSecret(value) : redactText(value);
  return args.map((arg, i) => {
    const eq = /^--?([A-Za-z0-9_.-]+)=(.*)$/s.exec(arg);
    if (eq?.[1] !== undefined && eq[2] !== undefined) {
      return `${arg.slice(0, arg.length - eq[2].length)}${redactFor(eq[1], eq[2])}`;
    }
    const flag = /^--([A-Za-z0-9_.-]+)$/.exec(args[i - 1] ?? "");
    return flag?.[1] !== undefined && !arg.startsWith("-") ? redactFor(flag[1], arg) : redactText(arg);
  });
}
