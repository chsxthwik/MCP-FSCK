/**
 * Parse JSON that may contain comments and trailing commas (VS Code's mcp.json
 * is JSONC). Strings are respected so "//" inside a value is never stripped.
 */
function stripJsonComments(text: string): string {
  let out = "";
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const ch = text[i]!;
    if (inString) {
      out += ch;
      if (ch === "\\") {
        // keep escape sequences verbatim
        if (i + 1 < text.length) {
          out += text[i + 1]!;
          i += 2;
          continue;
        }
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && text[i + 1] === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function stripTrailingCommas(text: string): string {
  // Drop a comma directly followed by } or ], tracking strings so values like "a,}" survive.
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (inString) {
      out += ch;
      if (ch === "\\") {
        if (i + 1 < text.length) {
          out += text[i + 1]!;
          i += 1;
        }
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j]!)) j += 1;
      if (j < text.length && (text[j] === "}" || text[j] === "]")) continue;
    }
    out += ch;
  }
  return out;
}

export function parseTolerantJson(text: string): unknown {
  // PowerShell and some Windows editors save UTF-8 with a byte order mark
  return JSON.parse(stripTrailingCommas(stripJsonComments(text.replace(/^\uFEFF/, ""))));
}

const STAND_IN =
  /your|change[-_ ]?me|placeholder|example|dummy|redacted|replace|insert|paste|sample|fixture|(^|[-_ ])here$|\.\.\.|…|\*{3}|x{4}|^(test|fake|demo|local|dev)[-_]/i;
const STAND_IN_WORD = /^(none|null|n\/?a|true|false|\d|password|mypassword|secret|token|postgres|admin|root)$/i;

/** True for references (`${TOKEN}`, `{{secret}}`, `<token>`) and for values nobody would use as a credential. */
export function looksLikePlaceholder(value: string): boolean {
  // `${TOKEN:-default}` is only as safe as its default
  const text = value
    .trim()
    .replace(/^(?:[a-z]+-)?(?:bearer|basic|token)\s+/i, "")
    .replace(/\$\{[^}:]*:-([^}]*)\}/g, "$1");
  if (text === "") return true;
  if (/\$\{|\{\{|^\$\w+$|%\w+%|<[^>]+>|^\{\w+:[^}]+\}$/.test(text)) return true;
  // the name of an environment variable, such as OPENAI_API_KEY_HERE
  if (/^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$/.test(text) && !/\d{4}/.test(text)) return true;
  return STAND_IN.test(text) || STAND_IN_WORD.test(text);
}

/** Keep a short prefix so the owner can tell which credential it is. */
export function redactSecret(value: string): string {
  if (value.length <= 8) return "…";
  return `${value.slice(0, 4)}…(redacted, ${value.length} chars)`;
}

/** Hostnames that never leave this machine. */
export function isLocalHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "host.docker.internal" ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host === "::" ||
    /^127\.\d+\.\d+\.\d+$/.test(host)
  );
}

/** Private address ranges, mDNS names and bare names such as `gateway`. */
export function isPrivateHostname(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return (
    /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host) ||
    /\.(local|lan|internal|home\.arpa)$/.test(host) ||
    !/[.:]/.test(host)
  );
}

const CREDENTIAL_HEADER = /(authorization|auth|api[-_]?key|apikey|token|secret|password)/i;

export function isCredentialHeaderName(name: string): boolean {
  return CREDENTIAL_HEADER.test(name);
}

/**
 * Drop userinfo and credential-shaped query values. Known token shapes that
 * sit in the path are redacted by the caller.
 */
export function redactUrl(value: string): string {
  try {
    const url = new URL(value);
    if (url.username !== "") url.username = "redacted";
    if (url.password !== "") url.password = "redacted";
    const params = [...url.searchParams.entries()];
    url.search = "";
    for (const [key, param] of params) {
      const sensitive = isCredentialHeaderName(key) && param.length >= 8 && !looksLikePlaceholder(param);
      url.searchParams.append(key, sensitive ? "redacted" : param);
    }
    return url.toString();
  } catch {
    return value;
  }
}
