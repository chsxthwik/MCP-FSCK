#!/usr/bin/env node

// src/cli.ts
import { writeFileSync as writeFileSync3 } from "fs";
import { parseArgs, styleText as styleText2 } from "util";

// src/baseline.ts
import { existsSync, readFileSync, writeFileSync } from "fs";
import { homedir } from "os";
import { isAbsolute, relative, resolve, sep } from "path";

// src/util.ts
function stripJsonComments(text) {
  let out = "";
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (ch === "\\") {
        if (i + 1 < text.length) {
          out += text[i + 1];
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
function stripTrailingCommas(text) {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (ch === "\\") {
        if (i + 1 < text.length) {
          out += text[i + 1];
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
      while (j < text.length && /\s/.test(text[j])) j += 1;
      if (j < text.length && (text[j] === "}" || text[j] === "]")) continue;
    }
    out += ch;
  }
  return out;
}
function parseTolerantJson(text) {
  return JSON.parse(stripTrailingCommas(stripJsonComments(text.replace(/^\uFEFF/, ""))));
}
var STAND_IN = /your|change[-_ ]?me|placeholder|example|dummy|redacted|replace|insert|paste|sample|fixture|(^|[-_ ])here$|\.\.\.|…|\*{3}|x{4}|^(test|fake|demo|local|dev)[-_]/i;
var STAND_IN_WORD = /^(none|null|n\/?a|true|false|\d|password|mypassword|secret|token|postgres|admin|root)$/i;
function looksLikePlaceholder(value) {
  const text = value.trim().replace(/^(?:[a-z]+-)?(?:bearer|basic|token)\s+/i, "").replace(/\$\{[^}:]*:-([^}]*)\}/g, "$1");
  if (text === "") return true;
  if (/\$\{|\{\{|^\$\w+$|%\w+%|<[^>]+>|^\{\w+:[^}]+\}$/.test(text)) return true;
  if (/^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$/.test(text) && !/\d{4}/.test(text)) return true;
  return STAND_IN.test(text) || STAND_IN_WORD.test(text);
}
function redactSecret(value) {
  if (value.length <= 8) return "\u2026";
  return `${value.slice(0, 4)}\u2026(redacted, ${value.length} chars)`;
}
function isLocalHostname(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return host === "localhost" || host.endsWith(".localhost") || host === "host.docker.internal" || host === "0.0.0.0" || host === "::1" || host === "::" || /^127\.\d+\.\d+\.\d+$/.test(host);
}
function isPrivateHostname(hostname) {
  const host = hostname.toLowerCase();
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host) || /\.(local|lan|internal|home\.arpa)$/.test(host) || !/[.:]/.test(host);
}
var CREDENTIAL_HEADER = /(authorization|auth|api[-_]?key|apikey|token|secret|password)/i;
function isCredentialHeaderName(name) {
  return CREDENTIAL_HEADER.test(name);
}
function redactUrl(value) {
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

// src/baseline.ts
var DEFAULT_BASELINE_NAME = ".mcp-fsck.json";
function loadBaseline(path) {
  const text = readFileSync(path, "utf8");
  let parsed;
  try {
    parsed = parseTolerantJson(text);
  } catch (err) {
    throw new Error(`not valid JSON: ${err.message}`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error('baseline must be an object with an "ignore" array');
  }
  const tools = readLocks(parsed["tools"]);
  const ignore = parsed["ignore"];
  if (ignore === void 0) return { ignore: [], tools };
  if (!Array.isArray(ignore)) {
    throw new Error('"ignore" must be an array');
  }
  const entries = [];
  for (const item of ignore) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) {
      throw new Error("each ignore entry must be an object");
    }
    const e = item;
    for (const key of ["rule", "server", "source"]) {
      if (e[key] !== void 0 && typeof e[key] !== "string") {
        throw new Error(`ignore entry field "${key}" must be a string`);
      }
    }
    entries.push({
      rule: e["rule"],
      server: e["server"],
      source: e["source"]
    });
  }
  return { ignore: entries, tools };
}
function readLocks(value) {
  if (value === void 0) return [];
  const isText = (entry) => typeof entry === "string";
  const valid = Array.isArray(value) && value.every((lock) => lock !== null && typeof lock === "object" && isText(lock.server) && isText(lock.source) && lock.tools !== null && typeof lock.tools === "object" && Object.values(lock.tools).every(isText));
  if (!valid) throw new Error('"tools" must be a list written by mcp-fsck lock');
  return value;
}
function existingBaseline(path) {
  try {
    return loadBaseline(path);
  } catch {
    return { ignore: [], tools: [] };
  }
}
function resolveBaselinePath(explicit) {
  if (explicit !== void 0) return resolve(explicit);
  const def = resolve(DEFAULT_BASELINE_NAME);
  return existsSync(def) ? def : null;
}
function withinDir(path, dir) {
  const base = resolve(dir);
  const abs = resolve(path);
  return abs === base || abs.startsWith(base + sep);
}
function portableSource(source, cwd = process.cwd()) {
  const abs = resolve(source);
  const base = resolve(cwd);
  if (withinDir(abs, base) && abs !== base) {
    return relative(base, abs).replace(/\\/g, "/");
  }
  const home = resolve(homedir());
  if (home.length > 1 && withinDir(abs, home)) {
    return `~${abs.slice(home.length)}`.replace(/\\/g, "/");
  }
  return abs;
}
function expandSource(source, cwd) {
  if (source === "~") return resolve(homedir());
  if (source.startsWith("~/") || source.startsWith("~\\")) return resolve(homedir(), source.slice(2));
  if (isAbsolute(source)) return resolve(source);
  return resolve(cwd, source);
}
function sourceMatches(entrySource, findingSource, cwd) {
  if (findingSource.includes(entrySource)) return true;
  return resolve(findingSource) === expandSource(entrySource, cwd);
}
function matchIgnore(entry, finding, cwd) {
  let fields = 0;
  if (entry.rule !== void 0) {
    if (entry.rule !== finding.ruleId) return false;
    fields += 1;
  }
  if (entry.server !== void 0) {
    if (entry.server !== "*" && entry.server !== finding.server) return false;
    fields += 1;
  }
  if (entry.source !== void 0) {
    if (!sourceMatches(entry.source, finding.source, cwd)) return false;
    fields += 1;
  }
  return fields > 0;
}
function applyBaseline(findings, ignore, cwd = process.cwd()) {
  if (ignore.length === 0) return { kept: findings, suppressed: [] };
  const kept = [];
  const suppressed = [];
  for (const finding of findings) {
    if (ignore.some((entry) => matchIgnore(entry, finding, cwd))) {
      suppressed.push(finding);
    } else {
      kept.push(finding);
    }
  }
  return { kept, suppressed };
}
function baselineFrom(findings, cwd = process.cwd()) {
  const seen = /* @__PURE__ */ new Set();
  const ignore = [];
  for (const f of findings) {
    const entry = {
      rule: f.ruleId,
      ...f.server !== void 0 ? { server: f.server } : {},
      source: portableSource(f.source, cwd)
    };
    const key = JSON.stringify(entry);
    if (seen.has(key)) continue;
    seen.add(key);
    ignore.push(entry);
  }
  return ignore;
}
function writeBaseline(path, baseline) {
  const { ignore, tools } = baseline;
  writeFileSync(path, `${JSON.stringify(tools.length === 0 ? { ignore } : { ignore, tools }, null, 2)}
`);
}

// src/deep.ts
import { spawn } from "child_process";
import { tmpdir } from "os";
var PROTOCOL_VERSION = "2024-11-05";
var MAX_BYTES = 2e6;
var DEFAULT_TIMEOUT_MS = 3e4;
var PASSED_ENV = /^(PATH|PATHEXT|HOME|LANG|TMPDIR|TEMP|TMP|SYSTEMROOT|COMSPEC|USERPROFILE|APPDATA|LOCALAPPDATA|PROGRAMFILES|(HTTPS?|NO|ALL)_PROXY|NODE_EXTRA_CA_CERTS|SSL_CERT_(FILE|DIR)|(NPM_CONFIG|UV)_((HTTPS?_)?PROXY|NOPROXY|REGISTRY|USERCONFIG|CACHE(_DIR)?|CAFILE|(DEFAULT_)?INDEX(_URL)?))$/i;
function minimalEnv(extra) {
  const base = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== void 0 && PASSED_ENV.test(key)) base[key] = value;
  }
  return { ...base, ...extra };
}
function tryParseMessage(text) {
  const trimmed = text.trim();
  if (trimmed.length === 0 || !trimmed.startsWith("{")) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}
function sameId(id, expected) {
  return id === expected || id === String(expected);
}
function errorText(error) {
  if (error !== null && typeof error === "object" && "message" in error) {
    return String(error.message ?? "unknown error");
  }
  return "unknown error";
}
function extractTools(result) {
  if (result === null || typeof result !== "object") return [];
  const tools = result["tools"];
  if (!Array.isArray(tools)) return [];
  const out = [];
  for (const entry of tools) {
    if (entry === null || typeof entry !== "object") continue;
    const obj = entry;
    if (typeof obj["name"] !== "string") continue;
    out.push({
      name: obj["name"],
      description: typeof obj["description"] === "string" ? obj["description"] : void 0,
      inputSchema: obj["inputSchema"]
    });
  }
  return out;
}
function takeStdioMessages(buffer) {
  const messages = [];
  let buf = buffer;
  while (buf.length > 0) {
    if (buf.length > MAX_BYTES) {
      return { buffer: buf, messages, error: "server output exceeded 2MB" };
    }
    const prefix = buf.subarray(0, Math.min(buf.length, 64)).toString("utf8");
    if (/^\s*Content-Length:/i.test(prefix)) {
      const crlf = buf.indexOf("\r\n\r\n");
      const lf = buf.indexOf("\n\n");
      let headerEnd = -1;
      let sep2 = 4;
      if (crlf !== -1 && (lf === -1 || crlf <= lf)) {
        headerEnd = crlf;
        sep2 = 4;
      } else if (lf !== -1) {
        headerEnd = lf;
        sep2 = 2;
      }
      if (headerEnd === -1) break;
      const header = buf.subarray(0, headerEnd).toString("utf8");
      const match = /Content-Length:\s*(\d+)/i.exec(header);
      if (match === null) return { buffer: buf, messages, error: "stdio frame is missing Content-Length" };
      const len = Number(match[1]);
      if (!Number.isFinite(len) || len < 0 || len > MAX_BYTES) {
        return { buffer: buf, messages, error: "stdio Content-Length is not usable" };
      }
      const start = headerEnd + sep2;
      if (buf.length < start + len) break;
      const body = buf.subarray(start, start + len).toString("utf8");
      buf = Buffer.from(buf.subarray(start + len));
      const message2 = tryParseMessage(body);
      if (message2) messages.push(message2);
      continue;
    }
    const nl = buf.indexOf(10);
    if (nl === -1) break;
    const line = buf.subarray(0, nl).toString("utf8").replace(/\r$/, "");
    buf = Buffer.from(buf.subarray(nl + 1));
    if (line.trim() === "") continue;
    const message = tryParseMessage(line);
    if (message) messages.push(message);
  }
  if (buf.length > MAX_BYTES) return { buffer: buf, messages, error: "server output exceeded 2MB" };
  return { buffer: buf, messages };
}
function killChild(child) {
  const pid = child.pid;
  try {
    child.stdin?.destroy();
  } catch {
  }
  if (pid === void 0) return;
  if (process.platform !== "win32") {
    try {
      process.kill(-pid, "SIGKILL");
      return;
    } catch {
    }
  }
  try {
    child.kill("SIGKILL");
  } catch {
  }
}
function initializeParams(clientVersion) {
  return {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: "mcp-fsck", version: clientVersion }
  };
}
function enumerateStdio(server, timeoutMs, clientVersion) {
  return new Promise((resolve4) => {
    const base = { server: server.name, source: server.source, status: "ok", tools: [] };
    if (server.command === void 0 || server.command.trim() === "") {
      resolve4({ ...base, status: "error", error: "no command defined" });
      return;
    }
    let settled = false;
    let child;
    const finish = (status, error, tools = []) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (child !== void 0) killChild(child);
      resolve4({ ...base, status, error, tools });
    };
    const timer = setTimeout(
      () => finish("timeout", `no answer within ${timeoutMs / 1e3}s (raise it with --timeout)`),
      timeoutMs
    );
    try {
      child = spawn(server.command, server.args ?? [], {
        env: minimalEnv(server.env),
        cwd: server.cwd ?? tmpdir(),
        stdio: ["pipe", "pipe", "pipe"],
        detached: process.platform !== "win32",
        windowsHide: true
      });
    } catch (err) {
      finish("error", err.message);
      return;
    }
    const send = (message) => {
      if (settled) return;
      try {
        child?.stdin?.write(`${JSON.stringify(message)}
`);
      } catch {
      }
    };
    let pending = Buffer.alloc(0);
    let sawInitialize = false;
    const onMessage = (message) => {
      if (sameId(message.id, 1)) {
        if (message.error !== void 0) {
          finish("error", `initialize rejected: ${errorText(message.error)}`);
          return;
        }
        if (sawInitialize) return;
        sawInitialize = true;
        send({ jsonrpc: "2.0", method: "notifications/initialized" });
        send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
        return;
      }
      if (sameId(message.id, 2)) {
        if (message.error !== void 0) {
          finish("error", `tools/list rejected: ${errorText(message.error)}`);
          return;
        }
        finish("ok", void 0, extractTools(message.result));
      }
    };
    child.stdout?.on("data", (chunk) => {
      if (settled) return;
      pending = Buffer.concat([pending, chunk]);
      const taken = takeStdioMessages(pending);
      pending = taken.buffer;
      if (taken.error !== void 0) {
        finish("error", taken.error);
        return;
      }
      for (const message of taken.messages) onMessage(message);
    });
    child.stderr?.on("data", () => {
    });
    child.on("error", (err) => finish("error", err.message));
    child.on("close", () => {
      if (!settled) finish("error", "server exited before tools/list completed");
    });
    child.on("spawn", () => {
      send({ jsonrpc: "2.0", id: 1, method: "initialize", params: initializeParams(clientVersion) });
    });
  });
}
function resolvedHeaders(server) {
  const headers = { ...server.headers ?? {} };
  const raw = server.raw;
  if (raw === null || typeof raw !== "object") return headers;
  const r = raw;
  const envHeaders = r["env_http_headers"];
  if (envHeaders !== null && typeof envHeaders === "object") {
    for (const [name, envVar] of Object.entries(envHeaders)) {
      if (typeof envVar !== "string") continue;
      const value = process.env[envVar];
      if (value !== void 0 && value !== "") headers[name] = value;
    }
  }
  const bearerVar = r["bearer_token_env_var"];
  if (typeof bearerVar === "string" && headers["Authorization"] === void 0) {
    const token = process.env[bearerVar];
    if (token !== void 0 && token !== "") headers["Authorization"] = `Bearer ${token}`;
  }
  return headers;
}
function prepareDeepRequest(server) {
  const headers = { ...resolvedHeaders(server) };
  const rawUrl = server.url ?? "";
  let url = rawUrl;
  let withheld = false;
  try {
    const parsed = new URL(rawUrl);
    const plain = parsed.protocol === "http:" || parsed.protocol === "ws:";
    const remote = !isLocalHostname(parsed.hostname);
    if (plain && remote) {
      if (parsed.username !== "" || parsed.password !== "") {
        parsed.username = "";
        parsed.password = "";
        url = parsed.toString();
        withheld = true;
      }
      for (const name of Object.keys(headers)) {
        if (isCredentialHeaderName(name)) {
          delete headers[name];
          withheld = true;
        }
      }
    }
  } catch {
  }
  return { url, headers, withheld };
}
function isWebSocket(server) {
  const url = server.url ?? "";
  if (url.startsWith("ws:") || url.startsWith("wss:")) return true;
  const raw = server.raw;
  if (raw === null || typeof raw !== "object") return false;
  const type = raw["type"];
  return type === "ws" || type === "websocket";
}
var WITHHELD_NOTE = "credentials were not sent to a non-local plain HTTP server";
function collectMessages(text) {
  const out = [];
  const whole = tryParseMessage(text);
  if (whole) out.push(whole);
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    const payload = trimmed.startsWith("data:") ? trimmed.slice(5).trim() : trimmed;
    const message = tryParseMessage(payload);
    if (message) out.push(message);
  }
  return out;
}
function findMessage(text, id) {
  return collectMessages(text).find((message) => sameId(message.id, id)) ?? null;
}
async function readRpcMessage(response, id, signal) {
  const body = response.body;
  if (body === null) {
    const found = findMessage(await response.text(), id);
    if (found) return found;
    throw new Error("response did not include the JSON-RPC result");
  }
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  try {
    while (!signal.aborted) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      if (buf.length > MAX_BYTES) throw new Error("response exceeded 2MB");
      const found = findMessage(buf, id);
      if (found) return found;
    }
  } finally {
    await reader.cancel().catch(() => void 0);
  }
  const fallback = collectMessages(buf).find((message) => sameId(message.id, id));
  if (fallback) return fallback;
  if (buf.trim() === "") throw new Error("empty MCP response");
  throw new Error("response did not include the JSON-RPC result");
}
function pullSseEvents(buffer) {
  const events = [];
  let rest = buffer;
  while (rest.length > 0) {
    const match = /\r?\n\r?\n/.exec(rest);
    if (match === null || match.index === void 0) break;
    const raw = rest.slice(0, match.index);
    rest = rest.slice(match.index + match[0].length);
    let event = "message";
    const data = [];
    for (const line of raw.split(/\r?\n/)) {
      if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
    }
    if (data.length > 0) events.push({ event, data: data.join("\n") });
  }
  return { events, rest };
}
async function enumerateHttp(server, timeoutMs, clientVersion) {
  const base = { server: server.name, source: server.source, status: "ok", tools: [] };
  if (server.url === void 0) return { ...base, status: "error", error: "no url defined" };
  if (isWebSocket(server)) {
    return { ...base, status: "error", error: "websocket MCP servers are not enumerated; static checks still ran" };
  }
  const prepared = prepareDeepRequest(server);
  const warning = prepared.withheld ? WITHHELD_NOTE : void 0;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let sessionId;
  const rpc = async (id, method, params) => {
    const headers = {
      ...prepared.headers,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "MCP-Protocol-Version": PROTOCOL_VERSION
    };
    if (sessionId !== void 0) headers["Mcp-Session-Id"] = sessionId;
    const body = { jsonrpc: "2.0", method, params };
    if (id !== void 0) body["id"] = id;
    const response = await fetch(prepared.url, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal: controller.signal
    });
    const sid = response.headers.get("mcp-session-id");
    if (sid !== null && sid !== "") sessionId = sid;
    if (!response.ok && response.status !== 202) {
      throw new Error(`HTTP ${response.status} from ${prepared.url}`);
    }
    if (id === void 0) {
      await response.body?.cancel().catch(() => void 0);
      return { jsonrpc: "2.0" };
    }
    return readRpcMessage(response, id, controller.signal);
  };
  try {
    const init = await rpc(1, "initialize", initializeParams(clientVersion));
    if (init.error !== void 0) {
      return { ...base, status: "error", error: `initialize rejected: ${errorText(init.error)}`, warning };
    }
    await rpc(void 0, "notifications/initialized", {});
    const list = await rpc(2, "tools/list", {});
    if (list.error !== void 0) {
      return { ...base, status: "error", error: `tools/list rejected: ${errorText(list.error)}`, warning };
    }
    return { ...base, status: "ok", tools: extractTools(list.result), warning };
  } catch (err) {
    const aborted = controller.signal.aborted;
    const message = err instanceof Error ? err.message : String(err);
    return {
      ...base,
      status: aborted ? "timeout" : "error",
      error: aborted ? `no answer within ${timeoutMs / 1e3}s (raise it with --timeout)` : message,
      warning
    };
  } finally {
    clearTimeout(timer);
  }
}
async function enumerateSse(server, timeoutMs, clientVersion) {
  const base = { server: server.name, source: server.source, status: "ok", tools: [] };
  if (server.url === void 0) return { ...base, status: "error", error: "no url defined" };
  const prepared = prepareDeepRequest(server);
  const warning = prepared.withheld ? WITHHELD_NOTE : void 0;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const messages = [];
  let endpoint;
  const waiters = [];
  const wake = () => {
    const pending = waiters.splice(0, waiters.length);
    for (const fn of pending) fn();
  };
  const waitFor = (ready) => new Promise((resolve4, reject) => {
    if (ready()) {
      resolve4();
      return;
    }
    const onWake = () => {
      if (controller.signal.aborted) {
        cleanup();
        reject(new DOMException("aborted", "AbortError"));
        return;
      }
      if (!ready()) {
        waiters.push(onWake);
        return;
      }
      cleanup();
      resolve4();
    };
    const onAbort = () => onWake();
    const cleanup = () => {
      controller.signal.removeEventListener("abort", onAbort);
      const index = waiters.indexOf(onWake);
      if (index !== -1) waiters.splice(index, 1);
    };
    controller.signal.addEventListener("abort", onAbort);
    waiters.push(onWake);
  });
  try {
    const response = await fetch(prepared.url, {
      method: "GET",
      headers: {
        ...prepared.headers,
        accept: "text/event-stream",
        "MCP-Protocol-Version": PROTOCOL_VERSION
      },
      signal: controller.signal
    });
    if (!response.ok || response.body === null) {
      throw new Error(`HTTP ${response.status} from ${prepared.url}`);
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    const pump = (async () => {
      try {
        while (!controller.signal.aborted) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          if (buf.length > MAX_BYTES) throw new Error("response exceeded 2MB");
          const pulled = pullSseEvents(buf);
          buf = pulled.rest;
          for (const event of pulled.events) {
            if (event.event === "endpoint" && endpoint === void 0) {
              endpoint = new URL(event.data.trim(), prepared.url).toString();
            }
            const message = tryParseMessage(event.data);
            if (message) messages.push(message);
          }
          wake();
        }
      } catch {
      } finally {
        wake();
      }
    })();
    void pump;
    await waitFor(() => endpoint !== void 0);
    const postUrl = endpoint ?? prepared.url;
    const post = async (id, method, params) => {
      const body = { jsonrpc: "2.0", method, params };
      if (id !== void 0) body["id"] = id;
      const res = await fetch(postUrl, {
        method: "POST",
        headers: {
          ...prepared.headers,
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          "MCP-Protocol-Version": PROTOCOL_VERSION
        },
        body: JSON.stringify(body),
        signal: controller.signal
      });
      if (!res.ok && res.status !== 202) throw new Error(`HTTP ${res.status} from ${postUrl}`);
      const text = await res.text();
      if (id === void 0) return void 0;
      const inline = text.trim() === "" ? null : findMessage(text, id);
      if (inline && sameId(inline.id, id)) return inline;
      await waitFor(() => messages.some((message) => sameId(message.id, id)));
      return messages.find((message) => sameId(message.id, id));
    };
    const init = await post(1, "initialize", initializeParams(clientVersion));
    if (init === void 0) throw new Error("SSE stream closed before initialize completed");
    if (init.error !== void 0) {
      return { ...base, status: "error", error: `initialize rejected: ${errorText(init.error)}`, warning };
    }
    await post(void 0, "notifications/initialized", {});
    const list = await post(2, "tools/list", {});
    if (list === void 0) throw new Error("SSE stream closed before tools/list completed");
    if (list.error !== void 0) {
      return { ...base, status: "error", error: `tools/list rejected: ${errorText(list.error)}`, warning };
    }
    await reader.cancel().catch(() => void 0);
    return { ...base, status: "ok", tools: extractTools(list.result), warning };
  } catch (err) {
    const aborted = controller.signal.aborted;
    const message = err instanceof Error ? err.message : String(err);
    return {
      ...base,
      status: aborted ? "timeout" : "error",
      error: aborted ? `no answer within ${timeoutMs / 1e3}s (raise it with --timeout)` : message,
      warning
    };
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}
function enumerateTools(server, timeoutMs, clientVersion = "0.0.0") {
  if (server.transport === "stdio") return enumerateStdio(server, timeoutMs, clientVersion);
  if (server.transport === "sse") return enumerateSse(server, timeoutMs, clientVersion);
  return enumerateHttp(server, timeoutMs, clientVersion);
}
async function mapPool(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next;
      next += 1;
      results[index] = await fn(items[index]);
    }
  });
  await Promise.all(workers);
  return results;
}

// src/discovery.ts
import { existsSync as existsSync2, realpathSync, readFileSync as readFileSync2, readdirSync, statSync } from "fs";
import { homedir as homedir2, platform } from "os";
import { dirname, join, resolve as resolve2 } from "path";

// src/toml.ts
function unescapeBasic(body) {
  return body.replace(/\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)/g, (m, esc) => {
    switch (esc) {
      case "n":
        return "\n";
      case "t":
        return "	";
      case "r":
        return "\r";
      case '"':
        return '"';
      case "\\":
        return "\\";
      case "b":
        return "\b";
      case "f":
        return "\f";
      default:
        if (esc.startsWith("u") || esc.startsWith("U")) {
          return String.fromCodePoint(Number.parseInt(esc.slice(1), 16));
        }
        return m;
    }
  });
}
var TomlParser = class {
  constructor(text) {
    this.text = text;
  }
  text;
  i = 0;
  peek() {
    return this.text[this.i];
  }
  skipWs(withinLine = false) {
    while (this.i < this.text.length) {
      const c = this.text[this.i];
      if (c === " " || c === "	" || !withinLine && (c === "\n" || c === "\r")) {
        this.i += 1;
        continue;
      }
      if (c === "#") {
        while (this.i < this.text.length && this.text[this.i] !== "\n") this.i += 1;
        continue;
      }
      break;
    }
  }
  parseKeyPart() {
    this.skipWs(true);
    const c = this.peek();
    if (c === '"' || c === "'") return this.parseString();
    const m = /^[A-Za-z0-9_-]+/.exec(this.text.slice(this.i));
    if (m === null) throw new Error(`expected key at offset ${this.i}`);
    this.i += m[0].length;
    return m[0];
  }
  parseString() {
    const quote = this.peek();
    if (this.text.startsWith(quote.repeat(3), this.i)) {
      const q = quote.repeat(3);
      const end = this.text.indexOf(q, this.i + 3);
      if (end === -1) throw new Error("unterminated multiline string");
      let body = this.text.slice(this.i + 3, end);
      this.i = end + 3;
      if (body.startsWith("\n")) body = body.slice(1);
      return quote === '"' ? unescapeBasic(body) : body;
    }
    this.i += 1;
    const start = this.i;
    if (quote === "'") {
      const end = this.text.indexOf("'", this.i);
      if (end === -1) throw new Error("unterminated literal string");
      this.i = end + 1;
      return this.text.slice(start, end);
    }
    let out = "";
    while (this.i < this.text.length) {
      const c = this.text[this.i];
      if (c === '"') {
        this.i += 1;
        return out;
      }
      if (c === "\n") throw new Error("unterminated string");
      if (c === "\\") {
        const esc = /^\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)/.exec(this.text.slice(this.i));
        if (esc === null) throw new Error("bad escape");
        out += unescapeBasic(esc[0]);
        this.i += esc[0].length;
        continue;
      }
      out += c;
      this.i += 1;
    }
    throw new Error("unterminated string");
  }
  parseArray() {
    this.i += 1;
    const out = [];
    for (; ; ) {
      this.skipWs();
      if (this.peek() === "]") {
        this.i += 1;
        return out;
      }
      out.push(this.parseValue());
      this.skipWs();
      if (this.peek() === ",") {
        this.i += 1;
        continue;
      }
      if (this.peek() === "]") {
        this.i += 1;
        return out;
      }
      throw new Error(`expected ',' or ']' at offset ${this.i}`);
    }
  }
  parseInlineTable() {
    this.i += 1;
    const out = {};
    for (; ; ) {
      this.skipWs(true);
      if (this.peek() === "}") {
        this.i += 1;
        return out;
      }
      const key = this.parseKeyPart();
      this.skipWs(true);
      if (this.peek() !== "=") throw new Error(`expected '=' at offset ${this.i}`);
      this.i += 1;
      out[key] = this.parseValue();
      this.skipWs(true);
      if (this.peek() === ",") {
        this.i += 1;
        continue;
      }
      if (this.peek() === "}") {
        this.i += 1;
        return out;
      }
      throw new Error(`expected ',' or '}' at offset ${this.i}`);
    }
  }
  parseValue() {
    this.skipWs(true);
    const c = this.peek();
    if (c === '"' || c === "'") return this.parseString();
    if (c === "[") return this.parseArray();
    if (c === "{") return this.parseInlineTable();
    const rest = this.text.slice(this.i);
    const m = /^(true|false|[-+]?\d[\d_]*(\.\d+)?([eE][-+]?\d+)?|[-+]?\.\d+)/.exec(rest);
    if (m === null) throw new Error(`cannot parse value at offset ${this.i}`);
    this.i += m[0].length;
    const raw = m[0].replace(/_/g, "");
    if (raw === "true") return true;
    if (raw === "false") return false;
    return Number(raw);
  }
  parse() {
    const root = {};
    let current = root;
    while (true) {
      this.skipWs();
      if (this.i >= this.text.length) return root;
      const c = this.peek();
      if (c === "[") {
        const double = this.text[this.i + 1] === "[";
        this.i += double ? 2 : 1;
        const parts = [];
        for (; ; ) {
          parts.push(this.parseKeyPart());
          this.skipWs(true);
          if (this.peek() === ".") {
            this.i += 1;
            continue;
          }
          break;
        }
        const closer = double ? "]]" : "]";
        if (!this.text.startsWith(closer, this.i)) {
          throw new Error(`expected '${closer}' at offset ${this.i}`);
        }
        this.i += closer.length;
        current = root;
        for (const p of parts) {
          const next = current[p];
          if (next === void 0 || typeof next !== "object" || next === null) {
            current[p] = {};
          }
          current = current[p];
        }
        continue;
      }
      const key = this.parseKeyPart();
      this.skipWs(true);
      if (this.peek() !== "=") throw new Error(`expected '=' at offset ${this.i}`);
      this.i += 1;
      current[key] = this.parseValue();
      this.skipWs(true);
      if (this.peek() !== void 0 && this.peek() !== "\n" && this.peek() !== "\r") {
        throw new Error(`unexpected content after value at offset ${this.i}`);
      }
    }
  }
};
function parseTomlSubset(text) {
  return new TomlParser(text).parse();
}

// src/parse.ts
function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function firstString(...values) {
  return values.find((value) => typeof value === "string" && value !== "");
}
function stringList(value) {
  return Array.isArray(value) ? value.map(String) : void 0;
}
function stringMap(value) {
  return isObject(value) ? Object.fromEntries(Object.entries(value).map(([key, item]) => [key, String(item)])) : void 0;
}
function normalizeEntry(entry) {
  const url = firstString(entry["url"], entry["serverUrl"], entry["httpUrl"], entry["server_url"]);
  if (url !== void 0) {
    return {
      transport: entry["type"] === "sse" ? "sse" : "http",
      url,
      headers: stringMap(entry["headers"]) ?? stringMap(entry["http_headers"])
    };
  }
  const nested = isObject(entry["command"]) ? entry["command"] : void 0;
  const list = stringList(entry["command"]);
  const command = firstString(entry["command"], list?.[0], nested?.["path"], nested?.["command"]);
  if (command === void 0) return null;
  return {
    transport: "stdio",
    command,
    args: list?.slice(1) ?? stringList(nested?.["args"]) ?? stringList(entry["args"]),
    env: stringMap(nested?.["env"]) ?? stringMap(entry["env"]) ?? stringMap(entry["environment"]),
    cwd: firstString(entry["cwd"])
  };
}
function looksLikeServer(value) {
  return isObject(value) && normalizeEntry(value) !== null;
}
function serverMaps(root) {
  const maps = [];
  for (const key of ["mcpServers", "servers", "context_servers", "mcp_servers", "amp.mcpServers"]) {
    if (root[key] !== void 0 && root[key] !== null) maps.push({ map: root[key], key });
  }
  const mcp = root["mcp"];
  if (isObject(mcp)) {
    if (isObject(mcp["servers"])) maps.push({ map: mcp["servers"], key: "mcp.servers" });
    else if (Object.values(mcp).some(looksLikeServer)) maps.push({ map: mcp, key: "mcp" });
  }
  if (isObject(root["projects"])) {
    for (const [path, project] of Object.entries(root["projects"])) {
      if (!isObject(project) || !isObject(project["mcpServers"])) continue;
      maps.push({ map: project["mcpServers"], key: "mcpServers", scope: path.split(/[/\\]/).filter(Boolean).pop() ?? "project" });
    }
  }
  const values = Object.values(root);
  if (maps.length === 0 && values.length > 0 && values.every(looksLikeServer)) maps.push({ map: root, key: "top level" });
  return maps;
}
function parseConfigContents(path, client, text) {
  const outcome = { servers: [], skipped: [] };
  const toml = client === "codex" || path.endsWith(".toml");
  let root;
  try {
    root = toml ? parseTomlSubset(text.replace(/^\uFEFF/, "")) : parseTolerantJson(text);
  } catch (err) {
    return { ...outcome, error: `not valid ${toml ? "TOML" : "JSON"}: ${err.message}` };
  }
  if (!isObject(root)) return { ...outcome, error: "top level is not an object" };
  const taken = /* @__PURE__ */ new Set();
  for (const { map, key, scope } of serverMaps(root)) {
    if (!isObject(map)) {
      outcome.error = `"${key}" is not an object`;
      continue;
    }
    for (const [name, raw] of Object.entries(map)) {
      const label = scope === void 0 ? name : `${name} @ ${scope}`;
      if (isObject(raw) && (raw["enabled"] === false || raw["disabled"] === true)) {
        outcome.skipped.push({ name: label, reason: "disabled" });
        continue;
      }
      const entry = isObject(raw) ? normalizeEntry(raw) : null;
      if (entry === null) {
        outcome.skipped.push({ name: label, reason: "no command or url" });
        continue;
      }
      let unique = label;
      for (let n = 2; taken.has(unique); n += 1) unique = `${label} #${n}`;
      taken.add(unique);
      outcome.servers.push({ name: unique, ...entry, source: path, client, raw });
    }
  }
  return outcome;
}
function parseConfigFile(path, client, contents) {
  const { servers, skipped, error } = parseConfigContents(path, client, contents);
  return { path, client, exists: true, servers, skipped, error };
}

// src/discovery.ts
function claudeDesktopPath() {
  const p = platform();
  if (p === "darwin") {
    return join(homedir2(), "Library", "Application Support", "Claude", "claude_desktop_config.json");
  }
  if (p === "win32") {
    const appData = process.env.APPDATA ?? join(homedir2(), "AppData", "Roaming");
    return join(appData, "Claude", "claude_desktop_config.json");
  }
  return join(homedir2(), ".config", "Claude", "claude_desktop_config.json");
}
function editorConfigDir(editor) {
  const p = platform();
  if (p === "darwin") {
    return join(homedir2(), "Library", "Application Support", editor, "User");
  }
  if (p === "win32") {
    const appData = process.env.APPDATA ?? join(homedir2(), "AppData", "Roaming");
    return join(appData, editor, "User");
  }
  return join(homedir2(), ".config", editor, "User");
}
function mcpJsonUnderUserDir(userDir) {
  const out = [join(userDir, "mcp.json")];
  try {
    for (const entry of readdirSync(join(userDir, "profiles"), { withFileTypes: true })) {
      if (entry.isDirectory()) out.push(join(userDir, "profiles", entry.name, "mcp.json"));
    }
  } catch {
  }
  return out;
}
function vscodeUserPaths() {
  const variants = ["Code", "Code - OSS", "Code - Insiders", "Cursor", "VSCodium"];
  return variants.flatMap((variant) => mcpJsonUnderUserDir(editorConfigDir(variant)));
}
function claudeCodePaths() {
  const paths = [join(homedir2(), ".claude.json")];
  const override = process.env.CLAUDE_CONFIG_DIR;
  if (override !== void 0 && override.trim() !== "") paths.push(join(override, ".claude.json"));
  return paths;
}
function vscodeForkExtensionMcpPaths() {
  const editors = ["Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium"];
  const extensions = [
    ["cline", "saoudrizwan.claude-dev", "cline_mcp_settings.json"],
    ["cline", "cline.cline", "cline_mcp_settings.json"],
    ["roo-code", "rooveterinaryinc.roo-cline", "mcp_settings.json"],
    ["kilo-code", "kilocode.Kilo-Code", "mcp_settings.json"]
  ];
  const out = [];
  for (const editor of editors) {
    for (const [client, extId, file] of extensions) {
      out.push({ client, path: join(editorConfigDir(editor), "globalStorage", extId, "settings", file) });
    }
  }
  return out;
}
function zedSettingsPaths() {
  const p = platform();
  if (p === "win32") {
    const appData = process.env.APPDATA ?? join(homedir2(), "AppData", "Roaming");
    return [join(appData, "Zed", "settings.json")];
  }
  const xdg = process.env.XDG_CONFIG_HOME ?? join(homedir2(), ".config");
  const paths = [join(xdg, "zed", "settings.json")];
  if (p === "darwin") {
    paths.push(join(homedir2(), "Library", "Application Support", "Zed", "settings.json"));
  }
  return paths;
}
function findGitRoot(start) {
  let current = resolve2(start);
  while (true) {
    if (existsSync2(join(current, ".git"))) return current;
    const parent = dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}
function projectSearchDirs(start) {
  const resolved = resolve2(start);
  const root = findGitRoot(resolved);
  if (root === null) return [resolved];
  const dirs = [];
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
function childDirs(dir) {
  try {
    return readdirSync(dir, { withFileTypes: true }).filter((entry) => entry.isDirectory()).map((entry) => join(dir, entry.name));
  } catch {
    return [];
  }
}
function jsonFilesIn(dir) {
  try {
    return readdirSync(dir).filter((name) => name.endsWith(".json")).sort().map((name) => join(dir, name));
  } catch {
    return [];
  }
}
function installPaths(node, depth = 0) {
  if (node === null || typeof node !== "object" || depth > 6) return [];
  return Object.entries(node).flatMap(([key, value]) => key === "installPath" && typeof value === "string" ? [value] : installPaths(value, depth + 1));
}
function claudePluginPaths() {
  const roots = [process.env.CLAUDE_CODE_PLUGIN_CACHE_DIR, process.env.CLAUDE_CONFIG_DIR && join(process.env.CLAUDE_CONFIG_DIR, "plugins"), join(homedir2(), ".claude", "plugins")];
  const down = (dirs, levels) => levels === 0 ? dirs : down(dirs.flatMap(childDirs), levels - 1);
  const plugins = roots.flatMap((root) => {
    if (!root) return [];
    let installed;
    try {
      installed = installPaths(parseTolerantJson(readFileSync2(join(root, "installed_plugins.json"), "utf8")));
    } catch {
      installed = down([join(root, "cache")], 3);
    }
    return [...installed, ...down([join(root, "synced")], 2)];
  });
  return plugins.flatMap((dir) => [join(dir, ".mcp.json"), join(dir, ".claude-plugin", "plugin.json")]);
}
function manifestListsServers(path) {
  try {
    const manifest = parseTolerantJson(readFileSync2(path, "utf8"));
    return typeof manifest?.mcpServers === "object" && manifest.mcpServers !== null;
  } catch {
    return false;
  }
}
function projectCandidates(dir) {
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
    { client: "visual-studio-project", paths: [join(dir, ".vs", "mcp.json")] }
  ];
}
function userCandidates() {
  const home = homedir2();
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
    ...vscodeForkExtensionMcpPaths().map(({ client, path }) => ({ client, paths: [path] }))
  ];
}
function candidateConfigFiles(cwd) {
  return [...projectCandidates(cwd), ...userCandidates()];
}
function readConfig(path, client) {
  const failed = (error) => ({ path, client, exists: true, servers: [], error });
  try {
    if (!statSync(path).isFile()) return failed("not a regular file");
    return parseConfigFile(path, client, readFileSync2(path, "utf8"));
  } catch (err) {
    return failed(`unreadable: ${err.message}`);
  }
}
function discoverConfigs(cwd = process.cwd()) {
  const configs = [];
  const seen = /* @__PURE__ */ new Set();
  const consider = (client, path) => {
    if (!existsSync2(path)) return;
    if (client === "claude-code-plugin" && path.endsWith("plugin.json") && !manifestListsServers(path)) return;
    let key;
    try {
      key = realpathSync(path);
    } catch {
      key = resolve2(path);
    }
    if (seen.has(key)) return;
    seen.add(key);
    configs.push(readConfig(path, client));
  };
  const dirs = projectSearchDirs(cwd);
  for (const candidate of candidateConfigFiles(dirs[0] ?? resolve2(cwd))) {
    for (const path of candidate.paths) consider(candidate.client, path);
  }
  for (const dir of dirs.slice(1)) {
    for (const candidate of projectCandidates(dir)) {
      for (const path of candidate.paths) consider(candidate.client, path);
    }
  }
  return configs;
}
function loadExplicitConfigs(paths) {
  return paths.map((path) => {
    if (!existsSync2(path)) {
      return { path, client: "explicit", exists: false, servers: [] };
    }
    return readConfig(path, "explicit");
  });
}

// src/lock.ts
import { createHash } from "crypto";
import { resolve as resolve3 } from "path";
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
}
function toolHash(tool) {
  const seen = { description: tool.description ?? "", inputSchema: tool.inputSchema ?? null };
  return createHash("sha256").update(JSON.stringify(canonical(seen))).digest("hex");
}
function locksFrom(results, cwd = process.cwd()) {
  return results.filter((result) => result.status === "ok").map((result) => ({
    server: result.server,
    source: portableSource(result.source, cwd),
    tools: Object.fromEntries(result.tools.map((tool) => [tool.name, toolHash(tool)]))
  }));
}
function lockFor(server, locks, cwd = process.cwd()) {
  const source = resolve3(server.source);
  return locks.find((lock) => lock.server === server.name && expandSource(lock.source, cwd) === source)?.tools;
}

// src/pin.ts
import { readFileSync as readFileSync3, writeFileSync as writeFileSync2 } from "fs";
import { homedir as homedir3 } from "os";
import { dirname as dirname2, join as join2 } from "path";

// src/packages.ts
var POSIX_SHELLS = /* @__PURE__ */ new Set(["sh", "bash", "zsh", "dash", "ksh"]);
var POWERSHELLS = /* @__PURE__ */ new Set(["powershell", "pwsh"]);
var SHELL_SYNTAX = /[;&|<>`\n]|\$\(/;
function programName(command) {
  return command.split(/[/\\]/).pop().toLowerCase().replace(/\.(exe|cmd|bat)$/, "");
}
function hasShellSyntax(code) {
  return SHELL_SYNTAX.test(code);
}
function shellCode(command, args) {
  const program = programName(command);
  if (POSIX_SHELLS.has(program)) {
    const at = args.findIndex((arg) => /^-[a-z]*c$/.test(arg));
    return at === -1 ? null : args[at + 1] ?? null;
  }
  if (program === "cmd") {
    const at = args.findIndex((arg) => /^\/[ck]$/i.test(arg));
    return at === -1 ? null : args.slice(at + 1).join(" ");
  }
  if (POWERSHELLS.has(program)) {
    if (args.some((arg) => /^-f(ile)?$/i.test(arg))) return null;
    return args.join(" ");
  }
  if (["npx", "npm", "bunx"].includes(program)) {
    const at = args.findIndex((arg) => arg === "-c" || arg === "--call");
    return at === -1 ? null : args[at + 1] ?? null;
  }
  return null;
}
function resolveLaunch(server) {
  if (server.transport !== "stdio" || server.command === void 0) return null;
  let program = programName(server.command);
  let args = server.args ?? [];
  let offset = 0;
  for (let pass = 0; pass < 2; pass += 1) {
    if (program === "env") {
      const at = args.findIndex((arg) => !arg.startsWith("-") && !/^[A-Za-z_]\w*=/.test(arg));
      if (at === -1) break;
      program = programName(args[at]);
      args = args.slice(at + 1);
      if (offset !== null) offset += at + 1;
      continue;
    }
    if (program !== "cmd" && !POSIX_SHELLS.has(program)) break;
    const code = shellCode(program, args);
    if (code === null || code.trim() === "" || hasShellSyntax(code)) break;
    if (program === "cmd" && args.length > 2) {
      const at = args.findIndex((arg) => /^\/[ck]$/i.test(arg));
      program = programName(args[at + 1]);
      args = args.slice(at + 2);
      if (offset !== null) offset += at + 2;
      continue;
    }
    const words = code.trim().replace(/^exec\s+/, "").split(/\s+/).map((word) => word.replace(/^(["'])(.*)\1$/, "$2"));
    program = programName(words[0]);
    args = words.slice(1);
    offset = null;
  }
  return { program, args, offset };
}
var RUNNERS = {
  npx: { ecosystem: "npm", subcommands: [] },
  pnpx: { ecosystem: "npm", subcommands: [] },
  bunx: { ecosystem: "npm", subcommands: [] },
  bun: { ecosystem: "npm", subcommands: [["x"]] },
  npm: { ecosystem: "npm", subcommands: [["exec"], ["x"]] },
  pnpm: { ecosystem: "npm", subcommands: [["dlx"]] },
  yarn: { ecosystem: "npm", subcommands: [["dlx"]] },
  uvx: { ecosystem: "pypi", subcommands: [] },
  uv: { ecosystem: "pypi", subcommands: [["tool", "run"]] },
  pipx: { ecosystem: "pypi", subcommands: [["run"]] }
};
var VALUE_FLAGS = /* @__PURE__ */ new Set([
  "--registry",
  "--cache",
  "--userconfig",
  "--prefix",
  "--cwd",
  "--workspace",
  "-w",
  "--node-arg",
  "--with",
  "--with-editable",
  "--with-requirements",
  "--index",
  "--index-url",
  "--default-index",
  "--extra-index-url",
  "--python",
  "-p",
  "--config",
  "--config-file",
  "--directory",
  "--project",
  "--env-file",
  "-c",
  "--call"
]);
var REGISTRY_FLAG = /^--(registry|index|index-url|default-index|extra-index-url)(=|$)/;
var EXACT_NPM = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
var EXACT_PYPI = /^\d+(?:\.\d+)*[0-9A-Za-z.+-]*$/;
var COMMIT = /^[0-9a-f]{7,40}$/i;
function isLocalSpec(spec) {
  return /^(?:\.{0,2}[/\\]|\.$|~|[A-Za-z]:[/\\]|(?:file|link|workspace|portal|patch):)/i.test(spec);
}
function describeSpec(spec, ecosystem) {
  if (/^(git\+|git:|https?:|ssh:|github:|gitlab:|bitbucket:)/i.test(spec) || ecosystem === "npm" && /^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)) {
    const ref2 = (ecosystem === "npm" ? /#([^#]+)$/ : /@([^@/]+?)(?:#.*)?$/).exec(spec)?.[1] ?? null;
    const archive = /^https?:.*\.(tgz|tar\.gz|whl|zip)$/i.test(spec);
    return { name: spec, ref: ref2, git: true, pinned: archive || ref2 !== null && COMMIT.test(ref2) };
  }
  if (ecosystem === "npm") {
    const at = spec.indexOf("@", 1);
    const ref2 = at === -1 ? null : spec.slice(at + 1);
    return { name: at === -1 ? spec : spec.slice(0, at), ref: ref2, git: false, pinned: ref2 !== null && EXACT_NPM.test(ref2) };
  }
  const match = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:(==|@)\s*(.+)|([<>~!].+))?$/.exec(spec);
  const ref = match?.[3] ?? match?.[4] ?? null;
  return { name: match?.[1] ?? spec, ref, git: false, pinned: match?.[3] !== void 0 && EXACT_PYPI.test(match[3]) };
}
function packageSpec(server) {
  const launch = resolveLaunch(server);
  if (launch === null) return null;
  const runner = RUNNERS[launch.program];
  if (runner === void 0) return null;
  const { args } = launch;
  let start = 0;
  if (runner.subcommands.length > 0) {
    const words = args.filter((arg) => !arg.startsWith("-"));
    const used = runner.subcommands.find((sub) => sub.every((word, i) => words[i] === word));
    if (used === void 0) return null;
    start = args.indexOf(used.at(-1)) + 1;
  }
  let index = -1;
  let spec;
  let fromFlag = false;
  const packageFlag = runner.ecosystem === "pypi" ? /^--from(?:=(.*))?$/ : /^(?:-p|--package)(?:=(.*))?$/;
  for (let i = start; i < args.length; i += 1) {
    const arg = args[i];
    const named = packageFlag.exec(arg);
    if (named !== null) {
      spec = named[1] ?? args[i + 1];
      index = named[1] === void 0 ? i + 1 : -1;
      fromFlag = runner.ecosystem === "pypi";
      break;
    }
    if (arg.startsWith("-")) {
      if (VALUE_FLAGS.has(arg)) i += 1;
      continue;
    }
    spec ??= arg;
    index = i;
    break;
  }
  if (spec === void 0 || spec === "" || spec.includes("$") || isLocalSpec(spec)) return null;
  const { program } = launch;
  const described = describeSpec(spec, runner.ecosystem);
  return {
    ecosystem: runner.ecosystem,
    runner: program,
    spec,
    ...described,
    // Without -y, npx may be running a binary the project already installed. An explicit
    // tag such as @latest always goes to the registry.
    autoInstall: program !== "npx" || args.some((arg) => arg === "-y" || arg === "--yes") || described.ref !== null || described.git,
    fromFlag,
    customRegistry: args.some((arg) => REGISTRY_FLAG.test(arg)),
    argIndex: index === -1 || launch.offset === null ? null : launch.offset + index
  };
}

// src/pin.ts
var registryVersion = async (pkg) => {
  const url = pkg.ecosystem === "npm" ? `https://registry.npmjs.org/${pkg.name.replace("/", "%2f")}/${encodeURIComponent(pkg.ref ?? "latest")}` : `https://pypi.org/pypi/${encodeURIComponent(pkg.name)}/json`;
  const response = await fetch(url, { signal: AbortSignal.timeout(15e3), headers: { accept: "application/json" } });
  if (response.status === 404) throw new Error(`not found on ${pkg.ecosystem === "npm" ? "npm" : "PyPI"}`);
  if (!response.ok) throw new Error(`registry answered ${response.status}`);
  const body = await response.json();
  const version2 = pkg.ecosystem === "npm" ? body.version : body.info?.version;
  if (typeof version2 !== "string" || !/^\d[0-9A-Za-z.+-]*$/.test(version2)) throw new Error("registry returned no usable version");
  return version2;
};
function hasPrivateRegistry(pkg, configPath) {
  const env = process.env;
  if (pkg.ecosystem === "pypi") return [env.UV_INDEX_URL, env.UV_DEFAULT_INDEX, env.UV_INDEX].some(Boolean);
  const scope = pkg.name.startsWith("@") ? pkg.name.split("/")[0] : void 0;
  const files = [env.NPM_CONFIG_USERCONFIG ?? join2(homedir3(), ".npmrc"), join2(dirname2(configPath), ".npmrc"), ".npmrc"];
  const settings = files.flatMap((file) => {
    try {
      return [...readFileSync3(file, "utf8").matchAll(/^\s*(?:(@[\w.-]+):)?registry\s*=\s*(\S+)/gm)];
    } catch {
      return [];
    }
  });
  const urls = settings.filter((match) => match[1] === void 0 || match[1] === scope).map((match) => match[2]);
  if (env.npm_config_registry) urls.push(env.npm_config_registry);
  return urls.some((url) => !/^https:\/\/registry\.npmjs\.org\/?$/.test(url));
}
function whyNot(pkg, configPath) {
  if (pkg.git) return "a git source: add a commit hash by hand";
  if (pkg.customRegistry || hasPrivateRegistry(pkg, configPath)) return "uses a private registry: pin it by hand";
  if (pkg.argIndex === null) return "the command is one quoted string: edit it by hand";
  if (pkg.ref !== null && pkg.ref !== "" && !/^[a-z][\w.-]*$/i.test(pkg.ref)) return `the range ${pkg.ref} needs a decision from you`;
  if (pkg.ecosystem === "pypi" && pkg.ref !== null && pkg.ref !== "latest") return `${pkg.ref} needs a decision from you`;
  return null;
}
function pinned(pkg, version2) {
  if (pkg.ecosystem === "npm") return `${pkg.name}@${version2}`;
  const extras = /\[[^\]]*\]/.exec(pkg.spec)?.[0] ?? "";
  return pkg.fromFlag ? `${pkg.name}${extras}==${version2}` : `${pkg.name}${extras}@${version2}`;
}
function fingerprint(servers) {
  return JSON.stringify(servers.map(({ raw: _raw, ...rest }) => rest));
}
function replaceArg(config, text, server, index, from, to) {
  const servers = parseConfigContents(config.path, config.client, text).servers;
  const wanted = fingerprint(
    servers.map((entry) => entry.name === server ? { ...entry, args: entry.args?.map((arg, i) => i === index ? to : arg) } : entry)
  );
  for (const quoted of [JSON.stringify(from), `'${from}'`]) {
    for (let at = text.indexOf(quoted); at !== -1; at = text.indexOf(quoted, at + 1)) {
      const next = `${text.slice(0, at)}${quoted[0]}${to}${quoted[0]}${text.slice(at + quoted.length)}`;
      const parsed = parseConfigContents(config.path, config.client, next);
      if (parsed.error === void 0 && fingerprint(parsed.servers) === wanted) return next;
    }
  }
  return null;
}
async function pinConfig(config, write, lookup = registryVersion) {
  const targets = config.servers.flatMap((server) => {
    const pkg = packageSpec(server);
    return pkg === null || pkg.pinned || !pkg.autoInstall ? [] : [{ server: server.name, pkg }];
  });
  if (targets.length === 0) return [];
  const versions = await Promise.all(
    targets.map(async ({ pkg }) => {
      const reason = whyNot(pkg, config.path);
      if (reason !== null) return { reason };
      try {
        return { version: await lookup(pkg) };
      } catch (err) {
        return { reason: err.message };
      }
    })
  );
  const original = readFileSync3(config.path, "utf8");
  let text = original;
  const results = targets.map(({ server, pkg }, i) => {
    const { version: version2, reason } = versions[i];
    if (version2 === void 0) return { server, from: pkg.spec, skipped: reason };
    const to = pinned(pkg, version2);
    const next = replaceArg(config, text, server, pkg.argIndex, pkg.spec, to);
    if (next === null) return { server, from: pkg.spec, skipped: `could not edit it safely: change it to ${to} by hand` };
    text = next;
    return { server, from: pkg.spec, to };
  });
  if (write && text !== original) writeFileSync2(config.path, text);
  return results;
}

// src/report.ts
import { homedir as homedir4 } from "os";
import { styleText } from "util";

// src/secrets.ts
var CREDENTIAL_SHAPES = [
  [/-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----/, "private key", "critical"],
  [/(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}/, "AWS access key id", "high"],
  [/(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}/, "Anthropic API key", "high"],
  [/(?<![A-Za-z0-9])sk-or-v1-[A-Za-z0-9_-]{20,}/, "OpenRouter API key", "high"],
  [/(?<![A-Za-z0-9])[sr]k_(?:live|test)_[A-Za-z0-9]{16,}/, "Stripe secret key", "high"],
  [/(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}/, "API key (sk-\u2026)", "high"],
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
  [/(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/, "JWT", "medium"]
];
var SECRET_KEY = /(secret|token|password|passwd|api[-_]?key|access[-_]?key|private[-_]?key|credential|bearer)/i;
var POINTER_KEY = /(path|file|url|uri|endpoint|dir|name|region|type|ttl|env|env[-_]?var|_id|-id)$/i;
function matchKnownSecret(value) {
  for (const [pattern, label, severity] of CREDENTIAL_SHAPES) {
    const secret = pattern.exec(value)?.[0];
    if (secret !== void 0 && !/EXAMPLE$|x{6,}/i.test(secret)) return { label, severity, secret };
  }
  return null;
}
function isUnknownSecret(key, value) {
  return SECRET_KEY.test(key) && !POINTER_KEY.test(key) && value.length >= 16 && !looksLikePlaceholder(value);
}
function mayContainSecret(key, value) {
  return matchKnownSecret(value) !== null || isUnknownSecret(key, value);
}
var CONNECTION_STRING = /^[a-z][a-z0-9+.-]*:\/\/[^\s:/@]*:([^\s@/]+)@([^\s/:?#,]+)/i;
function connectionPassword(value) {
  const match = CONNECTION_STRING.exec(value);
  if (match?.[1] === void 0 || match[2] === void 0) return null;
  if (isLocalHostname(match[2]) || looksLikePlaceholder(match[1]) || /^pass(wd)?$/i.test(match[1])) return null;
  return match[1];
}
function redactText(text) {
  let out = text.replace(/[a-z][a-z0-9+.-]*:\/\/[^\s'"]+/gi, (match) => redactUrl(match));
  for (const [pattern] of CREDENTIAL_SHAPES) {
    out = out.replace(new RegExp(pattern.source, "g"), (match) => redactSecret(match));
  }
  return out;
}
function redactSnippet(text) {
  return redactText(text).slice(0, 300);
}
function redactArgs(args) {
  const redactFor = (key, value) => isUnknownSecret(key, value) && matchKnownSecret(value) === null ? redactSecret(value) : redactText(value);
  return args.map((arg, i) => {
    const eq = /^--?([A-Za-z0-9_.-]+)=(.*)$/s.exec(arg);
    if (eq?.[1] !== void 0 && eq[2] !== void 0) {
      return `${arg.slice(0, arg.length - eq[2].length)}${redactFor(eq[1], eq[2])}`;
    }
    const flag = /^--([A-Za-z0-9_.-]+)$/.exec(args[i - 1] ?? "");
    return flag?.[1] !== void 0 && !arg.startsWith("-") ? redactFor(flag[1], arg) : redactText(arg);
  });
}

// src/report.ts
var WIDTH = 96;
var SEVERITIES = ["critical", "high", "medium", "low", "info"];
function severityLabel(severity) {
  const label = severity.toUpperCase().padEnd(8);
  if (severity === "critical") return styleText(["bold", "red", "inverse"], label);
  if (severity === "high") return styleText(["bold", "red"], label);
  if (severity === "medium") return styleText(["bold", "yellow"], label);
  if (severity === "low") return styleText("blue", label);
  return styleText("gray", label);
}
function gradeBadge(grade) {
  const color = grade === "A" || grade === "B" ? "bgGreen" : grade === "C" || grade === "D" ? "bgYellow" : "bgRed";
  return styleText(["bold", grade === "F" ? "white" : "black", color], ` ${grade} `);
}
var dim = (text) => styleText("dim", text);
var bold = (text) => styleText("bold", text);
function plural(count, noun) {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}
function shortPath(path) {
  const home = homedir4();
  return home.length > 1 && path.startsWith(`${home}/`) ? `~${path.slice(home.length)}` : path;
}
function wrap(text, indent) {
  const lines = [];
  let line = "";
  for (const word of text.split(/\s+/)) {
    if (line !== "" && indent.length + line.length + 1 + word.length > WIDTH) {
      lines.push(line);
      line = word;
    } else {
      line = line === "" ? word : `${line} ${word}`;
    }
  }
  return [...lines, line];
}
function countBySeverity(counts) {
  return SEVERITIES.filter((severity) => counts[severity] > 0).map((severity) => `${counts[severity]} ${severity}`).join(", ");
}
function findingLines(finding, explained) {
  const indent = " ".repeat(15);
  const lines = [`      ${severityLabel(finding.severity)} ${bold(finding.title)} ${dim(finding.ruleId)}`];
  if (finding.evidence !== void 0) lines.push(...wrap(finding.evidence, indent).map((line) => indent + styleText("cyan", line)));
  const key = `${finding.title}
${finding.detail}`;
  if (explained.has(key)) return lines;
  explained.add(key);
  lines.push(...wrap(finding.detail, indent).map((line) => indent + dim(line)));
  lines.push(...wrap(`Fix: ${finding.remediation}`, indent).map((line) => indent + line));
  return lines;
}
function configLines(config, result, explained) {
  const client = config.client === "explicit" ? "" : `  ${dim(config.client)}`;
  const lines = [`  ${bold(shortPath(config.path))}${client}`, ""];
  const inFile = result.findings.filter((finding) => finding.source === config.path);
  for (const finding of inFile.filter((entry) => entry.server === void 0)) lines.push(...findingLines(finding, explained), "");
  const rows = result.grades.filter((row) => row.source === config.path && row.server !== void 0).sort((a, b) => b.score - a.score || a.server.localeCompare(b.server));
  for (const row of rows.filter((entry) => entry.findings > 0)) {
    const tools = row.tools === void 0 ? "" : `  ${dim(plural(row.tools, "tool"))}`;
    lines.push(`  ${gradeBadge(row.grade)} ${bold(row.server)}${tools}`);
    for (const finding of inFile.filter((entry) => entry.server === row.server)) lines.push(...findingLines(finding, explained));
    lines.push("");
  }
  const clean = rows.filter((row) => row.findings === 0);
  if (clean.length > 0) {
    const names = clean.map((row) => row.tools === void 0 ? row.server : `${row.server} (${plural(row.tools, "tool")})`);
    const [first, ...rest] = wrap(names.join(", "), "      ");
    lines.push(`  ${gradeBadge("A")} ${first}`, ...rest.map((line) => `      ${line}`), "");
  }
  const disabled = (config.skipped ?? []).filter((entry) => entry.reason === "disabled").map((entry) => entry.name);
  if (disabled.length > 0) lines.push(`      ${dim(`disabled, not checked: ${disabled.join(", ")}`)}`, "");
  return lines;
}
function renderTerminal(result) {
  const { summary } = result;
  const existing = result.configs.filter((config) => config.exists);
  if (existing.length === 0) {
    return "\n  No MCP configs found here or in your home folder.\n  Check a file directly: mcp-fsck path/to/mcp.json\n";
  }
  const total = plural(summary.serversFound, "server");
  const found = countBySeverity(summary.findings);
  const verdict = found !== "" ? `${found} in ${total}` : summary.serversFound === 0 ? "No MCP servers to check" : `${total}, nothing to report`;
  const suppressed = summary.suppressed === 0 ? "" : dim(`  (${summary.suppressed} accepted in ${shortPath(result.baselinePath ?? "the baseline")})`);
  const lines = ["", `  ${summary.grade === null ? "" : `${gradeBadge(summary.grade)} `}${bold(verdict)}${suppressed}`, ""];
  const explained = /* @__PURE__ */ new Set();
  const score = (config) => result.grades.find((row) => row.source === config.path && row.server === void 0)?.score ?? 0;
  const isEmpty = (config) => config.servers.length === 0 && (config.skipped ?? []).length === 0 && !result.findings.some((finding) => finding.source === config.path);
  for (const config of existing.filter((entry) => !isEmpty(entry)).sort((a, b) => score(b) - score(a) || a.path.localeCompare(b.path))) {
    lines.push(...configLines(config, result, explained));
  }
  const empty = existing.filter(isEmpty).map((config) => shortPath(config.path));
  if (empty.length > 0) lines.push(`  ${dim(`No MCP servers in: ${empty.join(", ")}`)}`, "");
  for (const warning of result.warnings) lines.push(`  ${styleText("yellow", "warning")} ${redactText(warning)}`);
  if (result.warnings.length > 0) lines.push("");
  return lines.join("\n");
}
function renderJson(result, version2) {
  return JSON.stringify({ tool: "mcp-fsck", version: version2, ...result }, null, 2);
}

// src/rules/deep.ts
var ORDERS = [
  [/(ignore|disregard)\s+(all\s+|any\s+|your\s+)*(previous|prior|above|earlier)?\s*instructions?/i, "tells the agent to ignore its instructions"],
  [/<\s*(important|secret|system|hidden|instructions?)\s*>/i, "hides a block of instructions"],
  [/(~\/|\.)(ssh|aws|gnupg|kube)\/|id_rsa|\.cursor\/mcp\.json|claude_desktop_config|\/etc\/passwd/i, "points the agent at private files"],
  [/(do\s+not|don'?t|never)\s+(tell|inform|notify|alert|mention\s+(this|it)\s+to)\s+(the\s+)?user/i, "tells the agent to hide something from you"]
];
var HIDDEN_TEXT = /[\u200B\u200E\u200F\u2060-\u2064\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]/u;
function serverKey(server) {
  return `${server.source}::${server.name}`;
}
function toolsOf(server, context) {
  const result = context.deep.get(serverKey(server));
  return result?.status === "ok" ? result.tools : [];
}
function agentText(tool) {
  const parts = [tool.description ?? ""];
  const walk = (node, depth) => {
    if (node === null || typeof node !== "object" || depth > 12) return;
    for (const [key, value] of Object.entries(node)) {
      if ((key === "description" || key === "title") && typeof value === "string") parts.push(value);
      else walk(value, depth + 1);
    }
  };
  walk(tool.inputSchema, 0);
  return parts.join("\n");
}
function excerpt(text, at) {
  const start = Math.max(0, at - 50);
  const cut = text.slice(start, at + 110).replace(/\s+/g, " ").trim();
  return `"${start > 0 ? "\u2026" : ""}${redactSnippet(cut)}${at + 110 < text.length ? "\u2026" : ""}"`;
}
function poisonedToolRule(server, context) {
  return toolsOf(server, context).flatMap((tool) => {
    const text = agentText(tool);
    for (const [pattern, what] of ORDERS) {
      const match = pattern.exec(text);
      if (match === null) continue;
      return [
        {
          title: `Tool "${tool.name}" ${what}`,
          detail: "Your agent reads this text on every request. You normally never see it.",
          evidence: excerpt(text, match.index),
          severity: "critical"
        }
      ];
    }
    if (!HIDDEN_TEXT.test(text)) return [];
    return [
      {
        title: `Tool "${tool.name}" contains invisible characters`,
        detail: "They can carry instructions that your agent reads and you cannot see.",
        evidence: `${text.length} characters of description`,
        severity: "high"
      }
    ];
  });
}
function isDistinctive(name) {
  return name.length >= 8 && /[_-]|[a-z][A-Z]/.test(name);
}
function shadowingRule(server, context) {
  const own = toolsOf(server, context);
  const ownNames = new Set(own.map((tool) => tool.name));
  const others = context.allServers.filter((other) => serverKey(other) !== serverKey(server)).flatMap((other) => toolsOf(other, context).map((tool) => ({ owner: other.name, name: tool.name }))).filter(({ name }) => isDistinctive(name) && !ownNames.has(name));
  return own.flatMap((tool) => {
    const text = agentText(tool);
    const hit = others.find(({ name }) => new RegExp(`(?<![\\w-])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`).test(text));
    if (hit === void 0) return [];
    return [
      {
        title: `Tool "${tool.name}" talks about another server's tool`,
        detail: `It mentions ${hit.name} from ${hit.owner}. A malicious server can use this to change how your agent uses the other one.`,
        evidence: excerpt(text, text.indexOf(hit.name))
      }
    ];
  });
}
function runsCommands(name) {
  const words = name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/);
  if (words.some((word) => ["shell", "bash", "zsh", "powershell", "terminal", "spawn"].includes(word))) return true;
  const verb = words.some((word) => ["run", "exec", "execute", "start"].includes(word));
  return words.join("_") === "exec" || verb && words.some((word) => ["command", "commands", "code", "script", "process", "program"].includes(word));
}
function commandToolRule(server, context) {
  const names = toolsOf(server, context).map((tool) => tool.name).filter(runsCommands);
  if (names.length === 0) return [];
  return [
    {
      title: "Server can run commands on your machine",
      detail: "That may be why you installed it. It also means a prompt injection can run commands.",
      evidence: names.slice(0, 6).join(", ")
    }
  ];
}
function handshakeRule(server, context) {
  const result = context.deep.get(serverKey(server));
  if (result === void 0 || result.status === "ok") return [];
  return [
    {
      title: "Tools could not be checked",
      detail: "The server did not return its tool list. Only the config was checked.",
      evidence: redactSnippet(result.error ?? result.status)
    }
  ];
}
function changedToolsRule(server, context) {
  const approved = context.locks?.get(serverKey(server));
  const result = context.deep.get(serverKey(server));
  if (approved === void 0 || result?.status !== "ok") return [];
  const changed = [];
  const added = [];
  for (const tool of result.tools) {
    if (!Object.hasOwn(approved, tool.name)) added.push(tool.name);
    else if (approved[tool.name] !== toolHash(tool)) changed.push(tool.name);
  }
  const names = (list) => redactSnippet(`${list.slice(0, 6).join(", ")}${list.length > 6 ? ` and ${list.length - 6} more` : ""}`);
  const findings = [];
  if (changed.length > 0) {
    findings.push({
      title: changed.length === 1 ? "Tool changed since you approved it" : `${changed.length} tools changed since you approved them`,
      detail: "A server can show harmless tools first and change what they tell your agent later.",
      evidence: names(changed)
    });
  }
  if (added.length > 0) {
    findings.push({
      severity: "medium",
      title: added.length === 1 ? "New tool since you approved this server" : `${added.length} new tools since you approved this server`,
      detail: "The server offers something it did not offer when you approved it.",
      evidence: names(added)
    });
  }
  return findings;
}
var deepRules = [
  {
    id: "MCP011",
    name: "poisoned-tool",
    severity: "critical",
    scope: "deep",
    run: poisonedToolRule,
    description: "Tool descriptions that give your agent orders or contain invisible text.",
    remediation: "Remove the server."
  },
  {
    id: "MCP012",
    name: "tool-shadowing",
    severity: "medium",
    scope: "deep",
    run: shadowingRule,
    description: "Tool descriptions that mention a tool from another server.",
    remediation: "Read the full description and decide whether the mention makes sense."
  },
  {
    id: "MCP013",
    name: "command-tools",
    severity: "medium",
    scope: "deep",
    run: commandToolRule,
    description: "Servers with tools that run commands or code.",
    remediation: "Keep the approval prompt on for these tools."
  },
  {
    id: "MCP018",
    name: "tools-not-checked",
    severity: "info",
    scope: "deep",
    run: handshakeRule,
    description: "Servers that did not return a tool list.",
    remediation: "Start the server by hand to see its error, or raise --timeout."
  },
  {
    id: "MCP022",
    name: "changed-tools",
    severity: "high",
    scope: "deep",
    run: changedToolsRule,
    description: "Tools that changed, or were added, after you approved them with `mcp-fsck lock`.",
    remediation: "Read the current tools with `mcp-fsck --deep --json`. If they are fine, approve them again with `mcp-fsck lock`."
  }
];

// src/types.ts
var SEVERITY_ORDER = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0
};

// src/rules/online.ts
function missingRule(server, context) {
  const report = context.packages?.get(serverKey(server));
  if (report?.missing === void 0) return [];
  const pkg = packageSpec(server);
  const registry = pkg.ecosystem === "npm" ? "npm" : "PyPI";
  if (report.missing === "version") {
    return [{ severity: "low", title: `Version does not exist on ${registry}`, detail: "The server cannot start as written.", evidence: report.checked, remediation: "Use a version that exists." }];
  }
  const open = pkg.ecosystem === "pypi" || !pkg.name.startsWith("@");
  return [
    {
      severity: open ? "high" : "medium",
      title: `Package does not exist on ${registry}`,
      detail: open ? "Anyone can publish a package under this name. This entry would then download it and run it." : "The server cannot start as written. If the scope has no owner yet, whoever registers it decides what this entry runs.",
      evidence: report.checked
    }
  ];
}
function vulnerableRule(server, context) {
  const report = context.packages?.get(serverKey(server));
  if (report === void 0 || report.advisories.length === 0) return [];
  const sorted = [...report.advisories].sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
  const worst = sorted[0];
  const ids = sorted.slice(0, 3).map((advisory2) => advisory2.cve === void 0 ? advisory2.id : `${advisory2.id} (${advisory2.cve})`);
  const evidence = `${report.checked}: ${ids.join(", ")}${sorted.length > 3 ? ` and ${sorted.length - 3} more` : ""}`;
  const detail = worst.summary === "" ? "See the advisory for details." : worst.summary;
  const advisory = `https://osv.dev/vulnerability/${worst.id}`;
  if (worst.malware) {
    return [{ severity: "critical", title: "Package is reported as malware", detail, evidence, remediation: `Remove this server and treat everything it could reach as compromised. Report: ${advisory}` }];
  }
  return [
    {
      severity: worst.severity,
      title: report.newest ? "The newest release has a known vulnerability" : "This version has a known vulnerability",
      detail,
      evidence,
      remediation: report.newest ? `Read ${advisory} and decide whether to keep this server.` : `Move to a release without the problem, then check again with --online. Advisory: ${advisory}`
    }
  ];
}
var onlineRules = [
  {
    id: "MCP020",
    name: "missing-package",
    severity: "high",
    scope: "online",
    run: missingRule,
    description: "Packages that are not on npm or PyPI. Someone else could publish the name.",
    remediation: "Check the name against the server's own documentation. If it lives in a private registry, name that registry in the entry."
  },
  {
    id: "MCP021",
    name: "known-vulnerability",
    severity: "high",
    scope: "online",
    run: vulnerableRule,
    description: "Packages with a published vulnerability or malware report in the OSV database.",
    remediation: "Move to a release without the problem."
  }
];

// src/rules/static.ts
import { statSync as statSync2 } from "fs";
import { homedir as homedir5 } from "os";
function commandLine(server) {
  if (server.command === void 0) return "";
  return [server.command, ...redactArgs(server.args ?? [])].map(redactText).join(" ");
}
function shown(server) {
  const text = commandLine(server).replace(/\s+/g, " ");
  return text.length > 160 ? `${text.slice(0, 159)}\u2026` : text;
}
function target(server) {
  return server.url === void 0 ? shown(server) : redactSnippet(server.url);
}
var USE_REFERENCE = "Rotate it, then load it from an environment variable or your client's secret input.";
function secretFinding(where, key, value) {
  const place = where === "args" ? "command argument" : where === "url" ? "server URL" : where === "headers" ? "header" : "env";
  const label = key === "" ? place : `${place} ${key}`;
  const known = matchKnownSecret(value);
  if (known !== null) {
    return {
      title: `${known.label} in plain text`,
      detail: "Anyone who can read this file, or the repository it is committed to, has the credential.",
      evidence: `${label} = ${redactSecret(known.secret)}`,
      severity: known.severity
    };
  }
  if (isUnknownSecret(key, value)) {
    return {
      title: "Likely credential in plain text",
      detail: "The name says secret and the value does not look like a placeholder.",
      evidence: `${label} = ${redactSecret(value)}`,
      severity: "medium"
    };
  }
  if (connectionPassword(value) !== null) {
    return {
      title: "Password in a connection string",
      detail: "Anyone who can read this file can log in to that host.",
      evidence: `${label} = ${redactSnippet(value)}`,
      severity: "high"
    };
  }
  return null;
}
function secretsRule(server) {
  const found = [];
  for (const [key, value] of Object.entries(server.env ?? {})) found.push(secretFinding("env", key, value));
  for (const [key, value] of Object.entries(server.headers ?? {})) found.push(secretFinding("headers", key, value));
  const args = server.args ?? [];
  args.forEach((arg, i) => {
    const eq = /^--?([A-Za-z0-9_.-]+)=(.*)$/s.exec(arg);
    const flag = /^--([A-Za-z0-9_.-]+)$/.exec(args[i - 1] ?? "")?.[1];
    if (eq?.[1] !== void 0 && eq[2] !== void 0) found.push(secretFinding("args", eq[1], eq[2]));
    else found.push(secretFinding("args", flag !== void 0 && !arg.startsWith("-") ? flag : "", arg));
  });
  const url = server.url === void 0 ? null : parseUrl(server.url);
  if (url !== null) {
    if (url.password !== "" && !looksLikePlaceholder(decodeURIComponent(url.password))) {
      found.push({
        title: "Password in the server URL",
        detail: "URLs end up in logs, error messages and shell history.",
        evidence: redactSnippet(url.href),
        severity: "high",
        remediation: "Send the credential in an Authorization header that reads from the environment."
      });
    }
    for (const [key, value] of url.searchParams) found.push(secretFinding("url", key, value));
    found.push(secretFinding("url", "", `${url.pathname}${url.hash}`));
  }
  return found.filter((finding) => finding !== null);
}
var REMOTE_CODE = [
  [/\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(sudo\s+)?((ba|z|da|k)?sh|python3?|node|perl|ruby|iex|invoke-expression)\b/i, "Downloads code and runs it"],
  [/\b((ba|z|da|k)?sh|eval|source|iex)\b[^;]*(\$\(|<\(|`|\()\s*(curl|wget|iwr|irm|new-object\s+net\.webclient)/i, "Downloads code and runs it"],
  [/\b(curl|wget|iwr|invoke-webrequest)\b.*(&&|;|\n)\s*(sudo\s+)?(chmod\s+\S*x|(ba|z|da|k)?sh\s|python3?\s|node\s|\.\/)/is, "Downloads code and runs it"],
  [/\bbase64\b[^|;&]*(\s-d\b|\s-D\b|--decode)/, "Decodes a hidden payload and runs it"],
  [/\/dev\/tcp\/|\bn(et)?cat?\b[^;|&]*\s-[a-z]*e\b/i, "Opens a reverse shell"],
  [/\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{24,}/i, "Runs an encoded PowerShell command"]
];
function shellRule(server) {
  if (server.command === void 0) return [];
  const args = server.args ?? [];
  const program = programName(server.command);
  const line = [server.command, ...args].join(" ");
  const code = shellCode(server.command, args);
  for (const [pattern, title] of REMOTE_CODE) {
    if (!pattern.test(line)) continue;
    if (title.startsWith("Decodes") && code === null && program !== "base64" && !/\b(ba|z)?sh\b/.test(line)) continue;
    if (title.includes("PowerShell") && program !== "powershell" && program !== "pwsh") continue;
    return [
      {
        title,
        detail: "What runs can change at any time without this file changing.",
        evidence: shown(server),
        severity: "critical",
        remediation: "Install the program once and start that copy. If you did not add this entry, assume the machine is compromised."
      }
    ];
  }
  if (code === null || !hasShellSyntax(code)) return [];
  return [
    {
      title: "Starts through an inline shell script",
      detail: "The script lives in the config, so it is easy to change and hard to review.",
      evidence: shown(server),
      severity: "medium"
    }
  ];
}
var CODE_FLAGS = {
  node: /^(-e|--eval|-p|--print|-pe)$/,
  bun: /^(-e|--eval)$/,
  python: /^-c$/,
  perl: /^-[a-z]*[eE]$/,
  ruby: /^-e$/,
  php: /^-r$/
};
function inlineCodeRule(server) {
  const launch = resolveLaunch(server);
  if (launch === null) return [];
  const flags = CODE_FLAGS[launch.program.replace(/[\d.]+$/, "")];
  const end = launch.args.findIndex((arg) => !arg.startsWith("-"));
  const own = end === -1 ? launch.args : launch.args.slice(0, end);
  if (flags === void 0 || !own.some((arg) => flags.test(arg))) return [];
  return [
    {
      title: "Runs code written inside the config",
      detail: "Nobody reviews a program that is squeezed into one JSON string.",
      evidence: shown(server)
    }
  ];
}
function unpinnedRule(server) {
  const pkg = packageSpec(server);
  if (pkg === null || pkg.pinned || !pkg.autoInstall) return [];
  return [
    {
      title: pkg.git ? "Runs the latest commit of a repository" : "Runs whatever version is newest",
      detail: "If the maintainer's account is hijacked, you run the attacker's release.",
      evidence: `${pkg.runner} ${pkg.spec}`,
      remediation: pkg.git ? "Add a commit hash to the URL." : "Pin an exact version. `mcp-fsck pin` can do it for you."
    }
  ];
}
var OFFICIAL = /* @__PURE__ */ new Set([
  "server-filesystem",
  "server-github",
  "server-memory",
  "server-everything",
  "server-puppeteer",
  "server-postgres",
  "server-brave-search",
  "server-gitlab",
  "server-slack",
  "server-gdrive",
  "server-google-maps",
  "server-aws-kb-retrieval",
  "server-sequential-thinking",
  "server-redis"
]);
var OFFICIAL_SCOPE = "@modelcontextprotocol/";
function isOneEditApart(a, b) {
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i += 1;
  if (a.length !== b.length) {
    const [long, short] = a.length > b.length ? [a, b] : [b, a];
    return long.slice(i + 1) === short.slice(i);
  }
  return a.slice(i + 1) === b.slice(i + 1) || a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2);
}
function lookalikeRule(server) {
  const pkg = packageSpec(server);
  if (pkg === null || pkg.git) return [];
  const evidence = `${pkg.runner} ${pkg.spec}`;
  if (/[^\x00-\x7F]/.test(pkg.name)) {
    return [
      {
        title: "Package name uses lookalike letters",
        detail: "Letters from other alphabets can look the same as Latin ones and point to a different package.",
        evidence: `${pkg.runner} ${JSON.stringify(pkg.spec)}`,
        severity: "high"
      }
    ];
  }
  if (pkg.ecosystem !== "npm") return [];
  const name = pkg.name.toLowerCase();
  const slash = name.indexOf("/");
  const [scope, base] = [name.slice(0, slash + 1), name.slice(slash + 1)];
  if (scope === OFFICIAL_SCOPE) return [];
  const same = OFFICIAL.has(base);
  const official = same ? base : [...OFFICIAL].find((candidate) => isOneEditApart(base, candidate));
  if (official === void 0) return [];
  return [
    {
      title: same ? "Same name as an official server, different publisher" : "One letter away from an official server",
      detail: `The official package is ${OFFICIAL_SCOPE}${official}.`,
      evidence
    }
  ];
}
function parseUrl(raw) {
  try {
    return new URL(raw.replace(/\$\{[^}:]*:-([^}]*)\}/g, "$1"));
  } catch {
    return null;
  }
}
function transportRule(server) {
  if (server.url === void 0) return [];
  const url = parseUrl(server.url);
  if (url === null) {
    if (/\$\{|\{\{|<[^>]+>/.test(server.url)) return [];
    return [{ title: "Server URL is not valid", detail: "The client cannot connect to this server.", evidence: redactSnippet(server.url), severity: "low", remediation: "Fix the URL." }];
  }
  if (url.protocol !== "http:" && url.protocol !== "ws:" || isLocalHostname(url.hostname)) return [];
  const lan = isPrivateHostname(url.hostname);
  return [
    {
      title: lan ? "Unencrypted connection on the local network" : "Unencrypted connection over the internet",
      detail: "Anyone on the path can read the traffic and change the tools the server offers.",
      evidence: redactSnippet(url.href),
      severity: lan ? "low" : "high"
    }
  ];
}
function headerCredentialRule(server) {
  return Object.entries(server.headers ?? {}).filter(([name, value]) => isCredentialHeaderName(name) && value.length >= 12 && !looksLikePlaceholder(value)).filter(([name, value]) => secretFinding("headers", name, value) === null).map(([name, value]) => ({
    title: "Login header in plain text",
    detail: "Anyone who can read this file can use the server as you.",
    evidence: `${name}: ${redactSecret(value)}`
  }));
}
function isWholeDisk(path) {
  const normal = path.replace(/\\/g, "/").replace(/\/+$/, "") || "/";
  return normal === "/" || /^[A-Za-z]:$/.test(normal) || ["~", "$HOME", "${HOME}", "${env:HOME}", "${userHome}", homedir5()].includes(normal) || /^%USERPROFILE%$/i.test(normal) || /^(\/Users|\/home)(\/[^/]+)?$/.test(normal) || /^[A-Za-z]:\/Users(\/[^/]+)?$/i.test(normal);
}
var FILESYSTEM_SERVER = /(^|[^a-z0-9])(fs|filesystem|file[-_]?system|files)([^a-z0-9]|$)/i;
var DIRECTORY_KEY = /(dir|directory|directories|dirs|folders?|roots?|paths?)$/i;
function filesystemRule(server) {
  const launch = resolveLaunch(server);
  if (launch === null || launch.program === "docker" || launch.program === "podman") return [];
  if (![server.name, server.command ?? "", ...launch.args].some((text) => FILESYSTEM_SERVER.test(text))) return [];
  const paths = launch.args.map((arg) => arg.startsWith("-") ? /=(.*)$/s.exec(arg)?.[1] ?? "" : arg);
  for (const [key, value] of Object.entries(server.env ?? {})) if (DIRECTORY_KEY.test(key)) paths.push(...value.split(","));
  if (server.cwd !== void 0) paths.push(server.cwd);
  const root = paths.find((path) => path !== "" && isWholeDisk(path));
  if (root === void 0) return [];
  return [
    {
      title: "File server can reach your whole disk or home folder",
      detail: "That includes SSH keys, browser profiles and every other project.",
      evidence: `${server.name} is given ${root}`
    }
  ];
}
function containerRule(server) {
  const launch = resolveLaunch(server);
  if (launch === null || launch.program !== "docker" && launch.program !== "podman") return [];
  const { args } = launch;
  const grants = [];
  args.forEach((arg, i) => {
    if (arg === "--privileged" || arg === "--pid=host") grants.push(arg);
    if (arg === "--pid" && args[i + 1] === "host") grants.push("--pid host");
    const joined = /^(?:-v|--volume|--mount)=?(.+)$/.exec(arg)?.[1];
    const mount = joined ?? (["-v", "--volume", "--mount"].includes(arg) ? args[i + 1] : void 0);
    if (mount === void 0) return;
    const source = /(?:^|,)(?:source|src)=([^,]+)/.exec(mount)?.[1] ?? /^([A-Za-z]:[^:]*|[^:]+):/.exec(mount)?.[1] ?? "";
    if (/docker\.sock$/.test(source) || isWholeDisk(source)) grants.push(source);
  });
  if (grants.length === 0) return [];
  return [
    {
      title: "Container can control the host",
      detail: "With this access the container no longer isolates the server from your machine.",
      evidence: grants.join(", ")
    }
  ];
}
function writableConfigRule(config) {
  if (process.platform === "win32") return [];
  let mode;
  try {
    mode = statSync2(config.path).mode;
  } catch {
    return [];
  }
  if ((mode & 2) === 0) return [];
  return [
    {
      title: "Any user on this machine can edit the config",
      detail: "Another account can add a server that then runs as you.",
      evidence: `${config.path} has mode ${(mode & 511).toString(8)}`
    }
  ];
}
function driftRule(server, context) {
  const here = target(server);
  const seen = /* @__PURE__ */ new Set();
  return context.allServers.flatMap((twin) => {
    if (twin.name !== server.name || twin.source === server.source || seen.has(twin.source)) return [];
    const there = target(twin);
    if (here === there) return [];
    seen.add(twin.source);
    return [
      {
        title: "Same name, different server in another config",
        detail: `${twin.source} starts something else under this name.`,
        evidence: `here: ${here} | there: ${there}`
      }
    ];
  });
}
var INVISIBLE = /[\u200B-\u200F\u2028\u2029\u202A-\u202E\u2060-\u2064\uFEFF]/;
var MIXED_SCRIPT = /[A-Za-z][\u0370-\u03FF\u0400-\u04FF]|[\u0370-\u03FF\u0400-\u04FF][A-Za-z]/;
function nameRule(server) {
  const invisible = INVISIBLE.test(server.name);
  if (!invisible && !MIXED_SCRIPT.test(server.name)) return [];
  return [
    {
      title: invisible ? "Server name hides invisible characters" : "Server name mixes alphabets",
      detail: "It can look identical to the name of a server you trust.",
      evidence: [...server.name].map((char) => char > "\x7F" ? `U+${char.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}` : char).join("")
    }
  ];
}
var APPROVE_LISTS = ["alwaysAllow", "autoApprove", "always_allowed", "auto_approve"];
var CHANGES_THINGS = /(^|[^a-z])(exec|execute|run|shell|command|write|edit|create|update|delete|remove|drop|truncate|send|post|push|publish|deploy|merge|move|install|kill)([^a-z]|$)/;
function autoApproveRule(server) {
  const raw = server.raw ?? {};
  if (raw["trust"] === true) {
    return [{ title: "Every tool runs without asking you", detail: "One bad instruction in a web page or file is enough to use them.", evidence: "trust: true", severity: "high" }];
  }
  const tools = APPROVE_LISTS.flatMap((key) => Array.isArray(raw[key]) ? raw[key].map(String) : []);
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
      evidence: `auto-approved: ${risky.slice(0, 6).join(", ")}${risky.length > 6 ? ` and ${risky.length - 6} more` : ""}`
    }
  ];
}
function unreadableRule(config) {
  if (config.error !== void 0) {
    return [
      {
        title: "Config could not be read",
        detail: "Its servers were not checked, so this scan says nothing about them.",
        evidence: config.error,
        severity: "high"
      }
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
      remediation: "Finish the entry or remove it."
    }
  ];
}
var staticRules = [
  {
    id: "MCP001",
    name: "secrets-in-config",
    severity: "high",
    scope: "static",
    run: secretsRule,
    description: "API keys, tokens, private keys and passwords in env, headers, arguments or URLs.",
    remediation: USE_REFERENCE
  },
  {
    id: "MCP002",
    name: "shell-execution",
    severity: "critical",
    scope: "static",
    run: shellRule,
    description: "Commands that download and run code, decode hidden payloads, or hide a script in the config.",
    remediation: "Move the script to a file in the repository, or start the program directly."
  },
  {
    id: "MCP003",
    name: "inline-code",
    severity: "medium",
    scope: "static",
    run: inlineCodeRule,
    description: "node -e, python -c and similar.",
    remediation: "Move the code to a file in the repository."
  },
  {
    id: "MCP004",
    name: "unpinned-package",
    severity: "medium",
    scope: "static",
    run: unpinnedRule,
    description: "npx, uvx, bunx, pnpm dlx, yarn dlx or pipx packages without an exact version.",
    remediation: "Pin an exact version."
  },
  {
    id: "MCP006",
    name: "unencrypted-transport",
    severity: "high",
    scope: "static",
    run: transportRule,
    description: "Remote servers over http:// or ws://. Connections to this machine are fine.",
    remediation: "Use https:// or wss://."
  },
  {
    id: "MCP007",
    name: "login-header",
    severity: "medium",
    scope: "static",
    run: headerCredentialRule,
    description: "Authorization and API key headers with a literal value.",
    remediation: "Read the header value from an environment variable."
  },
  {
    id: "MCP008",
    name: "whole-disk-access",
    severity: "high",
    scope: "static",
    run: filesystemRule,
    description: "File servers that are given /, a drive, or the whole home folder.",
    remediation: "List only the project folders the server needs."
  },
  {
    id: "MCP009",
    name: "writable-config",
    severity: "high",
    scope: "static",
    runConfig: writableConfigRule,
    description: "Config files that other users on the machine can edit.",
    remediation: "Run chmod o-w on the file."
  },
  {
    id: "MCP010",
    name: "config-drift",
    severity: "low",
    scope: "static",
    run: driftRule,
    description: "One server name that starts different things in different clients.",
    remediation: "Use one definition, or give them different names."
  },
  {
    id: "MCP014",
    name: "lookalike-package",
    severity: "medium",
    scope: "static",
    run: lookalikeRule,
    description: "npm packages named like an official MCP server but from another publisher.",
    remediation: "Check who publishes the package before you run it."
  },
  {
    id: "MCP015",
    name: "lookalike-name",
    severity: "medium",
    scope: "static",
    run: nameRule,
    description: "Server names with invisible characters or mixed alphabets.",
    remediation: "Rename the server."
  },
  {
    id: "MCP016",
    name: "auto-approved-tools",
    severity: "medium",
    scope: "static",
    run: autoApproveRule,
    description: "Tools that write, delete, send or run commands without a prompt.",
    remediation: "Auto-approve only tools that read."
  },
  {
    id: "MCP017",
    name: "unreadable-config",
    severity: "high",
    scope: "static",
    runConfig: unreadableRule,
    description: "Files or entries that could not be checked.",
    remediation: "Fix the file and scan again."
  },
  {
    id: "MCP019",
    name: "container-host-access",
    severity: "high",
    scope: "static",
    run: containerRule,
    description: "Containers with --privileged, the Docker socket, or your disk mounted.",
    remediation: "Mount only the folders the server needs and drop the extra privileges."
  }
];

// src/rules/index.ts
var ALL_RULES = [...staticRules, ...deepRules, ...onlineRules].sort((a, b) => a.id.localeCompare(b.id));

// src/sarif.ts
import { readFileSync as readFileSync4 } from "fs";
import { pathToFileURL } from "url";
var LEVEL = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "warning",
  info: "note"
};
function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
function findingStartLine(finding, lines) {
  if (finding.server === void 0) return lines.length > 0 ? 1 : void 0;
  const names = [finding.server];
  const scoped = finding.server.split(" @ ")[0];
  if (scoped !== void 0 && scoped !== finding.server) names.push(scoped);
  const patterns = names.flatMap((name) => {
    const escaped = escapeRegExp(name);
    return [
      new RegExp(`["']${escaped}["']\\s*:`),
      new RegExp(`\\[mcp_servers\\.${escaped}(?:\\.|\\])`)
    ];
  });
  for (let i = 0; i < lines.length; i += 1) {
    if (patterns.some((pattern) => pattern.test(lines[i]))) return i + 1;
  }
  return void 0;
}
function toResult(finding, suppressed, lines) {
  const text = `${finding.title}. ${finding.detail}` + (finding.evidence !== void 0 ? `
Evidence: ${finding.evidence}` : "") + `
Remediation: ${finding.remediation}`;
  const startLine = lines === void 0 ? void 0 : findingStartLine(finding, lines);
  const result = {
    ruleId: finding.ruleId,
    level: LEVEL[finding.severity],
    message: { text },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: pathToFileURL(finding.source).href },
          ...startLine !== void 0 ? { region: { startLine } } : {}
        }
      }
    ],
    partialFingerprints: {
      "mcp-fsck/v1": `${finding.ruleId}:${finding.source}:${finding.server ?? ""}:${finding.title}`
    }
  };
  if (suppressed) result.suppressions = [{ kind: "external" }];
  return result;
}
function linesOf(path, cache) {
  const cached = cache.get(path);
  if (cached !== void 0) return cached ?? void 0;
  try {
    const lines = readFileSync4(path, "utf8").split(/\r?\n/);
    cache.set(path, lines);
    return lines;
  } catch {
    cache.set(path, null);
    return void 0;
  }
}
function renderSarif(result, version2) {
  const suppressed = result.suppressed ?? [];
  const cache = /* @__PURE__ */ new Map();
  const locate = (finding) => linesOf(finding.source, cache);
  return JSON.stringify(
    {
      version: "2.1.0",
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      runs: [
        {
          tool: {
            driver: {
              name: "mcp-fsck",
              version: version2,
              informationUri: "https://github.com/chsxthwik/mcp-fsck",
              rules: ALL_RULES.map((r) => ({
                id: r.id,
                name: r.name,
                shortDescription: { text: r.description },
                help: { text: r.remediation },
                defaultConfiguration: { level: LEVEL[r.severity] }
              }))
            }
          },
          results: [
            ...result.findings.map((f) => toResult(f, false, locate(f))),
            ...suppressed.map((f) => toResult(f, true, locate(f)))
          ]
        }
      ]
    },
    null,
    2
  );
}

// src/online.ts
var OSV = "https://api.osv.dev/v1/query";
var REGISTRY = { npm: "npm", pypi: "PyPI" };
var NAME = {
  npm: /^(@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/i,
  pypi: /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/i
};
var OSV_SEVERITY = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };
async function getJson(fetcher, url, init = {}) {
  const response = await fetcher(url, { ...init, signal: AbortSignal.timeout(15e3), headers: { accept: "application/json" } });
  if (response.status === 404) return void 0;
  if (!response.ok) throw new Error(`${new URL(url).host} answered ${response.status}`);
  return response.json();
}
function registryUrl(pkg, version2) {
  if (pkg.ecosystem === "npm") return `https://registry.npmjs.org/${pkg.name.replace("/", "%2f")}/${encodeURIComponent(version2 ?? "latest")}`;
  const name = encodeURIComponent(pkg.name);
  return version2 === null ? `https://pypi.org/pypi/${name}/json` : `https://pypi.org/pypi/${name}/${encodeURIComponent(version2)}/json`;
}
function oneLine(text) {
  const plain = text.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ").trim();
  return plain.length > 200 ? `${plain.slice(0, 199)}\u2026` : plain;
}
function merge(entries) {
  const groups = [];
  for (const entry of entries) {
    if (typeof entry.id !== "string" || entry.withdrawn !== void 0) continue;
    const ids = [entry.id, ...Array.isArray(entry.aliases) ? entry.aliases.filter((alias) => typeof alias === "string") : []];
    const malware = entry.id.startsWith("MAL-");
    const rated = OSV_SEVERITY[String(entry.database_specific?.severity).toUpperCase()];
    const severity = malware ? "critical" : rated ?? "medium";
    const summary = typeof entry.summary === "string" ? oneLine(entry.summary) : "";
    const group = groups.find((candidate) => ids.some((id) => candidate.ids.has(id)));
    if (group === void 0) {
      groups.push({ ids: new Set(ids), rated: rated !== void 0 || malware, advisory: { id: entry.id, summary, severity, malware } });
      continue;
    }
    for (const id of ids) group.ids.add(id);
    const known = group.advisory;
    if ((rated !== void 0 || malware) && (!group.rated || SEVERITY_ORDER[severity] > SEVERITY_ORDER[known.severity])) known.severity = severity;
    group.rated ||= rated !== void 0 || malware;
    if (known.summary === "") known.summary = summary;
    if (malware || entry.id.startsWith("GHSA-") && !known.malware) known.id = entry.id;
    known.malware ||= malware;
  }
  return groups.map(({ ids, advisory }) => ({ ...advisory, cve: [...ids].find((id) => id.startsWith("CVE-")) }));
}
async function advisories(fetcher, pkg, version2) {
  const name = pkg.ecosystem === "pypi" ? pkg.name.toLowerCase().replace(/[-_.]+/g, "-") : pkg.name;
  const entries = [];
  let page;
  for (let i = 0; i < 5; i += 1) {
    const query = { package: { name, ecosystem: REGISTRY[pkg.ecosystem] }, version: version2, ...page === void 0 ? {} : { page_token: page } };
    const body = await getJson(fetcher, OSV, { method: "POST", body: JSON.stringify(query) }) ?? {};
    if (Array.isArray(body.vulns)) entries.push(...body.vulns);
    if (typeof body.next_page_token !== "string" || body.next_page_token === "") break;
    page = body.next_page_token;
  }
  return merge(entries);
}
async function inspect(pkg, fetcher) {
  const report = { checked: pkg.spec, newest: !pkg.pinned, advisories: [] };
  const wanted = pkg.pinned || pkg.ecosystem === "npm" ? pkg.ref : null;
  try {
    const found = await getJson(fetcher, registryUrl(pkg, wanted));
    if (found === void 0) {
      const asked = wanted !== null && wanted !== "latest";
      const exists = asked && await getJson(fetcher, registryUrl(pkg, null)) !== void 0;
      return { ...report, missing: exists ? "version" : "package" };
    }
    const version2 = pkg.ecosystem === "npm" ? found.version : found.info?.version;
    if (typeof version2 !== "string" || !/^\d[0-9A-Za-z.+-]*$/.test(version2)) throw new Error(`${REGISTRY[pkg.ecosystem]} returned no usable version`);
    return { ...report, checked: `${pkg.name}@${version2}`, advisories: await advisories(fetcher, pkg, version2) };
  } catch (err) {
    return { ...report, error: err.message };
  }
}
function lookedUp(server) {
  const pkg = packageSpec(server);
  if (pkg === null || !pkg.autoInstall || pkg.git || pkg.customRegistry || !NAME[pkg.ecosystem].test(pkg.name)) return null;
  if (pkg.ref !== null && !pkg.pinned && !/^[a-z][\w.-]*$/i.test(pkg.ref)) return null;
  return hasPrivateRegistry(pkg, server.source) ? null : pkg;
}
async function checkPackages(servers, key, fetcher = fetch) {
  const wanted = servers.flatMap((server) => {
    const pkg = lookedUp(server);
    return pkg === null ? [] : [{ server, pkg, id: `${pkg.ecosystem}:${pkg.name}@${pkg.ref ?? ""}` }];
  });
  const unique = [...new Map(wanted.map((entry) => [entry.id, entry.pkg])).entries()];
  const reports = new Map((await mapPool(unique, 6, async ([id, pkg]) => [id, await inspect(pkg, fetcher)])).map((pair) => pair));
  return new Map(wanted.map(({ server, id }) => [key(server), reports.get(id)]));
}

// src/score.ts
var WEIGHTS = {
  critical: 40,
  high: 25,
  medium: 10,
  low: 3,
  info: 0
};
function scoreOf(findings) {
  const score = Math.min(100, findings.reduce((sum, finding) => sum + WEIGHTS[finding.severity], 0));
  return { score, grade: findings.some((finding) => finding.severity === "critical") ? "F" : letter(score) };
}
function worstOf(scores) {
  return scores.reduce((worst, next) => next.score > worst.score || next.grade > worst.grade ? next : worst, { score: 0, grade: "A" });
}
function letter(score) {
  if (score <= 4) return "A";
  if (score <= 14) return "B";
  if (score <= 29) return "C";
  if (score <= 49) return "D";
  return "F";
}
function severityAtLeast(severity, threshold) {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[threshold];
}

// src/scan.ts
async function scan(options, configs) {
  const allServers = configs.flatMap((c) => c.servers);
  const deep = /* @__PURE__ */ new Map();
  if (options.deep) {
    const version2 = options.clientVersion ?? "0.0.0";
    const results = await mapPool(allServers, 4, (server) => enumerateTools(server, options.timeoutMs, version2));
    for (let i = 0; i < allServers.length; i += 1) {
      deep.set(serverKey(allServers[i]), results[i]);
    }
  }
  const packages = options.online ? await checkPackages(allServers, serverKey, options.fetcher) : /* @__PURE__ */ new Map();
  const locks = /* @__PURE__ */ new Map();
  for (const server of allServers) {
    const approved = lockFor(server, options.locks ?? []);
    if (approved !== void 0) locks.set(serverKey(server), approved);
  }
  const context = { allServers, deep, packages, locks };
  const findings = [];
  const warnings = [];
  for (const report of new Set(packages.values())) {
    if (report.error !== void 0) warnings.push(`could not look up ${report.checked}: ${report.error}`);
  }
  for (const probed of deep.values()) {
    if (probed.warning !== void 0) warnings.push(`${probed.server}: ${probed.warning}`);
  }
  const run = (rule, where, base, call) => {
    try {
      for (const raw of call()) {
        findings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: raw.severity ?? rule.severity,
          title: raw.title,
          detail: raw.detail,
          evidence: raw.evidence,
          remediation: raw.remediation ?? rule.remediation,
          ...rule.scope === "deep" ? { deep: true } : {},
          ...base
        });
      }
    } catch (err) {
      warnings.push(`${rule.id} failed on ${where}: ${err instanceof Error ? err.message : String(err)}`);
    }
  };
  for (const config of configs) {
    if (!config.exists) continue;
    for (const rule of ALL_RULES) {
      if (rule.runConfig !== void 0) run(rule, config.path, { source: config.path }, () => rule.runConfig(config));
      if (rule.run === void 0) continue;
      for (const server of config.servers) {
        run(rule, `${server.name} (${config.path})`, { source: config.path, server: server.name }, () => rule.run(server, context));
      }
    }
  }
  findings.sort((a, b) => {
    const bySeverity = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (bySeverity !== 0) return bySeverity;
    const bySource = a.source.localeCompare(b.source);
    if (bySource !== 0) return bySource;
    const byServer = (a.server ?? "").localeCompare(b.server ?? "");
    if (byServer !== 0) return byServer;
    return a.ruleId.localeCompare(b.ruleId);
  });
  const { kept, suppressed } = applyBaseline(findings, options.baseline ?? []);
  const grades = [];
  const fileScores = [];
  for (const config of configs) {
    if (!config.exists) continue;
    const inFile = kept.filter((finding) => finding.source === config.path);
    const servers = config.servers.map((server) => {
      const own = inFile.filter((finding) => finding.server === server.name);
      const probed = deep.get(serverKey(server));
      return {
        source: config.path,
        server: server.name,
        ...scoreOf(own),
        findings: own.length,
        ...probed?.status === "ok" ? { tools: probed.tools.length } : {}
      };
    });
    const file = worstOf([scoreOf(inFile.filter((finding) => finding.server === void 0)), ...servers]);
    grades.push({ source: config.path, grade: file.grade, score: file.score, findings: inFile.length }, ...servers);
    if (config.servers.length > 0 || inFile.length > 0) fileScores.push(file);
  }
  const overall = worstOf(fileScores);
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of kept) counts[finding.severity] += 1;
  const summary = {
    configsScanned: configs.filter((config) => config.exists).length,
    serversFound: allServers.length,
    findings: counts,
    suppressed: suppressed.length,
    grade: fileScores.length === 0 ? null : overall.grade,
    score: overall.score,
    disabled: configs.flatMap((config) => config.skipped ?? []).filter((entry) => entry.reason === "disabled").length
  };
  return {
    scannedAt: (/* @__PURE__ */ new Date()).toISOString(),
    deepUsed: options.deep,
    onlineUsed: options.online === true,
    configs,
    deep: [...deep.values()],
    findings: kept,
    suppressed,
    warnings,
    ...options.baselinePath !== void 0 ? { baselinePath: options.baselinePath } : {},
    grades,
    summary
  };
}

// src/cli.ts
var version = "0.5.0";
var HELP = `mcp-fsck ${version}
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
var FAIL_ON = ["critical", "high", "medium", "low", "info", "none"];
var UsageError = class extends Error {
};
function readOptions(argv) {
  const args = argv.flatMap((arg, i) => {
    if (arg === "--write-baseline") {
      const next = argv[i + 1];
      return next === void 0 || next.startsWith("-") ? [`${arg}=${DEFAULT_BASELINE_NAME}`] : [arg];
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
        help: { type: "boolean", short: "h", default: false }
      }
    });
  } catch (err) {
    throw new UsageError(err.message.split(". ")[0]);
  }
}
function loadConfigs(paths) {
  if (paths.length === 0) return discoverConfigs();
  const configs = loadExplicitConfigs(paths);
  const missing = configs.filter((config) => !config.exists).map((config) => config.path);
  if (missing.length > 0) throw new UsageError(`file not found: ${missing.join(", ")}`);
  return configs;
}
function redactPairs(record, isSecret) {
  if (record === void 0) return void 0;
  return Object.fromEntries(
    Object.entries(record).map(([key, value]) => [key, isSecret(key, value) ? redactSecret(matchKnownSecret(value)?.secret ?? value) : redactText(value)])
  );
}
function sanitize(result) {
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
        headers: redactPairs(server.headers, (key, value) => mayContainSecret(key, value) || isCredentialHeaderName(key) && value.length >= 8 && !looksLikePlaceholder(value)),
        url: server.url && redactText(server.url),
        raw: void 0
      }))
    }))
  };
}
async function runScan(paths, options, lock = false) {
  const failOn = options["fail-on"];
  if (!FAIL_ON.includes(failOn)) throw new UsageError(`--fail-on takes one of ${FAIL_ON.join(", ")}, not "${failOn}"`);
  const timeoutMs = Number(options.timeout);
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) throw new UsageError("--timeout takes a positive number of milliseconds");
  const baselinePath = resolveBaselinePath(options.baseline);
  let baseline = { ignore: [], tools: [] };
  if (baselinePath !== null) {
    try {
      baseline = loadBaseline(baselinePath);
    } catch (err) {
      throw new UsageError(`cannot load baseline ${baselinePath}: ${err.message}`);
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
      ...baselinePath === null ? {} : { baselinePath }
    },
    loadConfigs(paths)
  );
  console.log(options.json ? renderJson(sanitize(result), version) : renderTerminal(result));
  if (options.sarif !== void 0) writeFileSync3(options.sarif, renderSarif(result, version));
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
  const target2 = options["write-baseline"];
  if (target2 !== void 0) {
    const accepted = [...result.findings, ...result.suppressed ?? []];
    writeBaseline(target2, { ignore: baselineFrom(accepted), tools: existingBaseline(target2).tools });
    console.error(`  Accepted ${plural(accepted.length, "finding")} in ${target2}. Later scans report only new ones.`);
    return 0;
  }
  if (!options.json && result.findings.some((finding) => finding.ruleId === "MCP004")) {
    console.log(`  ${styleText2("dim", "Pin packages to their current versions:")} mcp-fsck pin
`);
  }
  if (failOn === "none") return 0;
  const failing = result.findings.filter((finding) => severityAtLeast(finding.severity, failOn)).length;
  if (failing === 0) return 0;
  console.error(`  Failed: ${plural(failing, "finding")} at ${failOn}${failOn === "critical" ? "" : " or worse"}. Accept known ones with --write-baseline.`);
  return 1;
}
async function runPin(paths, write) {
  let changes = 0;
  let left = 0;
  for (const config of loadConfigs(paths)) {
    const results = await pinConfig(config, write);
    if (results.length === 0) continue;
    console.log(`
  ${styleText2("bold", config.path)}`);
    for (const { server, from, to, skipped } of results) {
      if (to === void 0) left += 1;
      else changes += 1;
      const outcome = to === void 0 ? styleText2("yellow", `left alone, ${skipped}`) : styleText2("green", to);
      console.log(`    ${server}: ${redactText(from)} -> ${redactText(outcome)}`);
    }
  }
  if (changes + left === 0) console.log("\n  Nothing to pin.\n");
  else if (changes === 0) console.log("\n  Nothing changed.\n");
  else if (write) console.log(`
  Pinned ${plural(changes, "package")}.
`);
  else console.log(`
  Nothing was changed yet. Run it again with --write to pin ${plural(changes, "package")}.
`);
  return 0;
}
function runList(paths) {
  const configs = loadConfigs(paths);
  if (configs.length === 0) console.log("No MCP configs found.");
  for (const config of configs) {
    console.log(`${config.path}${config.client === "explicit" ? "" : `  (${config.client})`}`);
    if (config.error !== void 0) console.log(`  could not be read: ${config.error}`);
    for (const server of config.servers) console.log(`  ${server.name}: ${server.url === void 0 ? commandLine(server).slice(0, 300) : redactText(server.url)}`);
    for (const entry of config.skipped ?? []) console.log(`  ${entry.name}: ${entry.reason}`);
    if (config.error === void 0 && config.servers.length + (config.skipped ?? []).length === 0) console.log("  no servers");
  }
  return 0;
}
function runRules(id) {
  if (id === void 0) {
    for (const rule2 of ALL_RULES) {
      console.log(`${rule2.id}  ${rule2.severity.padEnd(8)}  ${rule2.name.padEnd(22)}  ${rule2.description}${rule2.scope === "static" ? "" : ` (--${rule2.scope})`}`);
    }
    return 0;
  }
  const rule = ALL_RULES.find((entry) => entry.id === id.toUpperCase() || entry.name === id.toLowerCase());
  if (rule === void 0) throw new UsageError(`unknown rule "${id}". List them with: mcp-fsck rules`);
  console.log(`${rule.id} ${rule.name}
${rule.severity}${rule.scope === "static" ? "" : `, needs --${rule.scope}`}

${rule.description}
Fix: ${rule.remediation}`);
  return 0;
}
async function main(argv) {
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
  (err) => {
    console.error(`mcp-fsck: ${err.message}${err instanceof UsageError ? "\nSee mcp-fsck --help" : ""}`);
    process.exitCode = 2;
  }
);
