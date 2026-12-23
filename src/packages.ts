import type { ParsedServer } from "./types.js";

/** What a server really starts, once `cmd /c`, `env A=b` and simple `bash -c "…"` wrappers are removed. */
interface Launch {
  /** lowercase program name without directory or .exe */
  program: string;
  args: string[];
  /** position of `args[0]` in the config's own args, or null when the command was one quoted string */
  offset: number | null;
}

const POSIX_SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const POWERSHELLS = new Set(["powershell", "pwsh"]);
const SHELL_SYNTAX = /[;&|<>`\n]|\$\(/;

export function programName(command: string): string {
  return command.split(/[/\\]/).pop()!.toLowerCase().replace(/\.(exe|cmd|bat)$/, "");
}

export function hasShellSyntax(code: string): boolean {
  return SHELL_SYNTAX.test(code);
}

/** The text a shell will parse as code, or null when no shell parses anything. */
export function shellCode(command: string, args: string[]): string | null {
  const program = programName(command);
  if (POSIX_SHELLS.has(program)) {
    const at = args.findIndex((arg) => /^-[a-z]*c$/.test(arg));
    return at === -1 ? null : (args[at + 1] ?? null);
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
    return at === -1 ? null : (args[at + 1] ?? null);
  }
  return null;
}

export function resolveLaunch(server: ParsedServer): Launch | null {
  if (server.transport !== "stdio" || server.command === undefined) return null;
  let program = programName(server.command);
  let args = server.args ?? [];
  let offset: number | null = 0;
  // Two passes cover `cmd /c env A=b npx …`. Nothing real nests deeper.
  for (let pass = 0; pass < 2; pass += 1) {
    if (program === "env") {
      const at = args.findIndex((arg) => !arg.startsWith("-") && !/^[A-Za-z_]\w*=/.test(arg));
      if (at === -1) break;
      program = programName(args[at]!);
      args = args.slice(at + 1);
      if (offset !== null) offset += at + 1;
      continue;
    }
    if (program !== "cmd" && !POSIX_SHELLS.has(program)) break;
    const code = shellCode(program, args);
    if (code === null || code.trim() === "" || hasShellSyntax(code)) break;
    if (program === "cmd" && args.length > 2) {
      const at = args.findIndex((arg) => /^\/[ck]$/i.test(arg));
      program = programName(args[at + 1]!);
      args = args.slice(at + 2);
      if (offset !== null) offset += at + 2;
      continue;
    }
    const words = code.trim().replace(/^exec\s+/, "").split(/\s+/).map((word) => word.replace(/^(["'])(.*)\1$/, "$2"));
    program = programName(words[0]!);
    args = words.slice(1);
    offset = null;
  }
  return { program, args, offset };
}

/** A registry or git package that a runner downloads and starts. */
export interface PackageSpec {
  ecosystem: "npm" | "pypi";
  runner: string;
  /** as written, for example `@playwright/mcp@latest` */
  spec: string;
  /** without version or extras */
  name: string;
  /** what follows the name, for example `latest`; null when there is none */
  ref: string | null;
  git: boolean;
  /** true when every launch gets the same code */
  pinned: boolean;
  /** true when the runner downloads it without asking */
  autoInstall: boolean;
  /** true for `uvx --from`, which takes `name==1.2.3` instead of `name@1.2.3` */
  fromFlag: boolean;
  /** true when the launch names its own registry */
  customRegistry: boolean;
  /** position in the config's own args, or null when it cannot be edited in place */
  argIndex: number | null;
}

/** program → subcommands that must follow it before it downloads anything */
const RUNNERS: Record<string, { ecosystem: "npm" | "pypi"; subcommands: string[][] }> = {
  npx: { ecosystem: "npm", subcommands: [] },
  pnpx: { ecosystem: "npm", subcommands: [] },
  bunx: { ecosystem: "npm", subcommands: [] },
  bun: { ecosystem: "npm", subcommands: [["x"]] },
  npm: { ecosystem: "npm", subcommands: [["exec"], ["x"]] },
  pnpm: { ecosystem: "npm", subcommands: [["dlx"]] },
  yarn: { ecosystem: "npm", subcommands: [["dlx"]] },
  uvx: { ecosystem: "pypi", subcommands: [] },
  uv: { ecosystem: "pypi", subcommands: [["tool", "run"]] },
  pipx: { ecosystem: "pypi", subcommands: [["run"]] },
};

const VALUE_FLAGS = new Set([
  "--registry", "--cache", "--userconfig", "--prefix", "--cwd", "--workspace", "-w", "--node-arg", "--with",
  "--with-editable", "--with-requirements", "--index", "--index-url", "--default-index", "--extra-index-url",
  "--python", "-p", "--config", "--config-file", "--directory", "--project", "--env-file", "-c", "--call",
]);
const REGISTRY_FLAG = /^--(registry|index|index-url|default-index|extra-index-url)(=|$)/;

const EXACT_NPM = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const EXACT_PYPI = /^\d+(?:\.\d+)*[0-9A-Za-z.+-]*$/;
const COMMIT = /^[0-9a-f]{7,40}$/i;

function isLocalSpec(spec: string): boolean {
  return /^(?:\.{0,2}[/\\]|\.$|~|[A-Za-z]:[/\\]|(?:file|link|workspace|portal|patch):)/i.test(spec);
}

function describeSpec(spec: string, ecosystem: "npm" | "pypi"): { name: string; ref: string | null; git: boolean; pinned: boolean } {
  if (/^(git\+|git:|https?:|ssh:|github:|gitlab:|bitbucket:)/i.test(spec) || (ecosystem === "npm" && /^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec))) {
    const ref = (ecosystem === "npm" ? /#([^#]+)$/ : /@([^@/]+?)(?:#.*)?$/).exec(spec)?.[1] ?? null;
    const archive = /^https?:.*\.(tgz|tar\.gz|whl|zip)$/i.test(spec);
    return { name: spec, ref, git: true, pinned: archive || (ref !== null && COMMIT.test(ref)) };
  }
  if (ecosystem === "npm") {
    const at = spec.indexOf("@", 1);
    const ref = at === -1 ? null : spec.slice(at + 1);
    return { name: at === -1 ? spec : spec.slice(0, at), ref, git: false, pinned: ref !== null && EXACT_NPM.test(ref) };
  }
  const match = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:(==|@)\s*(.+)|([<>~!].+))?$/.exec(spec);
  const ref = match?.[3] ?? match?.[4] ?? null;
  return { name: match?.[1] ?? spec, ref, git: false, pinned: match?.[3] !== undefined && EXACT_PYPI.test(match[3]) };
}

export function packageSpec(server: ParsedServer): PackageSpec | null {
  const launch = resolveLaunch(server);
  if (launch === null) return null;
  const runner = RUNNERS[launch.program];
  if (runner === undefined) return null;
  const { args } = launch;

  let start = 0;
  if (runner.subcommands.length > 0) {
    const words = args.filter((arg) => !arg.startsWith("-"));
    const used = runner.subcommands.find((sub) => sub.every((word, i) => words[i] === word));
    if (used === undefined) return null;
    start = args.indexOf(used.at(-1)!) + 1;
  }

  let index = -1;
  let spec: string | undefined;
  let fromFlag = false;
  const packageFlag = runner.ecosystem === "pypi" ? /^--from(?:=(.*))?$/ : /^(?:-p|--package)(?:=(.*))?$/;
  for (let i = start; i < args.length; i += 1) {
    const arg = args[i]!;
    const named = packageFlag.exec(arg);
    if (named !== null) {
      spec = named[1] ?? args[i + 1];
      // `--from=x` shares its argument with the flag, so it cannot be swapped in place
      index = named[1] === undefined ? i + 1 : -1;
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
  if (spec === undefined || spec === "" || spec.includes("$") || isLocalSpec(spec)) return null;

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
    argIndex: index === -1 || launch.offset === null ? null : launch.offset + index,
  };
}
