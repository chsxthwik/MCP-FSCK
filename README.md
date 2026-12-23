<p align="center">
  <img src="https://raw.githubusercontent.com/chsxthwik/MCP-FSCK/main/docs/mcp-fsck.png" width="820" alt="mcp-fsck checking a Cursor config. The updater server gets an F because it downloads a script and runs it. The files server gets a D because it can reach the whole disk. Two servers get an A.">
</p>

<p align="center">
  <a href="https://github.com/chsxthwik/MCP-FSCK/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/chsxthwik/MCP-FSCK/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Runtime dependencies: 0" src="https://img.shields.io/badge/runtime_dependencies-0-2ea44f">
  <img alt="Node 22.18 or newer" src="https://img.shields.io/badge/node-22.18%2B-2ea44f">
  <a href="https://github.com/chsxthwik/MCP-FSCK/blob/main/LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-2ea44f"></a>
</p>

An MCP server is a program your AI tool starts for you. It runs as you, with your files and your keys.
mcp-fsck reads the configs that list those servers, grades each one from A to F, and tells you what to fix.

## Try it

```bash
npx --allow-git=root github:chsxthwik/MCP-FSCK
```

That finds the configs for Claude, Cursor, VS Code, Codex, Gemini CLI and [others](#where-it-looks) on your machine and in the current project. It only reads files. Nothing is started and nothing is sent anywhere. (npm 12 blocks installs from GitHub unless you pass `--allow-git=root`.)

## Install

mcp-fsck is one JavaScript file with no dependencies. It needs Node 22.18 or newer and nothing else. It is published here on GitHub only. **It is not on npm, so a package called `mcp-fsck` there is not this project.**

Download the file from the [latest release](https://github.com/chsxthwik/MCP-FSCK/releases/latest):

```bash
curl -fsSLO https://github.com/chsxthwik/MCP-FSCK/releases/latest/download/mcp-fsck.js
node mcp-fsck.js
```

Each release is built by this repository's own workflow. You can check that with the GitHub CLI:

```bash
gh attestation verify mcp-fsck.js --repo chsxthwik/MCP-FSCK
```

Or install it as a command:

```bash
npm install -g --allow-git=root github:chsxthwik/MCP-FSCK#v0.5.0
mcp-fsck
```

## What it catches

| | |
|---|---|
| **Code you never agreed to** | `curl … \| bash`, encoded PowerShell, hidden base64, reverse shells |
| **Packages that can change under you** | `npx`, `uvx`, `bunx`, `pnpm dlx` and `pipx` without an exact version |
| **Keys in plain text** | GitHub, AWS, Anthropic, Slack, Stripe, Figma, Supabase and more, in env, headers, arguments and URLs |
| **Too much access** | File servers given `/` or your home folder, containers with the Docker socket or `--privileged` |
| **Tools that skip the prompt** | `alwaysAllow: ["*"]`, `trust: true`, auto-approved delete and shell tools |
| **Imposters** | Packages named like an official server, names with invisible or lookalike letters |
| **Known-bad packages** (`--online`) | Versions with a published vulnerability, packages removed as malware, names that nobody has registered |
| **Poisoned tools** (`--deep`) | Descriptions that order your agent to read private files or hide things from you |
| **Tools that change later** (`--deep`) | A tool whose text or parameters changed after you approved it |

`mcp-fsck rules` lists every rule, and `mcp-fsck rules MCP008` explains one.

## Fix unpinned packages in one command

`npx -y some-server` takes whatever release is newest when npm fetches it, and `@latest` looks again on every start. If someone takes over that package, you run their code.

```bash
mcp-fsck pin           # shows what would change
mcp-fsck pin --write   # changes it
```

```text
  .cursor/mcp.json
    files: @modelcontextprotocol/server-filesystem -> @modelcontextprotocol/server-filesystem@2.5.0
```

Only the version changes. Comments and formatting stay as they are. It asks npm or PyPI for the current version, and it leaves private registries, version ranges and git sources to you.

## Check packages against known vulnerabilities

```bash
mcp-fsck --online
```

Shortened output:

```text
   F  remote
      CRITICAL This version has a known vulnerability MCP021
               mcp-remote@0.1.15: GHSA-6xpm-ggf7-wc3p (CVE-2025-6514)
               mcp-remote exposed to OS command injection via untrusted MCP server connections

   D  ghost
      HIGH     Package does not exist on npm MCP020
               Anyone can publish a package under this name. This entry would then download it
               and run it.
```

For each package a server downloads, this asks npm or PyPI which version would run and looks that version up in the [OSV database](https://osv.dev). It sends package names and versions, and nothing else from your configs. Private registries, git sources and local paths are skipped.

## Check every pull request

```yaml
# .github/workflows/mcp.yml
name: MCP
on: [pull_request]
permissions:
  contents: read
jobs:
  mcp-fsck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: chsxthwik/MCP-FSCK@v0.5.0
```

Findings are marked on the lines of the pull request and listed in the job summary. No code scanning setup is needed.

| Input | Default | |
|---|---|---|
| `files` | found automatically | Config files to check, one per line |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low`, `info` or `none` |
| `sarif` | | Path for a SARIF report you can upload to GitHub code scanning |
| `online` | `false` | `true` also checks packages for known vulnerabilities |

To pin the action as strictly as it asks you to pin packages, replace `v0.5.0` with that release's commit hash.

With [pre-commit](https://pre-commit.com):

```yaml
- repo: https://github.com/chsxthwik/MCP-FSCK
  rev: v0.5.0
  hooks:
    - id: mcp-fsck
```

## Accept what you already know about

```bash
mcp-fsck --write-baseline
```

This saves the current findings to `.mcp-fsck.json`. Later scans report only new ones. Commit the file to share it, or edit it by hand:

```json
{ "ignore": [{ "rule": "MCP004", "server": "playwright" }] }
```

`rule` is an exact id, `server` is a name or `*`, and `source` is part of the file path. An entry matches when all of its fields match.

## Catch tools that change after you approve them

A server can offer harmless tools on the day you add it and different ones later.

```bash
mcp-fsck lock      # start each server and save a hash of every tool it offers now
mcp-fsck --deep    # later: report tools that changed or were added since then
```

The hashes go into `.mcp-fsck.json`, next to the accepted findings. When a change is fine, run `mcp-fsck lock` again.

## Look at the tools themselves

```bash
mcp-fsck --deep
```

The config only shows how a server starts. `--deep` starts each one, asks for its tool list and checks the text your agent will read, including parameter descriptions. It never calls a tool. It does run the commands in the config, so use it on servers you would start anyway. Servers get basics such as `PATH` and your home folder, plus proxy, certificate and package registry settings. Tokens and other variables in your shell are not passed on.

## Grades

A server's score adds up its findings: critical 40, high 25, medium 10, low 3, info 0.

| A | B | C | D | F |
|---|---|---|---|---|
| 0 to 4 | 5 to 14 | 15 to 29 | 30 to 49 | 50 or more, or anything critical |

A file gets the grade of its worst server, so having many servers does not lower it.

Exit codes are 0 for passed, 1 for a finding at `--fail-on` or worse, and 2 for wrong usage. A config that cannot be read fails the scan, because its servers were never checked. `--json` prints everything for scripts, with credentials masked.

## How well it works

In December 2026 the rules were tuned on 630 public configs from GitHub (954 servers) and 277 snippets from MCP server READMEs.

- 181 of the 630 configs start at least one unpinned package.
- 13 contain what looks like a real credential.
- 18 fail the default check, mostly for credentials or files that are not valid JSON.
- With `--online`, 3 more run a package with a critical published vulnerability or one that npm removed as malware.
- 9 name a package that does not exist on npm. One of those names is free for anyone to register.

Twelve well-known servers, including Playwright, GitHub, Notion and Context7, were also checked with `--deep`. None was reported as poisoned.

It has limits. It reads configs and tool descriptions, not the server's source code, so an A means nothing risky was found in the setup. It does not mean the server is safe. If you see a wrong or missing finding, [open an issue](https://github.com/chsxthwik/MCP-FSCK/issues) with the config and the secrets removed.

## Where it looks

**On your machine:** Claude Desktop, Claude Code and the servers its plugins bring along, Cursor, VS Code (with Insiders, VSCodium and profiles), Visual Studio, Copilot CLI, Windsurf, Antigravity, Kiro, Codex, Gemini CLI, Qwen Code, opencode, Crush, Amp, Factory Droid, Auggie, Zed, Junie, Amazon Q, LM Studio, Continue, Cline, Roo Code and Kilo Code.

**In a project**, from the current folder up to the git root: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.vs/mcp.json`, `.kiro/settings/mcp.json`, `.agents/mcp_config.json`, `.codex/config.toml`, `.gemini/settings.json`, `.qwen/settings.json`, `opencode.json`, `crush.json`, `.amp/settings.json`, `.factory/mcp.json`, `.augment/settings.json`, `.trae/mcp.json`, `.continue/mcpServers/*.json`, `.junie/mcp/mcp.json`, `.amazonq/mcp.json` and `.zed/settings.json`.

YAML configs (Goose, Continue's `config.yaml`) are not read yet.

Anything else: `mcp-fsck path/to/config.json`. Comments, trailing commas and TOML are fine.

## Development

```bash
git clone https://github.com/chsxthwik/MCP-FSCK.git
cd MCP-FSCK
npm install
npm test
```

[Contributing](https://github.com/chsxthwik/MCP-FSCK/blob/main/CONTRIBUTING.md) · [Security policy](https://github.com/chsxthwik/MCP-FSCK/blob/main/SECURITY.md) · [MIT license](https://github.com/chsxthwik/MCP-FSCK/blob/main/LICENSE)
