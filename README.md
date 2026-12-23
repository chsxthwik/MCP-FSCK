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

To keep it around:

```bash
npm install -g --allow-git=root github:chsxthwik/MCP-FSCK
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
| **Poisoned tools** (`--deep`) | Descriptions that order your agent to read private files or hide things from you |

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
      - uses: chsxthwik/MCP-FSCK@main
```

| Input | Default | |
|---|---|---|
| `files` | found automatically | Config files to check, one per line |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low`, `info` or `none` |
| `sarif` | | Path for a SARIF report you can upload to GitHub code scanning |

You should pin this too: replace `main` with a commit hash.

With [pre-commit](https://pre-commit.com):

```yaml
- repo: https://github.com/chsxthwik/MCP-FSCK
  rev: <commit hash>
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

Twelve well-known servers, including Playwright, GitHub, Notion and Context7, were also checked with `--deep`. None was reported as poisoned.

It has limits. It reads configs and tool descriptions, not the server's source code, so an A means nothing risky was found in the setup. It does not mean the server is safe. If you see a wrong or missing finding, [open an issue](https://github.com/chsxthwik/MCP-FSCK/issues) with the config and the secrets removed.

## Where it looks

**On your machine:** Claude Desktop, Claude Code, Cursor, VS Code (with Insiders, VSCodium and profiles), Copilot CLI, Windsurf, Codex, Gemini CLI, opencode, Zed, Junie, Amazon Q, LM Studio, Cline, Roo Code and Kilo Code.

**In a project**, from the current folder up to the git root: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`, `.gemini/settings.json`, `opencode.json`, `.junie/mcp/mcp.json`, `.amazonq/mcp.json` and `.zed/settings.json`.

Anything else: `mcp-fsck path/to/config.json`. Comments, trailing commas and TOML are fine.

## Development

```bash
git clone https://github.com/chsxthwik/MCP-FSCK.git
cd MCP-FSCK
npm install
npm test
```

[Contributing](https://github.com/chsxthwik/MCP-FSCK/blob/main/CONTRIBUTING.md) · [Security policy](https://github.com/chsxthwik/MCP-FSCK/blob/main/SECURITY.md) · [MIT license](https://github.com/chsxthwik/MCP-FSCK/blob/main/LICENSE)
