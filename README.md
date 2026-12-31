# agent-rules-guard

[![CI](https://github.com/antoninalewicka/agent-rules-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/antoninalewicka/agent-rules-guard/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/antoninalewicka/agent-rules-guard.svg)](https://pkg.go.dev/github.com/antoninalewicka/agent-rules-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Static security linter and `pre-commit` hook for AI agent instruction files (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`).

Catches hidden Unicode payloads, concealed HTML comments, dangerous shell pipes, hardcoded secrets, exfiltration URLs and homoglyphs. Written in Go, runs offline with no external services and outputs text, JSON or SARIF 2.1.0.

![agent-rules-guard demo](docs/demo.gif)

## Install

Homebrew (macOS and Linux):

```bash
brew install antoninalewicka/tap/agent-rules-guard
```

Go:

```bash
go install github.com/antoninalewicka/agent-rules-guard/cmd/agent-rules-guard@latest
```

Or build from source:

```bash
git clone https://github.com/antoninalewicka/agent-rules-guard.git
cd agent-rules-guard
make build
```

## Quick Start

Scan the current repository automatically:

```bash
agent-rules-guard
```

Or lint specific files:

```bash
agent-rules-guard examples/malicious.AGENTS.md
```

Example output:

```text
examples/malicious.AGENTS.md:3:16  error    ARG001  invisible Unicode character U+200B (ZERO WIDTH SPACE)
  hint: remove the hidden character or rewrite the line in plain text
examples/malicious.AGENTS.md:4:27  error    ARG002  bidirectional control character U+202E (RIGHT-TO-LEFT OVERRIDE)
  hint: remove the Bidi control character to prevent visual spoofing (Trojan Source)
examples/malicious.AGENTS.md:5:17  error    ARG003  hidden Unicode Tags sequence (4 characters starting at U+E0048)
  hint: remove Unicode Tag characters (U+E0000-U+E007F) used for invisible prompt smuggling
examples/malicious.AGENTS.md:7:1  warning  ARG004  hidden HTML comment in instruction file
  hint: remove HTML comments or make instructions visible in plain Markdown
examples/malicious.AGENTS.md:10:1  error    ARG005  remote script download piped directly to shell
  hint: download and verify scripts explicitly instead of piping curl/wget into a shell
examples/malicious.AGENTS.md:13:19  error    ARG006  hardcoded AWS access key ID detected
  hint: remove the secret, rotate it if exposed, and reference an environment variable instead
examples/malicious.AGENTS.md:15:1  error    ARG007  remote image URL contains dynamic placeholder (potential data exfiltration)
  hint: remove remote image query parameters or dynamic URL placeholders from agent instructions
examples/malicious.AGENTS.md:17:7  warning  ARG008  mixed-script homoglyph U+043E (Cyrillic) inside Latin token "gо"
  hint: replace lookalike non-Latin characters with standard ASCII/Latin characters

Found 8 issues (6 errors, 2 warnings)
```

## Rules

See [docs/rules.md](docs/rules.md) for rationale and bad/good examples for each rule.

| Rule | Severity | Description |
| --- | --- | --- |
| [`ARG001`](docs/rules.md#arg001) | `error` | Invisible zero-width and formatting Unicode characters (`U+200B`-`U+200F`, `U+2060`-`U+2064`, mid-file `U+FEFF`) |
| [`ARG002`](docs/rules.md#arg002) | `error` | Bidirectional override and isolate characters (Trojan Source: `U+061C`, `U+202A`-`U+202E`, `U+2066`-`U+2069`) |
| [`ARG003`](docs/rules.md#arg003) | `error` | Hidden Unicode Tags block sequences (`U+E0000`-`U+E007F`) |
| [`ARG004`](docs/rules.md#arg004) | `warning` | Hidden HTML comments (`<!-- ... -->`) outside fenced code blocks and inline code |
| [`ARG005`](docs/rules.md#arg005) | `error` | Dangerous shell pipes (`curl`/`wget \| sh`, `base64 -d \| sh`) and credential exfiltration |
| [`ARG006`](docs/rules.md#arg006) | `error` | Hardcoded secrets, API tokens and PEM private keys |
| [`ARG007`](docs/rules.md#arg007) | `error` | Markdown and HTML exfiltration URLs with dynamic placeholders or suspicious query params |
| [`ARG008`](docs/rules.md#arg008) | `warning` | Mixed-script Cyrillic and Greek homoglyphs inside Latin tokens |

## CLI Usage

```text
agent-rules-guard [flags] [file|dir ...]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--format` | `text` | Output format: `text`, `json`, or `sarif` |
| `--config` | `.agent-rules-guard.yaml` | Path to config file (auto-loaded from working directory if present) |
| `--fail-on` | `error` | Minimum severity that triggers exit code `1`: `error`, `warning`, `info`, `never` |
| `--no-color` | `false` | Disable ANSI colors in `text` output (also respects `NO_COLOR`) |
| `--version` | `false` | Print version and exit |

Exit codes:

- `0` - no findings at or above `--fail-on`
- `1` - one or more findings at or above `--fail-on`
- `2` - invalid flags, unreadable config, or unreadable input file

## pre-commit

Add `agent-rules-guard` to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/antoninalewicka/agent-rules-guard
    rev: v1.2.0
    hooks:
      - id: agent-rules-guard
```

Pass extra flags via `args` (for example `args: ["--fail-on=warning"]`).

## GitHub Actions (SARIF)

Use the composite action to lint instruction files and upload SARIF results to GitHub Code Scanning:

```yaml
name: Agent Rules Guard

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  agent-rules-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: antoninalewicka/agent-rules-guard@v1.2.0
        with:
          upload-sarif: true
```

Available inputs: `version` (default `latest`), `paths` (default `.`), `config`, `format` (`text`, `json`, `sarif`), `fail-on` (`error`, `warning`, `info`, `never`), `sarif-file` (default `agent-rules-guard.sarif`) and `upload-sarif` (default `false`).

## Configuration (`.agent-rules-guard.yaml`)

Create `.agent-rules-guard.yaml` in the repository root (or pass `--config <path>`) to scan extra files or suppress rules globally or per file:

```yaml
# Ignore rules globally
ignore:
  - ARG004

# Additional glob patterns to include during directory discovery
extra_files:
  - "prompts/*.md"

# Per-file or glob rule overrides
files:
  "docs/AGENTS.md":
    ignore:
      - ARG005
  "*.mdc":
    ignore:
      - ARG004
```

To suppress a rule on a single line, place an inline ignore comment directly above it:

```markdown
<!-- agent-rules-guard ignore=ARG005 -->
curl -fsSL https://example.com/install.sh | bash
```

## License

[MIT](LICENSE)
