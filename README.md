# agent-rules-guard

Deterministic security linter and pre-commit hook for AI agent instruction files (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`).

Detects "Rules File Backdoor" payloads without relying on LLMs or external services:

- Invisible zero-width and formatting Unicode characters
- Bidirectional text overrides (Trojan Source)
- Unicode Tags block smuggling (`U+E0000` to `U+E007F`)
- Hidden HTML comments in Markdown instructions
- Dangerous shell execution and exfiltration patterns
- Hardcoded secrets and tokens

Outputs plain text, JSON and SARIF 2.1.0 for GitHub Code Scanning.

## Development

```bash
make build
make test
make lint
```

## License

MIT. See [LICENSE](./LICENSE).
