// Package discover locates AI agent instruction files in a workspace.
package discover

import (
	"path/filepath"
	"strings"
)

var exactNames = map[string]bool{
	"AGENTS.md":      true,
	"CLAUDE.md":      true,
	"SKILL.md":       true,
	".cursorrules":   true,
	".windsurfrules": true,
	".clinerules":    true,
}

// IsAgentFile reports whether path matches a known AI agent instruction file.
func IsAgentFile(path string) bool {
	slash := filepath.ToSlash(filepath.Clean(path))
	base := filepath.Base(slash)
	if exactNames[base] {
		return true
	}
	if slash == ".github/copilot-instructions.md" || strings.HasSuffix(slash, "/.github/copilot-instructions.md") {
		return true
	}
	if strings.HasSuffix(slash, ".mdc") &&
		(strings.HasPrefix(slash, ".cursor/rules/") || strings.Contains(slash, "/.cursor/rules/")) {
		return true
	}
	return false
}
