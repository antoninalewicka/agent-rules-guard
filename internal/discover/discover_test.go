package discover

import "testing"

func TestIsAgentFile(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"AGENTS.md", true},
		{"sub/dir/AGENTS.md", true},
		{"CLAUDE.md", true},
		{"skills/foo/SKILL.md", true},
		{".cursorrules", true},
		{".windsurfrules", true},
		{".clinerules", true},
		{".github/copilot-instructions.md", true},
		{"nested/.github/copilot-instructions.md", true},
		{".cursor/rules/security.mdc", true},
		{".cursor/rules/sub/style.mdc", true},
		{"pkg/.cursor/rules/go.mdc", true},
		{"README.md", false},
		{"main.go", false},
		{"copilot-instructions.md", false},
		{".cursor/rules/readme.md", false},
		{"rules/security.mdc", false},
	}

	for _, tc := range tests {
		if got := IsAgentFile(tc.path); got != tc.want {
			t.Errorf("IsAgentFile(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
