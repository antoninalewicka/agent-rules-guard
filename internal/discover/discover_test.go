package discover

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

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

func TestFind(t *testing.T) {
	tmp := t.TempDir()
	files := []string{
		"AGENTS.md",
		"CLAUDE.md",
		"skills/deploy/SKILL.md",
		".cursorrules",
		".cursor/rules/go.mdc",
		".windsurfrules",
		".clinerules",
		".github/copilot-instructions.md",
		"README.md",
		"main.go",
		".git/AGENTS.md",
		"node_modules/pkg/CLAUDE.md",
		"vendor/mod/SKILL.md",
		"custom.md",
	}
	for _, rel := range files {
		full := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	explicit := filepath.Join(tmp, "custom.md")
	got, err := Find([]string{tmp, explicit, explicit})
	if err != nil {
		t.Fatalf("Find() error = %v", err)
	}

	want := []string{
		filepath.Join(tmp, ".clinerules"),
		filepath.Join(tmp, ".cursor/rules/go.mdc"),
		filepath.Join(tmp, ".cursorrules"),
		filepath.Join(tmp, ".github/copilot-instructions.md"),
		filepath.Join(tmp, ".windsurfrules"),
		filepath.Join(tmp, "AGENTS.md"),
		filepath.Join(tmp, "CLAUDE.md"),
		explicit,
		filepath.Join(tmp, "skills/deploy/SKILL.md"),
	}
	slices.Sort(want)

	if !slices.Equal(got, want) {
		t.Fatalf("Find() =\n%v\nwant:\n%v", got, want)
	}
}

func TestFindMissingPath(t *testing.T) {
	if _, err := Find([]string{filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("expected error for missing path, got nil")
	}
}

func TestFindExtraGlobs(t *testing.T) {
	tmp := t.TempDir()
	for _, rel := range []string{"AGENTS.md", "prompts/review.txt", "nested/custom.rules", "notes.txt"} {
		full := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got, err := Find([]string{tmp}, "prompts/*.txt", "*.rules")
	if err != nil {
		t.Fatalf("Find() error = %v", err)
	}

	want := []string{
		filepath.Join(tmp, "AGENTS.md"),
		filepath.Join(tmp, "nested/custom.rules"),
		filepath.Join(tmp, "prompts/review.txt"),
	}
	slices.Sort(want)

	if !slices.Equal(got, want) {
		t.Fatalf("Find() = %v, want %v", got, want)
	}
}

func TestFindInvalidGlob(t *testing.T) {
	if _, err := Find([]string{t.TempDir()}, "[bad"); err == nil {
		t.Fatal("expected error for invalid glob pattern, got nil")
	}
}
