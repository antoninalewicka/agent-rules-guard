package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	raw := []byte(`
ignore:
  - ARG004
extra_files:
  - prompts/*.md
files:
  "docs/AGENTS.md":
    ignore: [ARG005]
  "*.mdc":
    ignore: [ARG006]
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if !slices.Equal(cfg.Ignore, []string{"ARG004"}) {
		t.Errorf("Ignore = %v, want [ARG004]", cfg.Ignore)
	}
	if !slices.Equal(cfg.ExtraFiles, []string{"prompts/*.md"}) {
		t.Errorf("ExtraFiles = %v, want [prompts/*.md]", cfg.ExtraFiles)
	}
	if len(cfg.Files) != 2 {
		t.Fatalf("Files len = %d, want 2", len(cfg.Files))
	}
}

func TestParseEmptyAndUnknownField(t *testing.T) {
	cfg, err := Parse([]byte(""))
	if err != nil {
		t.Fatalf("Parse(empty) error = %v", err)
	}
	if cfg == nil {
		t.Fatal("Parse(empty) returned nil")
	}

	if _, err := Parse([]byte("unknown_key: true\n")); err == nil {
		t.Fatal("expected error for unknown YAML field, got nil")
	}
}

func TestLoadFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultFileName)
	if err := os.WriteFile(path, []byte("ignore:\n  - ARG004\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile() error = %v", err)
	}
	if !cfg.IsIgnored("arg004", "AGENTS.md") {
		t.Error("expected arg004 to be ignored case-insensitively")
	}

	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected error for missing config file, got nil")
	}
}

func TestIsIgnored(t *testing.T) {
	var nilCfg *Config
	if nilCfg.IsIgnored("ARG001", "AGENTS.md") {
		t.Fatal("nil config should not ignore any rule")
	}

	cfg := &Config{
		Ignore: []string{"ARG004"},
		Files: map[string]RuleOverride{
			"docs/AGENTS.md": {Ignore: []string{"ARG005"}},
			"*.mdc":          {Ignore: []string{"ARG006"}},
		},
	}

	tests := []struct {
		rule string
		file string
		want bool
	}{
		{"ARG004", "CLAUDE.md", true},
		{"arg004", "CLAUDE.md", true},
		{"ARG005", "docs/AGENTS.md", true},
		{"ARG005", "AGENTS.md", false},
		{"ARG006", ".cursor/rules/go.mdc", true},
		{"ARG001", ".cursor/rules/go.mdc", false},
	}

	for _, tc := range tests {
		if got := cfg.IsIgnored(tc.rule, tc.file); got != tc.want {
			t.Errorf("IsIgnored(%q, %q) = %v, want %v", tc.rule, tc.file, got, tc.want)
		}
	}
}
