package rules

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseSeverity(t *testing.T) {
	tests := []struct {
		input   string
		want    Severity
		wantErr bool
	}{
		{"error", SeverityError, false},
		{"WARNING", SeverityWarning, false},
		{" Info ", SeverityInfo, false},
		{"critical", "", true},
		{"", "", true},
	}

	for _, tc := range tests {
		got, err := ParseSeverity(tc.input)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseSeverity(%q) error = %v, wantErr %v", tc.input, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseSeverity(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestSeverityRank(t *testing.T) {
	if SeverityError.Rank() <= SeverityWarning.Rank() || SeverityWarning.Rank() <= SeverityInfo.Rank() {
		t.Fatalf("unexpected severity ranking: error=%d warning=%d info=%d",
			SeverityError.Rank(), SeverityWarning.Rank(), SeverityInfo.Rank())
	}
}

func TestLoadDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "AGENTS.md")
	if err := os.WriteFile(path, []byte("line1\r\nline2\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	doc, err := LoadDocument(path)
	if err != nil {
		t.Fatalf("LoadDocument() error = %v", err)
	}
	if doc.Path != path {
		t.Errorf("Path = %q, want %q", doc.Path, path)
	}
	wantLines := []string{"line1", "line2", ""}
	if !slices.Equal(doc.Lines, wantLines) {
		t.Fatalf("Lines = %q, want %q", doc.Lines, wantLines)
	}
}

func TestLoadDocumentMissing(t *testing.T) {
	if _, err := LoadDocument(filepath.Join(t.TempDir(), "missing.md")); err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}
