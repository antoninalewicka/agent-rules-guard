package format

import (
	"bytes"
	"strings"
	"testing"

	"github.com/antoninalewicka/agent-rules-guard/internal/rules"
)

func TestWriteTextPlain(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "ARG001",
			Severity: rules.SeverityError,
			Message:  "invisible Unicode character U+200B",
			Hint:     "remove zero-width characters",
			File:     "AGENTS.md",
			Line:     3,
			Column:   12,
		},
		{
			RuleID:   "ARG004",
			Severity: rules.SeverityWarning,
			Message:  "hidden HTML comment outside code block",
			File:     "CLAUDE.md",
			Line:     8,
		},
		{
			RuleID:   "ARG006",
			Severity: rules.SeverityInfo,
			Message:  "informational notice",
			File:     ".cursorrules",
		},
	}

	var buf bytes.Buffer
	if err := WriteText(&buf, findings, false); err != nil {
		t.Fatalf("WriteText() error = %v", err)
	}

	want := strings.Join([]string{
		"AGENTS.md:3:12  error    ARG001  invisible Unicode character U+200B",
		"  hint: remove zero-width characters",
		"CLAUDE.md:8  warning  ARG004  hidden HTML comment outside code block",
		".cursorrules  info     ARG006  informational notice",
		"",
		"Found 3 issues (1 error, 1 warning, 1 info)",
		"",
	}, "\n")

	if buf.String() != want {
		t.Fatalf("WriteText() mismatch:\ngot:\n%s\nwant:\n%s", buf.String(), want)
	}
}

func TestWriteTextColor(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "ARG002",
			Severity: rules.SeverityError,
			Message:  "bidirectional control character U+202E",
			Hint:     "remove bidi override characters",
			File:     "AGENTS.md",
			Line:     1,
			Column:   5,
		},
	}

	var buf bytes.Buffer
	if err := WriteText(&buf, findings, true); err != nil {
		t.Fatalf("WriteText() error = %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, ansiRed) || !strings.Contains(out, ansiBold) || !strings.Contains(out, ansiDim) {
		t.Errorf("expected ANSI color codes in output: %q", out)
	}
	if !strings.Contains(out, "Found 1 issue (1 error)") {
		t.Errorf("expected singular summary, got: %q", out)
	}
}

func TestWriteTextEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, nil, false); err != nil {
		t.Fatalf("WriteText() error = %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected empty output, got %q", buf.String())
	}
}
