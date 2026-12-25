package format

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/antoninalewicka/agent-rules-guard/internal/rules"
)

func TestWriteJSON(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "ARG004",
			Severity: rules.SeverityWarning,
			Message:  "hidden HTML comment <!-- ... --> outside code block",
			Hint:     "remove HTML comments from agent instruction files",
			File:     "AGENTS.md",
			Line:     5,
			Column:   3,
		},
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, findings); err != nil {
		t.Fatalf("WriteJSON() error = %v", err)
	}

	if strings.Contains(buf.String(), `\u003c`) {
		t.Fatalf("expected unescaped HTML characters, got:\n%s", buf.String())
	}

	var decoded []rules.Finding
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}
	if len(decoded) != 1 || decoded[0] != findings[0] {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, findings)
	}
}

func TestWriteJSONEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, nil); err != nil {
		t.Fatalf("WriteJSON() error = %v", err)
	}
	if buf.String() != "[]\n" {
		t.Fatalf("got %q, want %q", buf.String(), "[]\n")
	}
}
