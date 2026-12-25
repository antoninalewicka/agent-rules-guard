package format

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/antoninalewicka/agent-rules-guard/internal/rules"
)

func TestWriteSARIF(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "ARG001",
			Severity: rules.SeverityError,
			Message:  "invisible Unicode character U+200B",
			Hint:     "remove zero-width characters",
			File:     "./AGENTS.md",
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
	if err := WriteSARIF(&buf, findings, rules.All(), "1.0.0"); err != nil {
		t.Fatalf("WriteSARIF() error = %v", err)
	}

	var got sarifLog
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if got.Version != sarifVersion || got.Schema != sarifSchema {
		t.Fatalf("unexpected header: version=%q schema=%q", got.Version, got.Schema)
	}
	if len(got.Runs) != 1 {
		t.Fatalf("runs len = %d, want 1", len(got.Runs))
	}

	run := got.Runs[0]
	if run.Tool.Driver.Name != "agent-rules-guard" || run.Tool.Driver.Version != "1.0.0" {
		t.Errorf("unexpected driver: %+v", run.Tool.Driver)
	}
	if len(run.Tool.Driver.Rules) != len(rules.All()) {
		t.Fatalf("driver rules len = %d, want %d", len(run.Tool.Driver.Rules), len(rules.All()))
	}
	wantHelpURI := ruleDocsBase + "arg001"
	if run.Tool.Driver.Rules[0].HelpURI != wantHelpURI {
		t.Errorf("ARG001 helpUri = %q, want %q", run.Tool.Driver.Rules[0].HelpURI, wantHelpURI)
	}

	if len(run.Results) != 3 {
		t.Fatalf("results len = %d, want 3", len(run.Results))
	}

	first := run.Results[0]
	if first.RuleID != "ARG001" || first.Level != "error" {
		t.Errorf("unexpected first result: %+v", first)
	}
	if !strings.Contains(first.Message.Text, "hint: remove zero-width characters") {
		t.Errorf("expected hint in message, got %q", first.Message.Text)
	}
	loc := first.Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "AGENTS.md" || loc.Region == nil || loc.Region.StartLine != 3 || loc.Region.StartColumn != 12 {
		t.Errorf("unexpected first location: %+v", loc)
	}

	if run.Results[1].Level != "warning" {
		t.Errorf("second level = %q, want warning", run.Results[1].Level)
	}
	if run.Results[2].Level != "note" || run.Results[2].Locations[0].PhysicalLocation.Region != nil {
		t.Errorf("unexpected third result: %+v", run.Results[2])
	}
}

func TestWriteSARIFEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, nil, nil, ""); err != nil {
		t.Fatalf("WriteSARIF() error = %v", err)
	}
	if !strings.Contains(buf.String(), `"results": []`) || !strings.Contains(buf.String(), `"rules": []`) {
		t.Fatalf("expected empty JSON arrays in SARIF output:\n%s", buf.String())
	}
}
