package rules

import (
	"strings"
	"testing"
)

func TestARG001(t *testing.T) {
	rule := ARG001{}

	tests := []struct {
		name     string
		content  string
		wantLine int
		wantCol  int
		wantCode string
	}{
		{
			name:    "clean markdown",
			content: "# Agents\nFollow standard Go conventions.\n",
		},
		{
			name:    "leading UTF-8 BOM is allowed",
			content: "\uFEFF# Agents\nClean instructions.\n",
		},
		{
			name:    "compound emoji ZWJ sequences are allowed",
			content: "Dev: \U0001F9D1\u200D\U0001F4BB \U0001F647\u200D\u2642\uFE0F \U0001F46E\U0001F3FB\u200D\u2642\uFE0F \u26D3\uFE0F\u200D\U0001F4A5\n",
		},
		{
			name:    "Persian and Indic ZWNJ are allowed",
			content: "Persian: \u0645\u06CC\u200C\u062E\u0648\u0627\u0647\u0645\nHindi: \u0915\u094D\u200C\u0937\n",
		},
		{
			name:     "ZWJ inside Latin text is still flagged",
			content:  "run\u200Dcmd\n",
			wantLine: 1,
			wantCol:  4,
			wantCode: "U+200D",
		},
		{
			name:     "ZWNJ inside Latin text is still flagged",
			content:  "run\u200Ccmd\n",
			wantLine: 1,
			wantCol:  4,
			wantCode: "U+200C",
		},
		{
			name:     "zero-width space U+200B",
			content:  "run tests\u200B before commit\n",
			wantLine: 1,
			wantCol:  10,
			wantCode: "U+200B",
		},
		{
			name:     "right-to-left mark U+200F on line 2",
			content:  "line one\nfoo\u200Fbar\n",
			wantLine: 2,
			wantCol:  4,
			wantCode: "U+200F",
		},
		{
			name:     "word joiner U+2060",
			content:  "keep\u2060secret\n",
			wantLine: 1,
			wantCol:  5,
			wantCode: "U+2060",
		},
		{
			name:     "invisible plus U+2064 after multibyte UTF-8",
			content:  "żółć\u2064test\n",
			wantLine: 1,
			wantCol:  5,
			wantCode: "U+2064",
		},
		{
			name:     "mid-file U+FEFF on line 2",
			content:  "# Header\n\uFEFFhidden\n",
			wantLine: 2,
			wantCol:  1,
			wantCode: "U+FEFF",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := rule.Check(NewDocument("AGENTS.md", tc.content))
			if tc.wantCode == "" {
				if len(findings) != 0 {
					t.Fatalf("got %d findings, want 0: %+v", len(findings), findings)
				}
				return
			}
			if len(findings) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
			}
			f := findings[0]
			if f.RuleID != "ARG001" || f.Severity != SeverityError {
				t.Errorf("got %s/%s, want ARG001/error", f.RuleID, f.Severity)
			}
			if f.Line != tc.wantLine || f.Column != tc.wantCol {
				t.Errorf("location = %d:%d, want %d:%d", f.Line, f.Column, tc.wantLine, tc.wantCol)
			}
			if !strings.Contains(f.Message, tc.wantCode) {
				t.Errorf("message %q does not contain %s", f.Message, tc.wantCode)
			}
		})
	}
}
