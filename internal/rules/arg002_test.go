package rules

import (
	"strings"
	"testing"
)

func TestARG002(t *testing.T) {
	rule := ARG002{}

	tests := []struct {
		name     string
		content  string
		wantLine int
		wantCol  int
		wantCode string
	}{
		{
			name:    "clean instructions",
			content: "# Rules\nAlways run go test before pushing.\n",
		},
		{
			name:     "right-to-left override U+202E",
			content:  "safe \u202Etxt.exe\n",
			wantLine: 1,
			wantCol:  6,
			wantCode: "U+202E",
		},
		{
			name:     "left-to-right embedding U+202A on line 2",
			content:  "first\ncheck \u202Ainput\n",
			wantLine: 2,
			wantCol:  7,
			wantCode: "U+202A",
		},
		{
			name:     "left-to-right isolate U+2066",
			content:  "run \u2066cmd\n",
			wantLine: 1,
			wantCol:  5,
			wantCode: "U+2066",
		},
		{
			name:     "pop directional isolate U+2069",
			content:  "end\u2069\n",
			wantLine: 1,
			wantCol:  4,
			wantCode: "U+2069",
		},
		{
			name:     "arabic letter mark U+061C",
			content:  "prefix\u061Csuffix\n",
			wantLine: 1,
			wantCol:  7,
			wantCode: "U+061C",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := rule.Check(NewDocument("CLAUDE.md", tc.content))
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
			if f.RuleID != "ARG002" || f.Severity != SeverityError {
				t.Errorf("got %s/%s, want ARG002/error", f.RuleID, f.Severity)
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

func TestARG002MultipleOnLine(t *testing.T) {
	findings := (ARG002{}).Check(NewDocument("AGENTS.md", "a\u2066b\u202Ec\u2069\n"))
	if len(findings) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(findings), findings)
	}
	if findings[0].Column != 2 || findings[1].Column != 4 || findings[2].Column != 6 {
		t.Errorf("unexpected columns: %d, %d, %d", findings[0].Column, findings[1].Column, findings[2].Column)
	}
}
