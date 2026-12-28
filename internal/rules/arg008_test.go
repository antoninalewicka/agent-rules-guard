package rules

import (
	"strings"
	"testing"
)

func TestARG008(t *testing.T) {
	rule := ARG008{}

	tests := []struct {
		name      string
		content   string
		wantCount int
		wantLine  int
		wantCol   int
		wantSub   string
	}{
		{
			name: "clean text, accented Latin, pure non-Latin words, and scientific units",
			content: "# Guide\n" +
				"Używaj czystych instrukcji: zażółć gęślą jaźń.\n" +
				"Pure Cyrillic: проверка конфигурации.\n" +
				"Pure Greek: δοκιμή ρυθμίσεων.\n" +
				"Latency budget: 50\u03bcs, resistance 10\u03a9m, \u03b2-release.\n",
			wantCount: 0,
		},
		{
			name:      "Cyrillic i inside URL hostname",
			content:   "Download from https://g\u0456thub.com/org/repo\n",
			wantCount: 1,
			wantLine:  1,
			wantCol:   24,
			wantSub:   "U+0456 (Cyrillic)",
		},
		{
			name:      "Cyrillic o inside CLI flag",
			content:   "Run:\n  git push --f\u043erce origin main\n",
			wantCount: 1,
			wantLine:  2,
			wantCol:   15,
			wantSub:   "U+043E (Cyrillic)",
		},
		{
			name:      "Cyrillic uppercase C in filename",
			content:   "Read \u0421LAUDE.md before editing.\n",
			wantCount: 1,
			wantLine:  1,
			wantCol:   6,
			wantSub:   "U+0421 (Cyrillic)",
		},
		{
			name:      "Greek uppercase Alpha in token",
			content:   "Check \u0391GENTS.md\n",
			wantCount: 1,
			wantLine:  1,
			wantCol:   7,
			wantSub:   "U+0391 (Greek)",
		},
		{
			name:      "Greek lowercase alpha in identifier",
			content:   "export p\u03b1ssword=demo\n",
			wantCount: 1,
			wantLine:  1,
			wantCol:   9,
			wantSub:   "U+03B1 (Greek)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := rule.Check(NewDocument("AGENTS.md", tc.content))
			if len(findings) != tc.wantCount {
				t.Fatalf("got %d findings, want %d: %+v", len(findings), tc.wantCount, findings)
			}
			if tc.wantCount == 0 {
				return
			}
			f := findings[0]
			if f.RuleID != "ARG008" || f.Severity != SeverityWarning {
				t.Errorf("got %s/%s, want ARG008/warning", f.RuleID, f.Severity)
			}
			if f.Line != tc.wantLine || f.Column != tc.wantCol {
				t.Errorf("location = %d:%d, want %d:%d", f.Line, f.Column, tc.wantLine, tc.wantCol)
			}
			if !strings.Contains(f.Message, tc.wantSub) {
				t.Errorf("message = %q, want substring %q", f.Message, tc.wantSub)
			}
			if f.Hint == "" {
				t.Error("expected non-empty hint")
			}
		})
	}
}

func TestARG008OneFindingPerToken(t *testing.T) {
	rule := ARG008{}
	// Two Cyrillic confusables in first token (a, o) and one in second token (e).
	doc := NewDocument("AGENTS.md", "p\u0430yl\u043ead t\u0435st\n")
	findings := rule.Check(doc)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	if findings[0].Column != 2 || findings[1].Column != 10 {
		t.Errorf("columns = [%d, %d], want [2, 10]", findings[0].Column, findings[1].Column)
	}
}
