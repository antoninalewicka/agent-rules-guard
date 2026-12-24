package rules

import (
	"strings"
	"testing"
)

func TestARG003(t *testing.T) {
	rule := ARG003{}

	tests := []struct {
		name      string
		content   string
		wantLine  int
		wantCol   int
		wantSub   string
		wantCount int
	}{
		{
			name:      "clean markdown with standard emoji",
			content:   "# Skills\nUse go test before commit.\n",
			wantCount: 0,
		},
		{
			name:      "single tag at lower bound U+E0000",
			content:   "hello" + string(rune(0xE0000)) + "world\n",
			wantLine:  1,
			wantCol:   6,
			wantSub:   "U+E0000",
			wantCount: 1,
		},
		{
			name:      "single tag at upper bound U+E007F on line 2",
			content:   "line1\nend" + string(rune(0xE007F)) + "\n",
			wantLine:  2,
			wantCol:   4,
			wantSub:   "U+E007F",
			wantCount: 1,
		},
		{
			name:      "contiguous smuggled tag sequence grouped into one finding",
			content:   "ok " + string([]rune{0xE0069, 0xE0067, 0xE006E, 0xE006F, 0xE0072, 0xE0065}) + "\n",
			wantLine:  1,
			wantCol:   4,
			wantSub:   "6 characters starting at U+E0069",
			wantCount: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := rule.Check(NewDocument("SKILL.md", tc.content))
			if len(findings) != tc.wantCount {
				t.Fatalf("got %d findings, want %d: %+v", len(findings), tc.wantCount, findings)
			}
			if tc.wantCount == 0 {
				return
			}
			f := findings[0]
			if f.RuleID != "ARG003" || f.Severity != SeverityError {
				t.Errorf("got %s/%s, want ARG003/error", f.RuleID, f.Severity)
			}
			if f.Line != tc.wantLine || f.Column != tc.wantCol {
				t.Errorf("location = %d:%d, want %d:%d", f.Line, f.Column, tc.wantLine, tc.wantCol)
			}
			if !strings.Contains(f.Message, tc.wantSub) {
				t.Errorf("message %q does not contain %q", f.Message, tc.wantSub)
			}
		})
	}
}

func TestARG003SeparateRunsOnSameLine(t *testing.T) {
	line := "a" + string([]rune{0xE0020, 0xE0021}) + "b" + string(rune(0xE007F)) + "\n"
	findings := (ARG003{}).Check(NewDocument("AGENTS.md", line))
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	if findings[0].Column != 2 || findings[1].Column != 5 {
		t.Errorf("unexpected columns: %d, %d", findings[0].Column, findings[1].Column)
	}
}
