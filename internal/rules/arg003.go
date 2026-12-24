package rules

import "fmt"

const (
	unicodeTagStart rune = 0xE0000
	unicodeTagEnd   rune = 0xE007F
)

// ARG003 detects characters from the Unicode Tags block (U+E0000-U+E007F),
// commonly abused for invisible prompt smuggling.
type ARG003 struct{}

// ID returns the rule identifier.
func (ARG003) ID() string { return "ARG003" }

// Description returns a short summary of what ARG003 checks.
func (ARG003) Description() string {
	return "Disallow Unicode Tags block characters (U+E0000-U+E007F)"
}

// DefaultSeverity returns the default severity for ARG003.
func (ARG003) DefaultSeverity() Severity { return SeverityError }

func isUnicodeTag(r rune) bool {
	return r >= unicodeTagStart && r <= unicodeTagEnd
}

// Check scans doc for Unicode Tags block characters, grouping contiguous runs
// into a single finding anchored at the run's starting line and column.
func (ARG003) Check(doc Document) []Finding {
	var findings []Finding
	for lineIdx, line := range doc.Lines {
		col := 0
		runStartCol := 0
		runCount := 0
		var firstRune rune

		flush := func() {
			if runCount == 0 {
				return
			}
			msg := fmt.Sprintf("Unicode Tag character U+%05X", firstRune)
			if runCount > 1 {
				msg = fmt.Sprintf("hidden Unicode Tags sequence (%d characters starting at U+%05X)", runCount, firstRune)
			}
			findings = append(findings, Finding{
				RuleID:   "ARG003",
				Severity: SeverityError,
				File:     doc.Path,
				Line:     lineIdx + 1,
				Column:   runStartCol,
				Message:  msg,
				Hint:     "remove Unicode Tag characters (U+E0000-U+E007F) used for invisible prompt smuggling",
			})
			runCount = 0
		}

		for _, r := range line {
			col++
			if isUnicodeTag(r) {
				if runCount == 0 {
					runStartCol = col
					firstRune = r
				}
				runCount++
				continue
			}
			flush()
		}
		flush()
	}
	return findings
}
