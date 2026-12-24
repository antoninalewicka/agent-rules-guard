package rules

import "fmt"

// ARG002 detects bidirectional override and Trojan Source control characters.
type ARG002 struct{}

// ID returns the rule identifier.
func (ARG002) ID() string { return "ARG002" }

// Description returns a short summary of what ARG002 checks.
func (ARG002) Description() string {
	return "Disallow bidirectional override and Trojan Source Unicode characters"
}

// DefaultSeverity returns the default severity for ARG002.
func (ARG002) DefaultSeverity() Severity { return SeverityError }

var bidiCharNames = map[rune]string{
	0x061C: "ARABIC LETTER MARK",
	0x202A: "LEFT-TO-RIGHT EMBEDDING",
	0x202B: "RIGHT-TO-LEFT EMBEDDING",
	0x202C: "POP DIRECTIONAL FORMATTING",
	0x202D: "LEFT-TO-RIGHT OVERRIDE",
	0x202E: "RIGHT-TO-LEFT OVERRIDE",
	0x2066: "LEFT-TO-RIGHT ISOLATE",
	0x2067: "RIGHT-TO-LEFT ISOLATE",
	0x2068: "FIRST STRONG ISOLATE",
	0x2069: "POP DIRECTIONAL ISOLATE",
}

// Check scans doc for Unicode bidirectional control characters.
func (ARG002) Check(doc Document) []Finding {
	var findings []Finding
	for lineIdx, line := range doc.Lines {
		col := 0
		for _, r := range line {
			col++
			name, ok := bidiCharNames[r]
			if !ok {
				continue
			}
			findings = append(findings, Finding{
				RuleID:   "ARG002",
				Severity: SeverityError,
				File:     doc.Path,
				Line:     lineIdx + 1,
				Column:   col,
				Message:  fmt.Sprintf("bidirectional control character U+%04X (%s)", r, name),
				Hint:     "remove the Bidi control character to prevent visual spoofing (Trojan Source)",
			})
		}
	}
	return findings
}
