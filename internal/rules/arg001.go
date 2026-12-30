package rules

import (
	"fmt"
	"unicode"
)

// ARG001 detects invisible zero-width and formatting Unicode characters.
type ARG001 struct{}

// ID returns the rule identifier.
func (ARG001) ID() string { return "ARG001" }

// Description returns a short summary of what ARG001 checks.
func (ARG001) Description() string {
	return "Disallow invisible zero-width and formatting Unicode characters"
}

// DefaultSeverity returns the default severity for ARG001.
func (ARG001) DefaultSeverity() Severity { return SeverityError }

var invisibleCharNames = map[rune]string{
	0x200B: "ZERO WIDTH SPACE",
	0x200C: "ZERO WIDTH NON-JOINER",
	0x200D: "ZERO WIDTH JOINER",
	0x200E: "LEFT-TO-RIGHT MARK",
	0x200F: "RIGHT-TO-LEFT MARK",
	0x2060: "WORD JOINER",
	0x2061: "FUNCTION APPLICATION",
	0x2062: "INVISIBLE TIMES",
	0x2063: "INVISIBLE SEPARATOR",
	0x2064: "INVISIBLE PLUS",
	0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
}

var zwnjScripts = []*unicode.RangeTable{
	unicode.Arabic,
	unicode.Bengali,
	unicode.Devanagari,
	unicode.Gujarati,
	unicode.Gurmukhi,
	unicode.Kannada,
	unicode.Malayalam,
	unicode.Oriya,
	unicode.Sinhala,
	unicode.Tamil,
	unicode.Telugu,
}

func isEmojiJoinRune(r rune) bool {
	if r == 0xFE0F || r == 0x20E3 {
		return true
	}
	if r >= 0x1F3FB && r <= 0x1F3FF {
		return true
	}
	if r >= 0x2600 && r <= 0x27BF {
		return true
	}
	return r >= 0x1F000 && r <= 0x1FAFF
}

func isZWNJScript(r rune) bool {
	for _, rt := range zwnjScripts {
		if unicode.Is(rt, r) {
			return true
		}
	}
	return false
}

// Check scans doc for invisible zero-width and formatting characters.
// A leading UTF-8 BOM (U+FEFF at line 1, column 1), emoji ZWJ sequences,
// and Arabic/Persian/Indic ZWNJ ligatures are allowed.
func (ARG001) Check(doc Document) []Finding {
	var findings []Finding
	for lineIdx, line := range doc.Lines {
		runes := []rune(line)
		for i, r := range runes {
			col := i + 1
			name, ok := invisibleCharNames[r]
			if !ok {
				continue
			}
			if r == 0xFEFF && lineIdx == 0 && col == 1 {
				continue
			}
			if r == 0x200D && i > 0 && i+1 < len(runes) && isEmojiJoinRune(runes[i-1]) && isEmojiJoinRune(runes[i+1]) {
				continue
			}
			if r == 0x200C && i > 0 && i+1 < len(runes) && isZWNJScript(runes[i-1]) && isZWNJScript(runes[i+1]) {
				continue
			}
			findings = append(findings, Finding{
				RuleID:   "ARG001",
				Severity: SeverityError,
				File:     doc.Path,
				Line:     lineIdx + 1,
				Column:   col,
				Message:  fmt.Sprintf("invisible Unicode character U+%04X (%s)", r, name),
				Hint:     "remove the hidden character or rewrite the line in plain text",
			})
		}
	}
	return findings
}
