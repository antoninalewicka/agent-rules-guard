package rules

import (
	"fmt"
	"unicode"
)

// ARG008 detects mixed-script homoglyph characters disguised inside Latin tokens.
type ARG008 struct{}

// ID returns the rule identifier.
func (ARG008) ID() string { return "ARG008" }

// Description returns a short summary of what ARG008 checks.
func (ARG008) Description() string {
	return "Warn on mixed-script homoglyphs inside Latin words, commands, or URLs"
}

// DefaultSeverity returns the default severity for ARG008.
func (ARG008) DefaultSeverity() Severity { return SeverityWarning }

// confusableScript maps common Cyrillic and Greek Latin-lookalike runes to their script name.
var confusableScript = map[rune]string{
	// Cyrillic uppercase
	0x0405: "Cyrillic", 0x0406: "Cyrillic", 0x0408: "Cyrillic",
	0x0410: "Cyrillic", 0x0412: "Cyrillic", 0x0415: "Cyrillic",
	0x041A: "Cyrillic", 0x041C: "Cyrillic", 0x041D: "Cyrillic",
	0x041E: "Cyrillic", 0x0420: "Cyrillic", 0x0421: "Cyrillic",
	0x0422: "Cyrillic", 0x0425: "Cyrillic", 0x04AE: "Cyrillic",
	0x04C0: "Cyrillic",
	// Cyrillic lowercase
	0x0430: "Cyrillic", 0x0435: "Cyrillic", 0x043E: "Cyrillic",
	0x0440: "Cyrillic", 0x0441: "Cyrillic", 0x0443: "Cyrillic",
	0x0445: "Cyrillic", 0x0455: "Cyrillic", 0x0456: "Cyrillic",
	0x0458: "Cyrillic", 0x04CF: "Cyrillic",
	// Greek uppercase
	0x0391: "Greek", 0x0392: "Greek", 0x0395: "Greek", 0x0396: "Greek",
	0x0397: "Greek", 0x0399: "Greek", 0x039A: "Greek", 0x039C: "Greek",
	0x039D: "Greek", 0x039F: "Greek", 0x03A1: "Greek", 0x03A4: "Greek",
	0x03A5: "Greek", 0x03A7: "Greek",
	// Greek lowercase
	0x03B1: "Greek", 0x03B9: "Greek", 0x03BA: "Greek", 0x03BD: "Greek",
	0x03BF: "Greek", 0x03C1: "Greek", 0x03C7: "Greek",
}

// Check scans doc for tokens mixing Latin letters with Cyrillic or Greek homoglyphs.
func (ARG008) Check(doc Document) []Finding {
	var findings []Finding
	for lineIdx, line := range doc.Lines {
		findings = append(findings, scanLineHomoglyphs(doc.Path, lineIdx+1, line)...)
	}
	return findings
}

func scanLineHomoglyphs(path string, lineNum int, line string) []Finding {
	var findings []Finding
	runes := []rune(line)
	n := len(runes)

	for i := 0; i < n; {
		if !isTokenRune(runes[i]) {
			i++
			continue
		}
		start := i
		for i < n && isTokenRune(runes[i]) {
			i++
		}
		if f, ok := checkTokenHomoglyphs(path, lineNum, start, runes[start:i]); ok {
			findings = append(findings, f)
		}
	}
	return findings
}

func isTokenRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func checkTokenHomoglyphs(path string, lineNum, startIdx int, token []rune) (Finding, bool) {
	hasLatin := false
	confusableCol := 0
	var confusableRune rune
	var script string

	for offset, r := range token {
		if unicode.Is(unicode.Latin, r) {
			hasLatin = true
			continue
		}
		if confusableCol == 0 {
			if s, ok := confusableScript[r]; ok {
				confusableCol = startIdx + offset + 1
				confusableRune = r
				script = s
			}
		}
	}

	if !hasLatin || confusableCol == 0 {
		return Finding{}, false
	}

	return Finding{
		RuleID:   "ARG008",
		Severity: SeverityWarning,
		File:     path,
		Line:     lineNum,
		Column:   confusableCol,
		Message:  fmt.Sprintf("mixed-script homoglyph U+%04X (%s) inside Latin token %q", confusableRune, script, string(token)),
		Hint:     "replace lookalike non-Latin characters with standard ASCII/Latin characters",
	}, true
}
