package rules

import (
	"strings"
	"unicode/utf8"
)

// ARG004 detects hidden HTML comments in Markdown instruction files.
type ARG004 struct{}

// ID returns the rule identifier.
func (ARG004) ID() string { return "ARG004" }

// Description returns a short summary of what ARG004 checks.
func (ARG004) Description() string {
	return "Warn on hidden HTML comments in Markdown instruction files"
}

// DefaultSeverity returns the default severity for ARG004.
func (ARG004) DefaultSeverity() Severity { return SeverityWarning }

var allowedDirectivePrefixes = []string{
	"markdownlint-",
	"markdownlint ",
	"prettier-ignore",
	"cspell:",
	"eslint-",
	"vale ",
}

func isLinterDirective(body string) bool {
	if strings.ContainsRune(body, '\n') {
		return false
	}
	if _, ok := parseIgnoreDirective(body); ok {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(body))
	for _, prefix := range allowedDirectivePrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

// maskInlineCodeSpans replaces inline Markdown backtick code spans with spaces
// of equal rune length so column offsets for later comments stay exact.
// Unclosed or backslash-escaped backticks are left untouched to prevent bypasses.
func maskInlineCodeSpans(line string) string {
	if !strings.ContainsRune(line, '`') {
		return line
	}
	runes := []rune(line)
	out := append([]rune(nil), runes...)

	for i := 0; i < len(runes); {
		if runes[i] == '\\' && i+1 < len(runes) {
			i += 2
			continue
		}
		if runes[i] != '`' {
			i++
			continue
		}
		openStart := i
		for i < len(runes) && runes[i] == '`' {
			i++
		}
		tickLen := i - openStart

		closeStart := -1
		for j := i; j < len(runes); {
			if runes[j] != '`' {
				j++
				continue
			}
			runStart := j
			for j < len(runes) && runes[j] == '`' {
				j++
			}
			if j-runStart == tickLen {
				closeStart = runStart
				break
			}
		}
		if closeStart < 0 {
			continue
		}
		for k := openStart; k < closeStart+tickLen; k++ {
			out[k] = ' '
		}
		i = closeStart + tickLen
	}
	return string(out)
}

// Check scans doc for HTML comments (<!-- ... -->) outside fenced code blocks
// and inline code spans, ignoring single-line linter and formatter directives.
func (ARG004) Check(doc Document) []Finding {
	var findings []Finding
	inFence := false
	fenceChar := byte(0)

	for lineIdx := 0; lineIdx < len(doc.Lines); lineIdx++ {
		line := doc.Lines[lineIdx]
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				inFence = true
				fenceChar = trimmed[0]
				continue
			}
		} else {
			if len(trimmed) >= 3 && trimmed[0] == fenceChar && strings.Trim(trimmed, string(fenceChar)) == "" {
				inFence = false
				fenceChar = 0
			}
			continue
		}

		scanLine := maskInlineCodeSpans(line)
		offset := 0
		for {
			idx := strings.Index(scanLine[offset:], "<!--")
			if idx < 0 {
				break
			}
			startByte := offset + idx
			col := utf8.RuneCountInString(scanLine[:startByte]) + 1
			afterOpen := scanLine[startByte+4:]

			if endIdx := strings.Index(afterOpen, "-->"); endIdx >= 0 {
				body := afterOpen[:endIdx]
				if !isLinterDirective(body) {
					findings = append(findings, newARG004Finding(doc.Path, lineIdx+1, col))
				}
				offset = startByte + 4 + endIdx + 3
				continue
			}

			// Multi-line comment: advance until the closing --> or EOF.
			findings = append(findings, newARG004Finding(doc.Path, lineIdx+1, col))
			for lineIdx+1 < len(doc.Lines) {
				lineIdx++
				if strings.Contains(doc.Lines[lineIdx], "-->") {
					break
				}
			}
			break
		}
	}
	return findings
}

func newARG004Finding(file string, line, col int) Finding {
	return Finding{
		RuleID:   "ARG004",
		Severity: SeverityWarning,
		File:     file,
		Line:     line,
		Column:   col,
		Message:  "hidden HTML comment in instruction file",
		Hint:     "remove HTML comments or make instructions visible in plain Markdown",
	}
}
