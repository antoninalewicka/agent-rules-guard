// Package format renders agent-rules-guard findings as text, JSON, or SARIF.
package format

import (
	"fmt"
	"io"
	"strings"

	"github.com/antoninalewicka/agent-rules-guard/internal/rules"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
)

// WriteText writes findings in a human-readable terminal format.
func WriteText(w io.Writer, findings []rules.Finding, color bool) error {
	if len(findings) == 0 {
		return nil
	}

	var errorsCount, warningsCount, infoCount int
	for _, f := range findings {
		switch f.Severity {
		case rules.SeverityError:
			errorsCount++
		case rules.SeverityWarning:
			warningsCount++
		case rules.SeverityInfo:
			infoCount++
		}

		loc := formatLocation(f)
		sev := formatSeverity(f.Severity, color)
		ruleID := f.RuleID
		if color {
			ruleID = ansiBold + ruleID + ansiReset
		}

		if _, err := fmt.Fprintf(w, "%s  %s  %s  %s\n", loc, sev, ruleID, f.Message); err != nil {
			return err
		}
		if f.Hint != "" {
			hint := "  hint: " + f.Hint
			if color {
				hint = ansiDim + hint + ansiReset
			}
			if _, err := fmt.Fprintln(w, hint); err != nil {
				return err
			}
		}
	}

	_, err := fmt.Fprintf(w, "\n%s\n", formatSummary(len(findings), errorsCount, warningsCount, infoCount))
	return err
}

func formatLocation(f rules.Finding) string {
	switch {
	case f.Line > 0 && f.Column > 0:
		return fmt.Sprintf("%s:%d:%d", f.File, f.Line, f.Column)
	case f.Line > 0:
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	default:
		return f.File
	}
}

func formatSeverity(sev rules.Severity, color bool) string {
	padded := fmt.Sprintf("%-7s", string(sev))
	if !color {
		return padded
	}
	switch sev {
	case rules.SeverityError:
		return ansiRed + padded + ansiReset
	case rules.SeverityWarning:
		return ansiYellow + padded + ansiReset
	case rules.SeverityInfo:
		return ansiCyan + padded + ansiReset
	default:
		return padded
	}
}

func formatSummary(total, errorsCount, warningsCount, infoCount int) string {
	var parts []string
	if errorsCount > 0 {
		parts = append(parts, plural(errorsCount, "error", "errors"))
	}
	if warningsCount > 0 {
		parts = append(parts, plural(warningsCount, "warning", "warnings"))
	}
	if infoCount > 0 {
		parts = append(parts, plural(infoCount, "info", "info"))
	}
	return fmt.Sprintf("Found %s (%s)", plural(total, "issue", "issues"), strings.Join(parts, ", "))
}

func plural(n int, singular, multi string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, multi)
}
