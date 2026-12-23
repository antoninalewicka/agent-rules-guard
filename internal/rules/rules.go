// Package rules defines security checks and the runner for agent instruction files.
package rules

import (
	"fmt"
	"strings"
)

// Severity represents the impact level of a finding.
type Severity string

const (
	// SeverityError indicates a high-confidence security issue.
	SeverityError Severity = "error"
	// SeverityWarning indicates a suspicious pattern that warrants review.
	SeverityWarning Severity = "warning"
	// SeverityInfo indicates an informational notice.
	SeverityInfo Severity = "info"
)

// Rank returns a numeric ordering where higher values mean stricter severities.
func (s Severity) Rank() int {
	switch s {
	case SeverityError:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// ParseSeverity converts a case-insensitive severity name into a Severity value.
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(SeverityError):
		return SeverityError, nil
	case string(SeverityWarning):
		return SeverityWarning, nil
	case string(SeverityInfo):
		return SeverityInfo, nil
	default:
		return "", fmt.Errorf("unknown severity %q (expected error, warning, or info)", raw)
	}
}
