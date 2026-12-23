// Package rules defines security checks and the runner for agent instruction files.
package rules

import (
	"fmt"
	"os"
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

// Document holds a loaded instruction file ready for rule checks.
type Document struct {
	Path    string
	Content string
	Lines   []string
}

// NewDocument builds a Document from a path and raw text content.
func NewDocument(path, content string) Document {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	return Document{
		Path:    path,
		Content: content,
		Lines:   strings.Split(normalized, "\n"),
	}
}

// LoadDocument reads a file from disk into a Document.
func LoadDocument(path string) (Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Document{}, err
	}
	return NewDocument(path, string(data)), nil
}

// Finding represents a single rule violation at a 1-based file location.
type Finding struct {
	RuleID   string   `json:"ruleId"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Hint     string   `json:"hint,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line,omitempty"`
	Column   int      `json:"column,omitempty"`
}

// Rule inspects a single Document and returns any findings it detects.
type Rule interface {
	ID() string
	Description() string
	DefaultSeverity() Severity
	Check(doc Document) []Finding
}
