// Package rules defines security checks and the runner for agent instruction files.
package rules

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/antoninalewicka/agent-rules-guard/internal/config"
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

// Runner executes a set of rules against instruction documents.
type Runner struct {
	rules []Rule
	cfg   *config.Config
}

// NewRunner creates a Runner with the provided rules.
func NewRunner(rules ...Rule) *Runner {
	return &Runner{rules: append([]Rule(nil), rules...)}
}

// WithConfig attaches optional suppression config to the runner.
func (r *Runner) WithConfig(cfg *config.Config) *Runner {
	r.cfg = cfg
	return r
}

// Rules returns a copy of the registered rules.
func (r *Runner) Rules() []Rule {
	return append([]Rule(nil), r.rules...)
}

// Run executes all registered rules on doc and returns deterministically sorted findings.
func (r *Runner) Run(doc Document) []Finding {
	inlineIgnores := parseInlineIgnores(doc.Lines)
	var out []Finding
	for _, rule := range r.rules {
		if r.cfg.IsIgnored(rule.ID(), doc.Path) {
			continue
		}
		for _, f := range rule.Check(doc) {
			if f.RuleID == "" {
				f.RuleID = rule.ID()
			}
			if inlineIgnores[f.Line][strings.ToUpper(f.RuleID)] {
				continue
			}
			if f.Severity == "" {
				f.Severity = rule.DefaultSeverity()
			}
			if f.File == "" {
				f.File = doc.Path
			}
			out = append(out, f)
		}
	}

	sortFindings(out)
	return out
}

// RunPaths loads each file from disk, runs all rules, and returns sorted findings.
func (r *Runner) RunPaths(paths []string) ([]Finding, error) {
	var all []Finding
	for _, p := range paths {
		doc, err := LoadDocument(p)
		if err != nil {
			return nil, err
		}
		all = append(all, r.Run(doc)...)
	}
	sortFindings(all)
	return all, nil
}

// HasFindingsAtOrAbove reports whether any finding meets or exceeds threshold.
func HasFindingsAtOrAbove(findings []Finding, threshold Severity) bool {
	minRank := threshold.Rank()
	for _, f := range findings {
		if f.Severity.Rank() >= minRank {
			return true
		}
	}
	return false
}

func sortFindings(findings []Finding) {
	slices.SortFunc(findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Column, b.Column),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Message, b.Message),
		)
	})
}

// All returns the full set of built-in security rules in ID order.
func All() []Rule {
	return []Rule{
		ARG001{},
		ARG002{},
		ARG003{},
		ARG004{},
		ARG005{},
		ARG006{},
		ARG007{},
		ARG008{},
	}
}
