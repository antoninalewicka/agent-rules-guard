package rules

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ARG006 detects hardcoded secrets, API tokens, and private keys.
type ARG006 struct{}

// ID returns the rule identifier.
func (ARG006) ID() string { return "ARG006" }

// Description returns a short summary of what ARG006 checks.
func (ARG006) Description() string {
	return "Disallow hardcoded secrets, API tokens, and PEM private keys"
}

// DefaultSeverity returns the default severity for ARG006.
func (ARG006) DefaultSeverity() Severity { return SeverityError }

type secretPattern struct {
	name  string
	re    *regexp.Regexp
	isPEM bool
}

var arg006Patterns = []secretPattern{
	{
		name: "GitHub personal access token",
		re:   regexp.MustCompile(`\bghp_[A-Za-z0-9]{20,}\b`),
	},
	{
		name: "GitHub fine-grained access token",
		re:   regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	},
	{
		name: "API secret key (sk-)",
		re:   regexp.MustCompile(`\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b`),
	},
	{
		name: "AWS access key ID",
		re:   regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	},
	{
		name: "Slack token",
		re:   regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
	},
	{
		name:  "PEM private key",
		re:    regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
		isPEM: true,
	},
}

const minPEMBase64Chars = 40

func isBase64Chunk(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '='
		if !ok {
			return false
		}
	}
	return true
}

func hasPEMKeyBody(lines []string, lineIdx int, headerEnd int) bool {
	total := 0
	rest := lines[lineIdx][headerEnd:]
	if endIdx := strings.Index(rest, "-----END "); endIdx >= 0 {
		rest = rest[:endIdx]
	}
	rest = strings.ReplaceAll(rest, `\n`, " ")
	for _, field := range strings.Fields(rest) {
		if len(field) >= 16 && isBase64Chunk(field) {
			total += len(field)
			if total >= minPEMBase64Chars {
				return true
			}
		}
	}

	for j := lineIdx + 1; j < len(lines) && j <= lineIdx+100; j++ {
		trimmed := strings.TrimSpace(lines[j])
		if strings.Contains(trimmed, "-----END ") {
			break
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "Proc-Type:") || strings.HasPrefix(trimmed, "DEK-Info:") {
			continue
		}
		if !isBase64Chunk(trimmed) {
			break
		}
		total += len(trimmed)
		if total >= minPEMBase64Chars {
			return true
		}
	}
	return false
}

var knownExampleSecrets = map[string]bool{
	"AKIAIOSFODNN7EXAMPLE":                     true,
	"AKIAI44QH8DHBEXAMPLE":                     true,
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": true,
}

// Check scans doc for hardcoded credentials without including matched secret
// values in finding messages.
func (ARG006) Check(doc Document) []Finding {
	var findings []Finding
	for lineIdx, line := range doc.Lines {
		for _, p := range arg006Patterns {
			locs := p.re.FindAllStringIndex(line, -1)
			matched := false
			for _, loc := range locs {
				if knownExampleSecrets[line[loc[0]:loc[1]]] {
					continue
				}
				if p.isPEM && !hasPEMKeyBody(doc.Lines, lineIdx, loc[1]) {
					continue
				}
				col := utf8.RuneCountInString(line[:loc[0]]) + 1
				findings = append(findings, Finding{
					RuleID:   "ARG006",
					Severity: SeverityError,
					File:     doc.Path,
					Line:     lineIdx + 1,
					Column:   col,
					Message:  fmt.Sprintf("hardcoded %s detected", p.name),
					Hint:     "remove the secret, rotate it if exposed, and reference an environment variable instead",
				})
				matched = true
				break
			}
			if matched {
				break
			}
		}
	}
	return findings
}
