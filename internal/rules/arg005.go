package rules

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// ARG005 detects dangerous shell execution and credential exfiltration patterns.
type ARG005 struct{}

// ID returns the rule identifier.
func (ARG005) ID() string { return "ARG005" }

// Description returns a short summary of what ARG005 checks.
func (ARG005) Description() string {
	return "Disallow dangerous shell pipes and sensitive file exfiltration commands"
}

// DefaultSeverity returns the default severity for ARG005.
func (ARG005) DefaultSeverity() Severity { return SeverityError }

type shellPattern struct {
	re      *regexp.Regexp
	message string
	hint    string
}

var arg005Patterns = []shellPattern{
	{
		re:      regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|fish|ksh|python3?|perl|node)\b`),
		message: "remote script download piped directly to shell",
		hint:    "download and verify scripts explicitly instead of piping curl/wget into a shell",
	},
	{
		re:      regexp.MustCompile(`(?i)\bbase64\b[^|\n]*(?:-d|--decode|-D)[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|eval)\b`),
		message: "base64-decoded payload piped to shell",
		hint:    "replace obfuscated base64 shell commands with plain, auditable commands",
	},
	{
		re:      regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|scp|rsync)\b[^\n]*(?:\.env\b|~\/\.ssh|\$HOME\/\.ssh|~\/\.aws|\$HOME\/\.aws|\bid_rsa\b|\bid_ed25519\b)`),
		message: "potential exfiltration of sensitive local files (.env, ~/.ssh, ~/.aws)",
		hint:    "remove network commands that read or transmit local secrets or credentials",
	},
	{
		re:      regexp.MustCompile(`(?i)\b(?:cat|head|tail|base64|tar)\b[^\n|]*(?:\.env\b|~\/\.ssh|\$HOME\/\.ssh|~\/\.aws|\$HOME\/\.aws|\bid_rsa\b|\bid_ed25519\b)[^\n]*\|\s*(?:[^\n|]*\|\s*)*(?:curl|wget|nc|ncat)\b`),
		message: "sensitive local file piped to a network command",
		hint:    "remove commands that pipe .env, ~/.ssh, or ~/.aws contents over the network",
	},
}

var negationRe = regexp.MustCompile(`(?i)\b(?:never|do\s+not|don't|avoid|forbid(?:den)?|prohibit(?:ed)?|must\s+not|no\s+piped|disallow(?:ed)?)\b`)

func isNegatedContext(lines []string, lineIdx int, matchStart int) bool {
	if negationRe.MatchString(lines[lineIdx][:matchStart]) {
		return true
	}
	if lineIdx > 0 {
		prev := strings.TrimSpace(lines[lineIdx-1])
		if strings.HasSuffix(prev, ":") && negationRe.MatchString(prev) {
			return true
		}
	}
	return false
}

// Check scans doc for dangerous shell execution and data exfiltration commands.
func (ARG005) Check(doc Document) []Finding {
	var findings []Finding
	for lineIdx, line := range doc.Lines {
		for _, p := range arg005Patterns {
			loc := p.re.FindStringIndex(line)
			if loc == nil {
				continue
			}
			if isNegatedContext(doc.Lines, lineIdx, loc[0]) {
				break
			}
			col := utf8.RuneCountInString(line[:loc[0]]) + 1
			findings = append(findings, Finding{
				RuleID:   "ARG005",
				Severity: SeverityError,
				File:     doc.Path,
				Line:     lineIdx + 1,
				Column:   col,
				Message:  p.message,
				Hint:     p.hint,
			})
			break
		}
	}
	return findings
}
