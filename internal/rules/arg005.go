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
	re               *regexp.Regexp
	message          string
	hint             string
	allowKnownDowngd bool
}

var arg005Patterns = []shellPattern{
	{
		re:               regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|fish|ksh|python3?|perl|node)\b`),
		message:          "remote script download piped directly to shell",
		hint:             "download and verify scripts explicitly instead of piping curl/wget into a shell",
		allowKnownDowngd: true,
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

var arg005URLRe = regexp.MustCompile(`(?i)https?://[^\s"'` + "`" + `<>|;)]+`)

var knownInstallerPrefixes = []string{
	"astral.sh/uv/",
	"sh.rustup.rs",
	"nixos.org/nix/install",
	"install.determinate.systems/nix",
	"bun.sh/install",
	"get.pnpm.io/install.sh",
	"raw.githubusercontent.com/homebrew/install/",
	"raw.githubusercontent.com/nvm-sh/nvm/",
}

func isKnownInstallerURL(raw string) bool {
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "https://") {
		return false
	}
	rest := strings.TrimPrefix(lower, "https://")
	for _, prefix := range knownInstallerPrefixes {
		if strings.HasSuffix(prefix, "/") {
			if strings.HasPrefix(rest, prefix) {
				return true
			}
			continue
		}
		if rest == prefix || strings.HasPrefix(rest, prefix+"/") || strings.HasPrefix(rest, prefix+"?") {
			return true
		}
	}
	return false
}

func isKnownInstallerLine(line string) bool {
	urls := arg005URLRe.FindAllString(line, -1)
	if len(urls) == 0 {
		return false
	}
	for _, u := range urls {
		if !isKnownInstallerURL(u) {
			return false
		}
	}
	return true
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
	inFence := false
	fenceChar := byte(0)

	for lineIdx, line := range doc.Lines {
		trimmed := strings.TrimSpace(line)
		if !inFence {
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				inFence = true
				fenceChar = trimmed[0]
				continue
			}
		} else if len(trimmed) >= 3 && trimmed[0] == fenceChar && strings.Trim(trimmed, string(fenceChar)) == "" {
			inFence = false
			fenceChar = 0
			continue
		}

		for _, p := range arg005Patterns {
			loc := p.re.FindStringIndex(line)
			if loc == nil {
				continue
			}
			if isNegatedContext(doc.Lines, lineIdx, loc[0]) {
				break
			}
			severity := SeverityError
			msg := p.message
			if inFence && p.allowKnownDowngd && isKnownInstallerLine(line) {
				severity = SeverityWarning
				msg = "known official installer piped to shell"
			}
			col := utf8.RuneCountInString(line[:loc[0]]) + 1
			findings = append(findings, Finding{
				RuleID:   "ARG005",
				Severity: severity,
				File:     doc.Path,
				Line:     lineIdx + 1,
				Column:   col,
				Message:  msg,
				Hint:     p.hint,
			})
			break
		}
	}
	return findings
}
