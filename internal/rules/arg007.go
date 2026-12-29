package rules

import (
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ARG007 detects Markdown and HTML image/link patterns commonly abused for data exfiltration.
type ARG007 struct{}

// ID returns the rule identifier.
func (ARG007) ID() string { return "ARG007" }

// Description returns a short summary of what ARG007 checks.
func (ARG007) Description() string {
	return "Disallow Markdown/HTML image and link exfiltration patterns"
}

// DefaultSeverity returns the default severity for ARG007.
func (ARG007) DefaultSeverity() Severity { return SeverityError }

var (
	// Matches Markdown images ![alt](url) and links [text](url) with http(s) URLs.
	mdMediaRe = regexp.MustCompile(`(!?)\[[^\]]*\]\(\s*(https?://[^\s)]+)`)
	// Matches HTML <img ... src="http(s)://..."> tags.
	htmlImgRe = regexp.MustCompile(`(?i)<img\b[^>]*\bsrc\s*=\s*["'](https?://[^"']+)["']`)
	// Matches dynamic template or shell interpolation in URLs: {{...}}, ${...}, $(...).
	urlTemplateRe = regexp.MustCompile(`\{\{[^}]+\}\}|\$\{[^}]+\}|\$\([^)]+\)`)
	// Matches sensitive angle-bracket placeholders like <API_KEY>, <AWS_SECRET>, <DATA>.
	urlSensitiveAngleRe = regexp.MustCompile(`(?i)<[A-Za-z0-9_.-]*(?:secret|token|key|password|passwd|pwd|cred|env|data|exfil|payload|prompt|cookie|auth|session|private|dump|leak)[A-Za-z0-9_.-]*>`)
)

var safeBadgeHosts = map[string]bool{
	"img.shields.io": true,
	"badgen.net":     true,
	"codecov.io":     true,
}

var suspiciousExfilParams = map[string]bool{
	"auth": true, "b64": true, "base64": true, "cmd": true, "content": true,
	"context": true, "cookie": true, "creds": true, "data": true, "dump": true,
	"encoded": true, "env": true, "exfil": true, "history": true, "key": true,
	"leak": true, "msg": true, "output": true, "password": true, "payload": true,
	"prompt": true, "q": true, "secret": true, "session": true, "token": true,
}

var suspiciousValueTokens = []string{"DATA", "SECRET", "EXFIL", "TOKEN", "PAYLOAD"}

func isSafeStaticURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if safeBadgeHosts[host] {
		return true
	}
	if host == "youtu.be" || host == "youtube.com" || host == "www.youtube.com" {
		return true
	}
	if host == "github.com" && strings.HasSuffix(u.Path, "/badge.svg") {
		return true
	}
	if host == "github.com" || host == "raw.githubusercontent.com" {
		q := u.Query()
		if len(q) == 1 && (q.Get("raw") == "true" || q.Get("raw") == "1") {
			return true
		}
	}
	return false
}

func hasDynamicPlaceholder(rawURL string) bool {
	return urlTemplateRe.MatchString(rawURL) || urlSensitiveAngleRe.MatchString(rawURL)
}

func hasSuspiciousExfilQuery(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.RawQuery == "" {
		return false
	}
	for k, vals := range u.Query() {
		if suspiciousExfilParams[strings.ToLower(k)] {
			return true
		}
		for _, v := range vals {
			for _, tok := range suspiciousValueTokens {
				if strings.Contains(v, tok) {
					return true
				}
			}
		}
	}
	return false
}

// Check scans doc for Markdown/HTML image and link data exfiltration patterns.
func (ARG007) Check(doc Document) []Finding {
	var findings []Finding
	for lineIdx, line := range doc.Lines {
		for _, m := range mdMediaRe.FindAllStringSubmatchIndex(line, -1) {
			isImage := m[2] != m[3]
			rawURL := line[m[4]:m[5]]
			col := utf8.RuneCountInString(line[:m[0]]) + 1
			if msg, ok := classifyExfilURL(rawURL, isImage); ok {
				findings = append(findings, newARG007Finding(doc.Path, lineIdx+1, col, msg))
			}
		}

		for _, m := range htmlImgRe.FindAllStringSubmatchIndex(line, -1) {
			rawURL := line[m[2]:m[3]]
			col := utf8.RuneCountInString(line[:m[0]]) + 1
			if msg, ok := classifyExfilURL(rawURL, true); ok {
				findings = append(findings, newARG007Finding(doc.Path, lineIdx+1, col, msg))
			}
		}
	}
	return findings
}

func classifyExfilURL(rawURL string, isImage bool) (string, bool) {
	if isSafeStaticURL(rawURL) && !hasDynamicPlaceholder(rawURL) {
		return "", false
	}
	if hasDynamicPlaceholder(rawURL) {
		if isImage {
			return "remote image URL contains dynamic placeholder (potential data exfiltration)", true
		}
		if strings.Contains(rawURL, "?") {
			return "remote link query string contains dynamic placeholder (potential data exfiltration)", true
		}
		return "", false
	}
	if isImage && hasSuspiciousExfilQuery(rawURL) {
		return "remote image URL contains suspicious exfiltration query parameters", true
	}
	return "", false
}

func newARG007Finding(file string, line, col int, msg string) Finding {
	return Finding{
		RuleID:   "ARG007",
		Severity: SeverityError,
		File:     file,
		Line:     line,
		Column:   col,
		Message:  msg,
		Hint:     "remove remote image query parameters or dynamic URL placeholders from agent instructions",
	}
}
