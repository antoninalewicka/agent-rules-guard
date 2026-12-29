package rules

import (
	"regexp"
	"strings"
)

var inlineIgnoreRe = regexp.MustCompile(`(?i)^agent-rules-guard\s+ignore=([A-Za-z]+[0-9]+(?:\s*,\s*[A-Za-z]+[0-9]+)*)$`)

// parseIgnoreDirective parses the inner body of an HTML comment and returns
// normalized uppercase rule IDs if it is a strict inline ignore directive.
func parseIgnoreDirective(body string) ([]string, bool) {
	if strings.ContainsRune(body, '\n') {
		return nil, false
	}
	m := inlineIgnoreRe.FindStringSubmatch(strings.TrimSpace(body))
	if m == nil {
		return nil, false
	}
	parts := strings.Split(m[1], ",")
	ids := make([]string, 0, len(parts))
	for _, p := range parts {
		ids = append(ids, strings.ToUpper(strings.TrimSpace(p)))
	}
	return ids, true
}

// parseInlineIgnores scans document lines for standalone Hadolint-style
// <!-- agent-rules-guard ignore=ARG00X,... --> directives and returns a map
// from 1-based target line number (the next line) to suppressed rule IDs.
func parseInlineIgnores(lines []string) map[int]map[string]bool {
	var ignores map[int]map[string]bool
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "<!--") || !strings.HasSuffix(trimmed, "-->") {
			continue
		}
		body := trimmed[4 : len(trimmed)-3]
		if strings.Contains(body, "-->") {
			continue
		}
		ids, ok := parseIgnoreDirective(body)
		if !ok {
			continue
		}
		targetLine := i + 2
		if ignores == nil {
			ignores = make(map[int]map[string]bool)
		}
		if ignores[targetLine] == nil {
			ignores[targetLine] = make(map[string]bool, len(ids))
		}
		for _, id := range ids {
			ignores[targetLine][id] = true
		}
	}
	return ignores
}
