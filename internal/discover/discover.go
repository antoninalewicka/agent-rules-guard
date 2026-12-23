// Package discover locates AI agent instruction files in a workspace.
package discover

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var exactNames = map[string]bool{
	"AGENTS.md":      true,
	"CLAUDE.md":      true,
	"SKILL.md":       true,
	".cursorrules":   true,
	".windsurfrules": true,
	".clinerules":    true,
}

var skippedDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
}

// IsAgentFile reports whether path matches a known AI agent instruction file.
func IsAgentFile(path string) bool {
	slash := filepath.ToSlash(filepath.Clean(path))
	base := filepath.Base(slash)
	if exactNames[base] {
		return true
	}
	if slash == ".github/copilot-instructions.md" || strings.HasSuffix(slash, "/.github/copilot-instructions.md") {
		return true
	}
	if strings.HasSuffix(slash, ".mdc") &&
		(strings.HasPrefix(slash, ".cursor/rules/") || strings.Contains(slash, "/.cursor/rules/")) {
		return true
	}
	return false
}

// Find returns a sorted, deduplicated list of files to scan across roots.
// Directories are walked recursively for known agent instruction files.
// Explicitly provided file paths are included as-is.
func Find(roots []string) ([]string, error) {
	seen := make(map[string]struct{})
	var results []string
	add := func(p string) {
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			return
		}
		seen[clean] = struct{}{}
		results = append(results, clean)
	}

	for _, root := range roots {
		info, err := os.Stat(root)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			add(root)
			continue
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if path != root && skippedDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			rel, relErr := filepath.Rel(root, path)
			if relErr != nil {
				return relErr
			}
			if IsAgentFile(rel) {
				add(path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	slices.Sort(results)
	return results, nil
}
