// Package config loads and evaluates .agent-rules-guard.yaml configuration files.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// DefaultFileName is the default configuration file name in a repository root.
const DefaultFileName = ".agent-rules-guard.yaml"

// Config represents the .agent-rules-guard.yaml configuration.
type Config struct {
	Ignore     []string                `yaml:"ignore"`
	ExtraFiles []string                `yaml:"extra_files"`
	Files      map[string]RuleOverride `yaml:"files"`
}

// RuleOverride configures rule suppressions for a specific file pattern.
type RuleOverride struct {
	Ignore []string `yaml:"ignore"`
}

// LoadFile reads and parses a YAML configuration file from disk.
func LoadFile(filePath string) (*Config, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", filePath, err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parse config %s: %w", filePath, err)
	}
	return cfg, nil
}

// Parse decodes YAML bytes into a Config, rejecting unknown fields.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return &cfg, nil
}

// IsIgnored reports whether ruleID is suppressed globally or for file.
func (c *Config) IsIgnored(ruleID, file string) bool {
	if c == nil {
		return false
	}
	if containsRule(c.Ignore, ruleID) {
		return true
	}
	normFile := filepath.ToSlash(filepath.Clean(file))
	for pattern, override := range c.Files {
		if matchFile(pattern, normFile) && containsRule(override.Ignore, ruleID) {
			return true
		}
	}
	return false
}

func containsRule(list []string, ruleID string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), ruleID) {
			return true
		}
	}
	return false
}

func matchFile(pattern, normFile string) bool {
	normPattern := filepath.ToSlash(filepath.Clean(pattern))
	if normPattern == normFile {
		return true
	}
	if ok, _ := path.Match(normPattern, normFile); ok {
		return true
	}
	if !strings.Contains(normPattern, "/") {
		if ok, _ := path.Match(normPattern, path.Base(normFile)); ok {
			return true
		}
	}
	return false
}
