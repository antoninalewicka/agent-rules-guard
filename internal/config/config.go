// Package config loads and evaluates .agent-rules-guard.yaml configuration files.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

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
