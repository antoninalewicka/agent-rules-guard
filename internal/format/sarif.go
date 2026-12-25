package format

import (
	"encoding/json"
	"io"
	"path/filepath"
	"strings"

	"github.com/antoninalewicka/agent-rules-guard/internal/rules"
)

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	toolInfoURI  = "https://github.com/antoninalewicka/agent-rules-guard"
	ruleDocsBase = toolInfoURI + "/blob/main/docs/rules.md#"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	ShortDescription     sarifMessage    `json:"shortDescription"`
	HelpURI              string          `json:"helpUri,omitempty"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

// WriteSARIF encodes findings as a SARIF 2.1.0 log compatible with GitHub Code Scanning.
func WriteSARIF(w io.Writer, findings []rules.Finding, allRules []rules.Rule, version string) error {
	driverRules := make([]sarifRule, 0, len(allRules))
	for _, r := range allRules {
		driverRules = append(driverRules, sarifRule{
			ID:                   r.ID(),
			ShortDescription:     sarifMessage{Text: r.Description()},
			HelpURI:              ruleDocsBase + strings.ToLower(r.ID()),
			DefaultConfiguration: sarifRuleConfig{Level: sarifLevel(r.DefaultSeverity())},
		})
	}

	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		msg := f.Message
		if f.Hint != "" {
			msg += " (hint: " + f.Hint + ")"
		}
		uri := strings.TrimPrefix(filepath.ToSlash(f.File), "./")
		phys := sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: uri},
		}
		if f.Line > 0 {
			phys.Region = &sarifRegion{
				StartLine:   f.Line,
				StartColumn: f.Column,
			}
		}
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{{PhysicalLocation: phys}},
		})
	}

	log := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "agent-rules-guard",
						Version:        version,
						InformationURI: toolInfoURI,
						Rules:          driverRules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func sarifLevel(sev rules.Severity) string {
	switch sev {
	case rules.SeverityError:
		return "error"
	case rules.SeverityWarning:
		return "warning"
	default:
		return "note"
	}
}
