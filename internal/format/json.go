package format

import (
	"encoding/json"
	"io"

	"github.com/antoninalewicka/agent-rules-guard/internal/rules"
)

// WriteJSON encodes findings as a pretty-printed JSON array.
func WriteJSON(w io.Writer, findings []rules.Finding) error {
	if findings == nil {
		findings = []rules.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}
