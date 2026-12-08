package report

import (
	"encoding/json"
	"io"

	"github.com/juw3x/vpsguard/internal/audit"
)

// WriteJSON serializes the report as indented JSON.
func WriteJSON(w io.Writer, rep audit.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
