package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/juw3x/vpsguard/internal/audit"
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
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	ShortDescription sarifMessage `json:"shortDescription"`
	FullDescription  sarifMessage `json:"fullDescription,omitempty"`
	Help             sarifMessage `json:"help,omitempty"`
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
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

// WriteSARIF writes findings in SARIF 2.1.0 format for GitHub Code Scanning.
func WriteSARIF(w io.Writer, rep audit.Report) error {
	seenRules := make(map[string]bool)
	var rules []sarifRule
	var results []sarifResult

	for _, f := range rep.Findings {
		if f.Status != audit.StatusFail && f.Status != audit.StatusWarn {
			continue
		}
		if !seenRules[f.ID] {
			seenRules[f.ID] = true
			rules = append(rules, sarifRule{
				ID:               f.ID,
				ShortDescription: sarifMessage{Text: f.Title},
				FullDescription:  sarifMessage{Text: f.Description},
				Help:             sarifMessage{Text: f.Remediation},
			})
		}

		msg := f.Description
		if f.Evidence != "" {
			msg = fmt.Sprintf("%s Evidence: %s", msg, f.Evidence)
		}
		if f.Remediation != "" {
			msg = fmt.Sprintf("%s Remediation: %s", msg, f.Remediation)
		}

		results = append(results, sarifResult{
			RuleID:  f.ID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{
						URI: fmt.Sprintf("host/%s/%s", rep.Host.Hostname, f.ID),
					},
				},
			}},
		})
	}

	if rules == nil {
		rules = []sarifRule{}
	}
	if results == nil {
		results = []sarifResult{}
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "vpsguard",
					Version:        rep.Version,
					InformationURI: "https://github.com/juw3x/vpsguard",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(sev audit.Severity) string {
	switch sev {
	case audit.SeverityCritical, audit.SeverityHigh:
		return "error"
	case audit.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
