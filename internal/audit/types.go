package audit

import (
	"math"
	"time"
)

// Severity represents the security impact of a finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// Status represents the outcome of a single security check.
type Status string

const (
	StatusPass Status = "PASS"
	StatusFail Status = "FAIL"
	StatusWarn Status = "WARN"
	StatusSkip Status = "SKIP"
)

// Category groups related security checks.
type Category string

const (
	CategorySSH        Category = "SSH"
	CategoryFirewall   Category = "Firewall"
	CategoryNetwork    Category = "Network"
	CategoryUsers      Category = "Users & Auth"
	CategoryBruteforce Category = "Bruteforce Protection"
	CategoryUpdates    Category = "System Updates"
	CategoryKernel     Category = "Kernel Hardening"
	CategoryDocker     Category = "Docker"
	CategoryWeb        Category = "Web & TLS"
)

// Finding is the result of a single security check.
type Finding struct {
	ID          string   `json:"id"`
	Category    Category `json:"category"`
	Title       string   `json:"title"`
	Status      Status   `json:"status"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
}

// HostInfo holds basic metadata about the audited server.
type HostInfo struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Kernel    string `json:"kernel"`
	Arch      string `json:"arch"`
	IsRoot    bool   `json:"is_root"`
	DemoMode  bool   `json:"demo_mode,omitempty"`
}

// Summary contains aggregate counts and the overall security score.
type Summary struct {
	Score    int    `json:"score"`
	Grade    string `json:"grade"`
	Total    int    `json:"total"`
	Passed   int    `json:"passed"`
	Failed   int    `json:"failed"`
	Warnings int    `json:"warnings"`
	Skipped  int    `json:"skipped"`
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
}

// Report is the complete output of a vpsguard scan.
type Report struct {
	Version     string    `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	Host        HostInfo  `json:"host"`
	Summary     Summary   `json:"summary"`
	Findings    []Finding `json:"findings"`
}

// CalculateSummary computes score (0-100), letter grade, and counts from findings.
func CalculateSummary(findings []Finding) Summary {
	var s Summary
	s.Total = len(findings)

	penalty := 0.0
	for _, f := range findings {
		switch f.Status {
		case StatusPass:
			s.Passed++
		case StatusSkip:
			s.Skipped++
		case StatusFail:
			s.Failed++
			switch f.Severity {
			case SeverityCritical:
				s.Critical++
				penalty += 20
			case SeverityHigh:
				s.High++
				penalty += 12
			case SeverityMedium:
				s.Medium++
				penalty += 6
			case SeverityLow:
				s.Low++
				penalty += 2
			}
		case StatusWarn:
			s.Warnings++
			switch f.Severity {
			case SeverityCritical:
				s.Critical++
				penalty += 12
			case SeverityHigh:
				s.High++
				penalty += 7
			case SeverityMedium:
				s.Medium++
				penalty += 4
			case SeverityLow:
				s.Low++
				penalty += 1
			}
		}
	}

	score := int(math.Round(100.0 - penalty))
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	s.Score = score

	switch {
	case score >= 90:
		s.Grade = "A"
	case score >= 80:
		s.Grade = "B"
	case score >= 65:
		s.Grade = "C"
	case score >= 45:
		s.Grade = "D"
	default:
		s.Grade = "F"
	}

	return s
}

// SeverityRank returns a sortable rank where higher is more severe.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	default:
		return 1
	}
}
