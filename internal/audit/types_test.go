package audit

import "testing"

func TestCalculateSummary(t *testing.T) {
	findings := []Finding{
		{ID: "1", Status: StatusPass, Severity: SeverityCritical},
		{ID: "2", Status: StatusFail, Severity: SeverityCritical}, // -20
		{ID: "3", Status: StatusFail, Severity: SeverityHigh},     // -12
		{ID: "4", Status: StatusWarn, Severity: SeverityMedium},   // -4
		{ID: "5", Status: StatusSkip, Severity: SeverityInfo},
	}

	s := CalculateSummary(findings)
	if s.Score != 64 {
		t.Fatalf("expected score 64, got %d", s.Score)
	}
	if s.Grade != "D" {
		t.Fatalf("expected grade D, got %s", s.Grade)
	}
	if s.Passed != 1 || s.Failed != 2 || s.Warnings != 1 || s.Skipped != 1 {
		t.Fatalf("unexpected counts: %+v", s)
	}
	if s.Critical != 1 || s.High != 1 || s.Medium != 1 {
		t.Fatalf("unexpected severity counts: %+v", s)
	}
}
