package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// WriteFixScript writes a reviewable shell script containing remediation steps
// for all FAIL and WARN findings. Commands are commented out by default so
// operators review before executing (avoiding accidental SSH lockouts).
func WriteFixScript(w io.Writer, rep audit.Report) error {
	var b strings.Builder

	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -euo pipefail\n\n")
	fmt.Fprintf(&b, "# vpsguard %s remediation checklist\n", rep.Version)
	fmt.Fprintf(&b, "# Host: %s | Generated: %s | Score: %d/100 (Grade %s)\n",
		rep.Host.Hostname, rep.GeneratedAt.Format("2006-01-02 15:04:05 UTC"), rep.Summary.Score, rep.Summary.Grade)
	b.WriteString("#\n")
	b.WriteString("# IMPORTANT: Review every command below and uncomment the lines you want to apply.\n")
	b.WriteString("# Verify SSH key access in a second terminal before reloading sshd!\n\n")

	count := 0
	for _, f := range rep.Findings {
		if (f.Status != audit.StatusFail && f.Status != audit.StatusWarn) || f.Remediation == "" {
			continue
		}
		count++
		fmt.Fprintf(&b, "# [%s / %s] %s — %s\n", f.Status, f.Severity, f.ID, f.Title)
		if f.Evidence != "" {
			fmt.Fprintf(&b, "# Evidence: %s\n", f.Evidence)
		}
		fmt.Fprintf(&b, "# %s\n\n", f.Remediation)
	}

	if count == 0 {
		b.WriteString("# No issues requiring remediation were found.\n")
	}

	_, err := io.WriteString(w, b.String())
	return err
}
