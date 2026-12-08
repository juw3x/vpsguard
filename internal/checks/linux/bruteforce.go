package linux

import (
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// BruteforceChecker verifies that fail2ban, crowdsec, or sshguard is active.
type BruteforceChecker struct{}

func (BruteforceChecker) Name() string   { return "Bruteforce Protection" }
func (BruteforceChecker) Module() string { return "linux" }

func (BruteforceChecker) Run(sys audit.Sys) []audit.Finding {
	services := []string{"fail2ban", "crowdsec", "sshguard"}
	for _, svc := range services {
		out, err := sys.RunCommand("systemctl", "is-active", svc)
		if err == nil && strings.TrimSpace(out) == "active" {
			return []audit.Finding{{
				ID:          "BF-001",
				Category:    audit.CategoryBruteforce,
				Title:       "Bruteforce protection active (" + svc + ")",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityMedium,
				Description: svc + " service is running and blocking repeated failed authentication attempts.",
				Evidence:    "systemctl is-active " + svc + " -> active",
			}}
		}
	}

	return []audit.Finding{{
		ID:          "BF-001",
		Category:    audit.CategoryBruteforce,
		Title:       "No bruteforce protection active",
		Status:      audit.StatusWarn,
		Severity:    audit.SeverityMedium,
		Description: "Neither fail2ban, crowdsec, nor sshguard is active on this host.",
		Evidence:    "Checked systemd units: fail2ban, crowdsec, sshguard",
		Remediation: "sudo apt update && sudo apt install -y fail2ban && sudo systemctl enable --now fail2ban",
	}}
}
