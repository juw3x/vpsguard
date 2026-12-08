package linux

import (
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// UpdatesChecker audits automatic security updates configuration.
type UpdatesChecker struct{}

func (UpdatesChecker) Name() string   { return "System Updates" }
func (UpdatesChecker) Module() string { return "linux" }

func (UpdatesChecker) Run(sys audit.Sys) []audit.Finding {
	var findings []audit.Finding

	// Check Debian/Ubuntu unattended-upgrades
	if data, err := sys.ReadFile("/etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
		content := string(data)
		if strings.Contains(content, `APT::Periodic::Unattended-Upgrade "1"`) {
			findings = append(findings, audit.Finding{
				ID:          "UPD-001",
				Category:    audit.CategoryUpdates,
				Title:       "Automatic security updates enabled (unattended-upgrades)",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityMedium,
				Description: "APT unattended-upgrades is configured to apply security patches automatically.",
				Evidence:    `/etc/apt/apt.conf.d/20auto-upgrades: Unattended-Upgrade "1"`,
			})
			return findings
		}
	}

	// Check systemd timers for unattended-upgrades or dnf-automatic
	for _, unit := range []string{"unattended-upgrades", "dnf-automatic.timer", "yum-cron"} {
		out, err := sys.RunCommand("systemctl", "is-active", unit)
		if err == nil && strings.TrimSpace(out) == "active" {
			findings = append(findings, audit.Finding{
				ID:          "UPD-001",
				Category:    audit.CategoryUpdates,
				Title:       "Automatic security updates active (" + unit + ")",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityMedium,
				Description: "Automated security patching service is active.",
				Evidence:    "systemctl is-active " + unit + " -> active",
			})
			return findings
		}
	}

	findings = append(findings, audit.Finding{
		ID:          "UPD-001",
		Category:    audit.CategoryUpdates,
		Title:       "Automatic security updates not enabled",
		Status:      audit.StatusWarn,
		Severity:    audit.SeverityMedium,
		Description: "Neither unattended-upgrades nor dnf-automatic is active. Unpatched CVEs are a leading cause of VPS compromise.",
		Remediation: "sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades",
	})

	return findings
}
