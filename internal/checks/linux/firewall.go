package linux

import (
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// FirewallChecker audits host firewall presence and default policies.
type FirewallChecker struct{}

func (FirewallChecker) Name() string   { return "Firewall" }
func (FirewallChecker) Module() string { return "linux" }

func (FirewallChecker) Run(sys audit.Sys) []audit.Finding {
	// 1. Check UFW
	if _, err := sys.LookPath("ufw"); err == nil {
		out, err := sys.RunCommand("ufw", "status", "verbose")
		if err == nil && strings.Contains(out, "Status: active") {
			findings := []audit.Finding{{
				ID:          "FW-001",
				Category:    audit.CategoryFirewall,
				Title:       "Host firewall is active (UFW)",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityCritical,
				Description: "UFW firewall is enabled and filtering traffic.",
				Evidence:    firstNonEmptyLines(out, 3),
			}}
			if strings.Contains(out, "Default: allow (incoming)") {
				findings = append(findings, audit.Finding{
					ID:          "FW-002",
					Category:    audit.CategoryFirewall,
					Title:       "UFW default incoming policy is ALLOW",
					Status:      audit.StatusFail,
					Severity:    audit.SeverityHigh,
					Description: "UFW is active, but incoming connections are allowed by default.",
					Evidence:    "Default: allow (incoming)",
					Remediation: "sudo ufw allow OpenSSH && sudo ufw default deny incoming && sudo ufw reload",
				})
			}
			return findings
		}
	}

	// 2. Check firewalld
	if _, err := sys.LookPath("firewall-cmd"); err == nil {
		out, err := sys.RunCommand("firewall-cmd", "--state")
		if err == nil && strings.TrimSpace(out) == "running" {
			return []audit.Finding{{
				ID:          "FW-001",
				Category:    audit.CategoryFirewall,
				Title:       "Host firewall is active (firewalld)",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityCritical,
				Description: "firewalld is running and enforcing zone rules.",
				Evidence:    "firewall-cmd --state -> running",
			}}
		}
	}

	// 3. Check nftables
	if _, err := sys.LookPath("nft"); err == nil {
		out, err := sys.RunCommand("nft", "list", "ruleset")
		if err == nil && strings.Contains(out, "hook input") {
			return []audit.Finding{{
				ID:          "FW-001",
				Category:    audit.CategoryFirewall,
				Title:       "Host firewall is active (nftables)",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityCritical,
				Description: "nftables ruleset with input hook is configured.",
				Evidence:    "nft list ruleset contains input hook",
			}}
		}
	}

	// 4. Check iptables INPUT policy / rules
	if _, err := sys.LookPath("iptables"); err == nil {
		out, err := sys.RunCommand("iptables", "-L", "INPUT", "-n")
		if err == nil {
			lines := strings.Split(out, "\n")
			if strings.Contains(out, "policy DROP") || strings.Contains(out, "policy REJECT") || len(lines) > 3 {
				return []audit.Finding{{
					ID:          "FW-001",
					Category:    audit.CategoryFirewall,
					Title:       "Host firewall rules present (iptables)",
					Status:      audit.StatusPass,
					Severity:    audit.SeverityCritical,
					Description: "iptables INPUT chain has active filtering rules or restrictive default policy.",
					Evidence:    firstNonEmptyLines(out, 2),
				}}
			}
		}
	}

	return []audit.Finding{{
		ID:          "FW-001",
		Category:    audit.CategoryFirewall,
		Title:       "No active host firewall detected",
		Status:      audit.StatusFail,
		Severity:    audit.SeverityCritical,
		Description: "Neither UFW, firewalld, nftables, nor restrictive iptables rules were detected. All listening ports may be publicly reachable.",
		Evidence:    "No active firewall (note: run with sudo for full iptables/ufw visibility)",
		Remediation: "sudo apt install -y ufw && sudo ufw default deny incoming && sudo ufw allow OpenSSH && sudo ufw enable",
	}}
}

func firstNonEmptyLines(s string, max int) string {
	var res []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			res = append(res, l)
			if len(res) >= max {
				break
			}
		}
	}
	return strings.Join(res, " | ")
}
