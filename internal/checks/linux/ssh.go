package linux

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// SSHChecker audits OpenSSH server configuration.
type SSHChecker struct{}

func (SSHChecker) Name() string   { return "SSH Hardening" }
func (SSHChecker) Module() string { return "linux" }

type sshOption struct {
	Value  string
	Source string
}

func (SSHChecker) Run(sys audit.Sys) []audit.Finding {
	opts, filesRead := parseSSHConfig(sys)
	if filesRead == 0 {
		return []audit.Finding{{
			ID:          "SSH-000",
			Category:    audit.CategorySSH,
			Title:       "OpenSSH server config not found",
			Status:      audit.StatusSkip,
			Severity:    audit.SeverityInfo,
			Description: "Could not read /etc/ssh/sshd_config (OpenSSH may not be installed or insufficient permissions).",
		}}
	}

	var findings []audit.Finding

	// SSH-001: PermitRootLogin
	if opt, ok := opts["permitrootlogin"]; ok {
		val := strings.ToLower(opt.Value)
		switch val {
		case "no":
			findings = append(findings, audit.Finding{
				ID:          "SSH-001",
				Category:    audit.CategorySSH,
				Title:       "Root SSH login disabled",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityCritical,
				Description: "Direct root login over SSH is disabled.",
				Evidence:    fmt.Sprintf("%s: PermitRootLogin %s", opt.Source, opt.Value),
			})
		case "prohibit-password", "without-password", "forced-commands-only":
			findings = append(findings, audit.Finding{
				ID:          "SSH-001",
				Category:    audit.CategorySSH,
				Title:       "Root SSH login restricted to keys",
				Status:      audit.StatusWarn,
				Severity:    audit.SeverityMedium,
				Description: "Root password login is blocked, but key-based root login is still allowed. Using a dedicated sudo user is safer.",
				Evidence:    fmt.Sprintf("%s: PermitRootLogin %s", opt.Source, opt.Value),
				Remediation: "Create a sudo user, verify access, then set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd.",
			})
		default:
			findings = append(findings, audit.Finding{
				ID:          "SSH-001",
				Category:    audit.CategorySSH,
				Title:       "Root SSH login enabled",
				Status:      audit.StatusFail,
				Severity:    audit.SeverityCritical,
				Description: "PermitRootLogin allows direct root authentication over SSH, making the server a prime target for brute-force attacks.",
				Evidence:    fmt.Sprintf("%s: PermitRootLogin %s", opt.Source, opt.Value),
				Remediation: "sudo sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && sudo systemctl reload sshd",
			})
		}
	} else {
		findings = append(findings, audit.Finding{
			ID:          "SSH-001",
			Category:    audit.CategorySSH,
			Title:       "PermitRootLogin not explicitly disabled",
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityMedium,
			Description: "PermitRootLogin is not explicitly set (OpenSSH default is 'prohibit-password'). Explicitly setting 'no' is recommended.",
			Remediation: "Add 'PermitRootLogin no' to /etc/ssh/sshd_config.d/99-hardening.conf and reload sshd.",
		})
	}

	// SSH-002: PasswordAuthentication
	if opt, ok := opts["passwordauthentication"]; ok && strings.EqualFold(opt.Value, "no") {
		findings = append(findings, audit.Finding{
			ID:          "SSH-002",
			Category:    audit.CategorySSH,
			Title:       "SSH password authentication disabled",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityHigh,
			Description: "PasswordAuthentication is disabled; SSH requires public-key authentication.",
			Evidence:    fmt.Sprintf("%s: PasswordAuthentication %s", opt.Source, opt.Value),
		})
	} else {
		ev := "Default (yes) — not explicitly disabled in sshd_config"
		if opt, ok := opts["passwordauthentication"]; ok {
			ev = fmt.Sprintf("%s: PasswordAuthentication %s", opt.Source, opt.Value)
		}
		findings = append(findings, audit.Finding{
			ID:          "SSH-002",
			Category:    audit.CategorySSH,
			Title:       "SSH password authentication enabled",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityHigh,
			Description: "SSH accepts password logins, exposing the server to credential stuffing and brute-force attacks.",
			Evidence:    ev,
			Remediation: "Ensure your SSH key works first, then set 'PasswordAuthentication no' in /etc/ssh/sshd_config.d/99-hardening.conf and reload sshd.",
		})
	}

	// SSH-003: PermitEmptyPasswords
	if opt, ok := opts["permitemptypasswords"]; ok && strings.EqualFold(opt.Value, "yes") {
		findings = append(findings, audit.Finding{
			ID:          "SSH-003",
			Category:    audit.CategorySSH,
			Title:       "SSH empty passwords permitted",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityCritical,
			Description: "PermitEmptyPasswords is set to 'yes', allowing accounts with empty passwords to log in.",
			Evidence:    fmt.Sprintf("%s: PermitEmptyPasswords yes", opt.Source),
			Remediation: "Set 'PermitEmptyPasswords no' in /etc/ssh/sshd_config and reload sshd.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "SSH-003",
			Category:    audit.CategorySSH,
			Title:       "SSH empty passwords forbidden",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityCritical,
			Description: "PermitEmptyPasswords is disabled.",
		})
	}

	// SSH-004: MaxAuthTries
	if opt, ok := opts["maxauthtries"]; ok {
		n, err := strconv.Atoi(opt.Value)
		if err == nil && n <= 4 {
			findings = append(findings, audit.Finding{
				ID:          "SSH-004",
				Category:    audit.CategorySSH,
				Title:       "SSH MaxAuthTries properly limited",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityLow,
				Description: "MaxAuthTries limits authentication attempts per connection.",
				Evidence:    fmt.Sprintf("%s: MaxAuthTries %d", opt.Source, n),
			})
		} else {
			findings = append(findings, audit.Finding{
				ID:          "SSH-004",
				Category:    audit.CategorySSH,
				Title:       "SSH MaxAuthTries is too high",
				Status:      audit.StatusWarn,
				Severity:    audit.SeverityLow,
				Description: "High MaxAuthTries allows more password/key guesses per single TCP connection.",
				Evidence:    fmt.Sprintf("%s: MaxAuthTries %s", opt.Source, opt.Value),
				Remediation: "Set 'MaxAuthTries 3' in /etc/ssh/sshd_config.d/99-hardening.conf and reload sshd.",
			})
		}
	} else {
		findings = append(findings, audit.Finding{
			ID:          "SSH-004",
			Category:    audit.CategorySSH,
			Title:       "SSH MaxAuthTries uses default (6)",
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityLow,
			Description: "Lowering MaxAuthTries to 3–4 reduces brute-force attempts per connection.",
			Remediation: "Add 'MaxAuthTries 3' to /etc/ssh/sshd_config.d/99-hardening.conf and reload sshd.",
		})
	}

	// SSH-005: X11Forwarding
	if opt, ok := opts["x11forwarding"]; ok && strings.EqualFold(opt.Value, "yes") {
		findings = append(findings, audit.Finding{
			ID:          "SSH-005",
			Category:    audit.CategorySSH,
			Title:       "SSH X11Forwarding enabled",
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityLow,
			Description: "X11Forwarding is rarely needed on headless VPS servers and increases attack surface.",
			Evidence:    fmt.Sprintf("%s: X11Forwarding yes", opt.Source),
			Remediation: "Set 'X11Forwarding no' in /etc/ssh/sshd_config and reload sshd.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "SSH-005",
			Category:    audit.CategorySSH,
			Title:       "SSH X11Forwarding disabled",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityLow,
			Description: "X11Forwarding is not enabled.",
		})
	}

	return findings
}

// parseSSHConfig reads drop-in files first (sorted) and then /etc/ssh/sshd_config,
// following OpenSSH's "first obtained value wins" rule.
func parseSSHConfig(sys audit.Sys) (map[string]sshOption, int) {
	opts := make(map[string]sshOption)
	var files []string

	if dropins, err := sys.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		sort.Strings(dropins)
		files = append(files, dropins...)
	}
	files = append(files, "/etc/ssh/sshd_config")

	filesRead := 0
	for _, f := range files {
		data, err := sys.ReadFile(f)
		if err != nil {
			continue
		}
		filesRead++
		inMatch := false
		for _, rawLine := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// Strip inline comments
			if idx := strings.Index(line, "#"); idx >= 0 {
				line = strings.TrimSpace(line[:idx])
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			key := strings.ToLower(fields[0])
			if key == "match" {
				inMatch = true
				continue
			}
			if inMatch {
				continue
			}
			if _, exists := opts[key]; !exists {
				opts[key] = sshOption{
					Value:  strings.Join(fields[1:], " "),
					Source: f,
				}
			}
		}
	}

	return opts, filesRead
}
