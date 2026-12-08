package linux

import (
	"fmt"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// UsersChecker audits accounts, UID 0 users, sudoers, and shadow permissions.
type UsersChecker struct{}

func (UsersChecker) Name() string   { return "Users & Permissions" }
func (UsersChecker) Module() string { return "linux" }

func (UsersChecker) Run(sys audit.Sys) []audit.Finding {
	var findings []audit.Finding

	// USR-001: Additional UID 0 accounts
	if data, err := sys.ReadFile("/etc/passwd"); err == nil {
		var extraRoots []string
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Split(strings.TrimSpace(line), ":")
			if len(parts) >= 3 && parts[2] == "0" && parts[0] != "root" {
				extraRoots = append(extraRoots, parts[0])
			}
		}
		if len(extraRoots) > 0 {
			findings = append(findings, audit.Finding{
				ID:          "USR-001",
				Category:    audit.CategoryUsers,
				Title:       "Non-root account(s) with UID 0 detected",
				Status:      audit.StatusFail,
				Severity:    audit.SeverityCritical,
				Description: "Accounts with UID 0 have full superuser privileges equivalent to root.",
				Evidence:    "UID 0 accounts: " + strings.Join(extraRoots, ", "),
				Remediation: "Remove or reassign UID for unauthorized root-equivalent users: sudo userdel <user>",
			})
		} else {
			findings = append(findings, audit.Finding{
				ID:          "USR-001",
				Category:    audit.CategoryUsers,
				Title:       "Only 'root' has UID 0",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityCritical,
				Description: "No unexpected root-equivalent accounts found in /etc/passwd.",
			})
		}
	}

	// USR-002: Empty password hashes in /etc/shadow
	if data, err := sys.ReadFile("/etc/shadow"); err == nil {
		var emptyPass []string
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Split(strings.TrimSpace(line), ":")
			if len(parts) >= 2 && parts[0] != "" && parts[1] == "" {
				emptyPass = append(emptyPass, parts[0])
			}
		}
		if len(emptyPass) > 0 {
			findings = append(findings, audit.Finding{
				ID:          "USR-002",
				Category:    audit.CategoryUsers,
				Title:       "Account(s) with empty password found",
				Status:      audit.StatusFail,
				Severity:    audit.SeverityCritical,
				Description: "Users with empty password fields in /etc/shadow may allow passwordless login.",
				Evidence:    "Users: " + strings.Join(emptyPass, ", "),
				Remediation: "Lock or set passwords: sudo passwd -l <user>",
			})
		} else {
			findings = append(findings, audit.Finding{
				ID:          "USR-002",
				Category:    audit.CategoryUsers,
				Title:       "No accounts with empty passwords",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityCritical,
				Description: "All entries in /etc/shadow have a password hash or are locked.",
			})
		}
	} else {
		findings = append(findings, audit.Finding{
			ID:          "USR-002",
			Category:    audit.CategoryUsers,
			Title:       "Skipped /etc/shadow empty-password check",
			Status:      audit.StatusSkip,
			Severity:    audit.SeverityInfo,
			Description: "Run vpsguard with sudo to inspect /etc/shadow.",
		})
	}

	// USR-003: NOPASSWD: ALL in sudoers
	var nopasswdHits []string
	sudoFiles := []string{"/etc/sudoers"}
	if dropins, err := sys.Glob("/etc/sudoers.d/*"); err == nil {
		sudoFiles = append(sudoFiles, dropins...)
	}
	sudoReadable := false
	for _, f := range sudoFiles {
		data, err := sys.ReadFile(f)
		if err != nil {
			continue
		}
		sudoReadable = true
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.Contains(trimmed, "NOPASSWD:") && strings.Contains(trimmed, "ALL") {
				nopasswdHits = append(nopasswdHits, fmt.Sprintf("%s: %s", f, trimmed))
			}
		}
	}
	if sudoReadable {
		if len(nopasswdHits) > 0 {
			findings = append(findings, audit.Finding{
				ID:          "USR-003",
				Category:    audit.CategoryUsers,
				Title:       "Unrestricted NOPASSWD sudo rule detected",
				Status:      audit.StatusWarn,
				Severity:    audit.SeverityHigh,
				Description: "Users with NOPASSWD: ALL can escalate to root without re-authenticating if their account is compromised.",
				Evidence:    strings.Join(nopasswdHits, " | "),
				Remediation: "Require a password for sudo or restrict NOPASSWD to specific commands via 'sudo visudo'.",
			})
		} else {
			findings = append(findings, audit.Finding{
				ID:          "USR-003",
				Category:    audit.CategoryUsers,
				Title:       "No unrestricted NOPASSWD sudo rules",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityHigh,
				Description: "No blanket NOPASSWD: ALL entries found in sudoers.",
			})
		}
	}

	// USR-004: /etc/shadow file permissions
	if info, err := sys.Stat("/etc/shadow"); err == nil {
		perm := info.Mode().Perm()
		if perm&0o007 != 0 {
			findings = append(findings, audit.Finding{
				ID:          "USR-004",
				Category:    audit.CategoryUsers,
				Title:       "/etc/shadow is world-accessible",
				Status:      audit.StatusFail,
				Severity:    audit.SeverityCritical,
				Description: fmt.Sprintf("/etc/shadow has overly permissive mode %04o.", perm),
				Evidence:    fmt.Sprintf("mode=%04o", perm),
				Remediation: "sudo chmod 640 /etc/shadow && sudo chown root:shadow /etc/shadow",
			})
		} else {
			findings = append(findings, audit.Finding{
				ID:          "USR-004",
				Category:    audit.CategoryUsers,
				Title:       "/etc/shadow permissions are secure",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityHigh,
				Description: fmt.Sprintf("/etc/shadow mode is %04o (not world-readable).", perm),
			})
		}
	}

	return findings
}
