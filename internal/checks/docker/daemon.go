package docker

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// DaemonChecker audits Docker daemon socket permissions and daemon.json hardening.
type DaemonChecker struct{}

func (DaemonChecker) Name() string   { return "Docker Daemon" }
func (DaemonChecker) Module() string { return "docker" }

func (DaemonChecker) Run(sys audit.Sys) []audit.Finding {
	if _, err := sys.LookPath("docker"); err != nil {
		return []audit.Finding{{
			ID:          "DOC-000",
			Category:    audit.CategoryDocker,
			Title:       "Docker is not installed",
			Status:      audit.StatusSkip,
			Severity:    audit.SeverityInfo,
			Description: "Docker binary was not found in PATH; skipping Docker daemon checks.",
		}}
	}

	var findings []audit.Finding

	// DOC-001: /var/run/docker.sock permissions
	if info, err := sys.Stat("/var/run/docker.sock"); err == nil {
		perm := info.Mode().Perm()
		if perm&0o007 != 0 {
			findings = append(findings, audit.Finding{
				ID:          "DOC-001",
				Category:    audit.CategoryDocker,
				Title:       "Docker socket is world-accessible",
				Status:      audit.StatusFail,
				Severity:    audit.SeverityCritical,
				Description: fmt.Sprintf("/var/run/docker.sock has mode %04o, allowing any local user to gain root on the host.", perm),
				Evidence:    fmt.Sprintf("/var/run/docker.sock mode=%04o", perm),
				Remediation: "sudo chmod 660 /var/run/docker.sock && sudo chown root:docker /var/run/docker.sock",
			})
		} else {
			findings = append(findings, audit.Finding{
				ID:          "DOC-001",
				Category:    audit.CategoryDocker,
				Title:       "Docker socket permissions are restricted",
				Status:      audit.StatusPass,
				Severity:    audit.SeverityCritical,
				Description: fmt.Sprintf("/var/run/docker.sock mode is %04o (not world-accessible).", perm),
			})
		}
	}

	// DOC-008: /etc/docker/daemon.json hardening & log rotation
	if data, err := sys.ReadFile("/etc/docker/daemon.json"); err == nil {
		var cfg map[string]any
		if json.Unmarshal(data, &cfg) == nil {
			var missing []string
			if v, ok := cfg["no-new-privileges"].(bool); !ok || !v {
				missing = append(missing, "no-new-privileges: true")
			}
			if _, ok := cfg["log-opts"]; !ok {
				missing = append(missing, "log-opts (max-size / max-file)")
			}
			if len(missing) > 0 {
				findings = append(findings, audit.Finding{
					ID:          "DOC-008",
					Category:    audit.CategoryDocker,
					Title:       "Docker daemon.json missing recommended hardening",
					Status:      audit.StatusWarn,
					Severity:    audit.SeverityLow,
					Description: "Configuring default no-new-privileges and log rotation prevents privilege escalation and disk exhaustion.",
					Evidence:    "Missing in /etc/docker/daemon.json: " + strings.Join(missing, ", "),
					Remediation: `Add {"no-new-privileges": true, "log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}} to /etc/docker/daemon.json and restart docker.`,
				})
			} else {
				findings = append(findings, audit.Finding{
					ID:          "DOC-008",
					Category:    audit.CategoryDocker,
					Title:       "Docker daemon.json hardening configured",
					Status:      audit.StatusPass,
					Severity:    audit.SeverityLow,
					Description: "no-new-privileges and log rotation options are configured in /etc/docker/daemon.json.",
				})
			}
		}
	} else {
		findings = append(findings, audit.Finding{
			ID:          "DOC-008",
			Category:    audit.CategoryDocker,
			Title:       "No /etc/docker/daemon.json hardening config found",
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityLow,
			Description: "Docker runs with default daemon settings (unlimited JSON log growth and no default no-new-privileges).",
			Remediation: `Create /etc/docker/daemon.json with {"no-new-privileges": true, "log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}} and run 'sudo systemctl restart docker'.`,
		})
	}

	return findings
}
