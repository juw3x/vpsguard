package docker

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// ContainersChecker inspects running Docker containers for security misconfigurations.
type ContainersChecker struct{}

func (ContainersChecker) Name() string   { return "Docker Containers" }
func (ContainersChecker) Module() string { return "docker" }

type inspectContainer struct {
	Name   string `json:"Name"`
	Config struct {
		User string   `json:"User"`
		Env  []string `json:"Env"`
	} `json:"Config"`
	HostConfig struct {
		Privileged   bool   `json:"Privileged"`
		NetworkMode  string `json:"NetworkMode"`
		PidMode      string `json:"PidMode"`
		IpcMode      string `json:"IpcMode"`
		Memory       int64  `json:"Memory"`
		Binds        []string `json:"Binds"`
		PortBindings map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	} `json:"HostConfig"`
	Mounts []struct {
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
}

var secretEnvKeywords = []string{
	"PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY",
	"PRIVATE_KEY", "ACCESS_KEY", "AUTH_KEY", "JWT", "DB_PASS", "POSTGRES_PASS",
}

func (ContainersChecker) Run(sys audit.Sys) []audit.Finding {
	runtimeBin := ""
	if _, err := sys.LookPath("docker"); err == nil {
		runtimeBin = "docker"
	} else if _, err := sys.LookPath("podman"); err == nil {
		runtimeBin = "podman"
	} else {
		return nil // Neither Docker nor Podman installed
	}

	psOut, err := sys.RunCommand(runtimeBin, "ps", "-q")
	if err != nil {
		return []audit.Finding{{
			ID:          "DOC-000",
			Category:    audit.CategoryDocker,
			Title:       "Could not query " + runtimeBin + " daemon",
			Status:      audit.StatusSkip,
			Severity:    audit.SeverityInfo,
			Description: "Failed to run '" + runtimeBin + " ps -q' (daemon stopped or insufficient permissions).",
			Evidence:    psOut,
		}}
	}

	var ids []string
	for _, line := range strings.Split(psOut, "\n") {
		id := strings.TrimSpace(line)
		if id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return []audit.Finding{{
			ID:          "DOC-002",
			Category:    audit.CategoryDocker,
			Title:       "No running " + runtimeBin + " containers",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityInfo,
			Description: runtimeBin + " is accessible and has no running containers to audit.",
		}}
	}

	args := append([]string{"inspect"}, ids...)
	inspectOut, err := sys.RunCommand(runtimeBin, args...)
	if err != nil {
		return []audit.Finding{{
			ID:          "DOC-000",
			Category:    audit.CategoryDocker,
			Title:       "Failed to inspect running " + runtimeBin + " containers",
			Status:      audit.StatusSkip,
			Severity:    audit.SeverityInfo,
			Description: runtimeBin + " inspect returned an error.",
			Evidence:    inspectOut,
		}}
	}

	var containers []inspectContainer
	if err := json.Unmarshal([]byte(inspectOut), &containers); err != nil {
		return []audit.Finding{{
			ID:          "DOC-000",
			Category:    audit.CategoryDocker,
			Title:       "Failed to parse docker inspect output",
			Status:      audit.StatusSkip,
			Severity:    audit.SeverityInfo,
			Description: err.Error(),
		}}
	}

	return analyzeContainers(containers)
}

func analyzeContainers(containers []inspectContainer) []audit.Finding {
	var (
		publicPorts []string
		privileged  []string
		sockMounts  []string
		hostModes   []string
		secretEnvs  []string
		noMemLimit  []string
		rootUsers   []string
	)

	for _, c := range containers {
		name := strings.TrimPrefix(c.Name, "/")

		// Public port bindings (0.0.0.0 / :: / empty HostIp) — bypasses UFW!
		for containerPort, bindings := range c.HostConfig.PortBindings {
			for _, b := range bindings {
				ip := b.HostIP
				if ip == "" || ip == "0.0.0.0" || ip == "::" {
					if ip == "" {
						ip = "0.0.0.0"
					}
					publicPorts = append(publicPorts, fmt.Sprintf("'%s' (%s:%s->%s)", name, ip, b.HostPort, containerPort))
				}
			}
		}

		// Privileged mode
		if c.HostConfig.Privileged {
			privileged = append(privileged, name)
		}

		// Docker / Podman socket mount
		mountsSock := false
		for _, m := range c.Mounts {
			if strings.Contains(m.Source, "docker.sock") || strings.Contains(m.Source, "podman.sock") {
				mountsSock = true
				break
			}
		}
		if !mountsSock {
			for _, b := range c.HostConfig.Binds {
				if strings.Contains(b, "docker.sock") || strings.Contains(b, "podman.sock") {
					mountsSock = true
					break
				}
			}
		}
		if mountsSock {
			sockMounts = append(sockMounts, name)
		}

		// Host namespaces
		var modes []string
		if c.HostConfig.NetworkMode == "host" {
			modes = append(modes, "net=host")
		}
		if c.HostConfig.PidMode == "host" {
			modes = append(modes, "pid=host")
		}
		if c.HostConfig.IpcMode == "host" {
			modes = append(modes, "ipc=host")
		}
		if len(modes) > 0 {
			hostModes = append(hostModes, fmt.Sprintf("'%s' (%s)", name, strings.Join(modes, ",")))
		}

		// Secrets in environment variables (report keys ONLY, never values!)
		var keys []string
		for _, kv := range c.Config.Env {
			k, _, found := strings.Cut(kv, "=")
			if !found {
				continue
			}
			upper := strings.ToUpper(k)
			for _, kw := range secretEnvKeywords {
				if strings.Contains(upper, kw) {
					keys = append(keys, k)
					break
				}
			}
		}
		if len(keys) > 0 {
			sort.Strings(keys)
			secretEnvs = append(secretEnvs, fmt.Sprintf("'%s': [%s]", name, strings.Join(keys, ", ")))
		}

		// Missing memory limit
		if c.HostConfig.Memory == 0 {
			noMemLimit = append(noMemLimit, name)
		}

		// Running as root
		u := strings.TrimSpace(c.Config.User)
		if u == "" || u == "0" || strings.HasPrefix(u, "0:") || u == "root" || strings.HasPrefix(u, "root:") {
			rootUsers = append(rootUsers, name)
		}
	}

	var findings []audit.Finding

	// DOC-002: 0.0.0.0 published ports (UFW bypass)
	if len(publicPorts) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "DOC-002",
			Category:    audit.CategoryDocker,
			Title:       "Docker port(s) published on 0.0.0.0 (bypasses UFW)",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityHigh,
			Description: "Docker modifies iptables directly and bypasses UFW rules when ports are bound to 0.0.0.0.",
			Evidence:    strings.Join(publicPorts, "; "),
			Remediation: "Bind internal ports to localhost: '-p 127.0.0.1:<port>:<port>' and expose public traffic via a reverse proxy (Caddy/Nginx).",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "DOC-002",
			Category:    audit.CategoryDocker,
			Title:       "No Docker ports published on 0.0.0.0",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityHigh,
			Description: "All container port bindings are restricted to specific interfaces or none are published.",
		})
	}

	// DOC-003: Privileged containers
	if len(privileged) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "DOC-003",
			Category:    audit.CategoryDocker,
			Title:       "Privileged Docker container(s) detected",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityCritical,
			Description: "Privileged containers disable isolation and have near-complete access to the host kernel and devices.",
			Evidence:    "Privileged containers: " + strings.Join(privileged, ", "),
			Remediation: "Remove '--privileged' and grant only the specific Linux capabilities required (--cap-add).",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "DOC-003",
			Category:    audit.CategoryDocker,
			Title:       "No privileged containers running",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityCritical,
			Description: "No running containers use --privileged mode.",
		})
	}

	// DOC-004: docker.sock mount
	if len(sockMounts) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "DOC-004",
			Category:    audit.CategoryDocker,
			Title:       "Container(s) mount /var/run/docker.sock",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityCritical,
			Description: "Any container with access to docker.sock can trivially escalate to root on the host.",
			Evidence:    "Containers mounting docker.sock: " + strings.Join(sockMounts, ", "),
			Remediation: "Remove the docker.sock mount or place a read-only docker-socket-proxy (e.g. tecnativa/docker-socket-proxy) in front.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "DOC-004",
			Category:    audit.CategoryDocker,
			Title:       "No containers mount /var/run/docker.sock",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityCritical,
			Description: "No running container has direct access to the host Docker socket.",
		})
	}

	// DOC-005: Host namespaces
	if len(hostModes) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "DOC-005",
			Category:    audit.CategoryDocker,
			Title:       "Container(s) sharing host network/PID/IPC namespace",
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityHigh,
			Description: "Sharing host namespaces weakens container isolation and exposes host services/processes.",
			Evidence:    strings.Join(hostModes, "; "),
			Remediation: "Use isolated Docker bridge networks instead of 'network_mode: host' unless strictly required.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "DOC-005",
			Category:    audit.CategoryDocker,
			Title:       "Containers use isolated namespaces",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityHigh,
			Description: "No containers share host network, PID, or IPC namespaces.",
		})
	}

	// DOC-006: Secrets in env
	if len(secretEnvs) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "DOC-006",
			Category:    audit.CategoryDocker,
			Title:       "Potential secrets in container environment variables",
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityMedium,
			Description: "Secrets passed via environment variables are visible in 'docker inspect', process listings, and crash dumps.",
			Evidence:    strings.Join(secretEnvs, "; "),
			Remediation: "Prefer Docker secrets or read-only mounted secret files (chmod 400) for sensitive credentials.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "DOC-006",
			Category:    audit.CategoryDocker,
			Title:       "No obvious secret variable names in container env",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityMedium,
			Description: "No common password/token/secret environment variable names detected.",
		})
	}

	// DOC-007: Memory limits
	if len(noMemLimit) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "DOC-007",
			Category:    audit.CategoryDocker,
			Title:       fmt.Sprintf("%d container(s) running without memory limits", len(noMemLimit)),
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityLow,
			Description: "Containers without memory limits can consume all host RAM and trigger OOM kills of critical services.",
			Evidence:    "Unbounded containers: " + strings.Join(noMemLimit, ", "),
			Remediation: "Set memory limits in docker-compose.yml (mem_limit / deploy.resources.limits.memory).",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "DOC-007",
			Category:    audit.CategoryDocker,
			Title:       "All running containers have memory limits",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityLow,
			Description: "Every running container defines an explicit memory limit.",
		})
	}

	// DOC-009: Root user containers
	if len(rootUsers) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "DOC-009",
			Category:    audit.CategoryDocker,
			Title:       fmt.Sprintf("%d container(s) running as root", len(rootUsers)),
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityMedium,
			Description: "Running container processes as root increases the impact of container-escape vulnerabilities.",
			Evidence:    "Root containers: " + strings.Join(rootUsers, ", "),
			Remediation: "Set a non-root USER in your Dockerfile or specify 'user: \"1000:1000\"' in docker-compose.yml.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "DOC-009",
			Category:    audit.CategoryDocker,
			Title:       "All running containers use non-root users",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityMedium,
			Description: "Every running container specifies a non-root user.",
		})
	}

	return findings
}
