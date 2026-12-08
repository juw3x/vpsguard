package linux

import (
	"fmt"
	"sort"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// PortsChecker inspects listening network sockets for risky public bindings.
type PortsChecker struct{}

func (PortsChecker) Name() string   { return "Listening Ports" }
func (PortsChecker) Module() string { return "linux" }

var dangerousPorts = map[string]string{
	"2375":  "Docker unencrypted API",
	"3306":  "MySQL/MariaDB",
	"5432":  "PostgreSQL",
	"6379":  "Redis",
	"9200":  "Elasticsearch",
	"11211": "Memcached",
	"27017": "MongoDB",
	"5984":  "CouchDB",
	"23":    "Telnet",
	"21":    "FTP",
}

func (PortsChecker) Run(sys audit.Sys) []audit.Finding {
	out, err := sys.RunCommand("ss", "-tulnp")
	if err != nil {
		out, err = sys.RunCommand("netstat", "-tulnp")
		if err != nil {
			return []audit.Finding{{
				ID:          "NET-000",
				Category:    audit.CategoryNetwork,
				Title:       "Could not inspect listening ports",
				Status:      audit.StatusSkip,
				Severity:    audit.SeverityInfo,
				Description: "Neither 'ss' nor 'netstat' succeeded.",
			}}
		}
	}

	exposedDangerous := make(map[string]string)
	publicPorts := make(map[string]bool)

	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Netid") || strings.HasPrefix(line, "Proto") || strings.HasPrefix(line, "Active") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		// ss format: Netid State Recv-Q Send-Q Local_Address:Port Peer_Address:Port Process
		localAddr := fields[4]
		if strings.HasPrefix(fields[0], "tcp") || strings.HasPrefix(fields[0], "udp") {
			if len(fields) >= 4 && !strings.Contains(localAddr, ":") && strings.Contains(fields[3], ":") {
				localAddr = fields[3]
			}
		}

		host, port := splitHostPort(localAddr)
		if port == "" {
			continue
		}
		if isWildcardBind(host) {
			publicPorts[port] = true
			if svc, risky := dangerousPorts[port]; risky {
				exposedDangerous[port] = fmt.Sprintf("%s:%s (%s)", host, port, svc)
			}
		}
	}

	var findings []audit.Finding

	if len(exposedDangerous) > 0 {
		var list []string
		for _, desc := range exposedDangerous {
			list = append(list, desc)
		}
		sort.Strings(list)
		findings = append(findings, audit.Finding{
			ID:          "NET-001",
			Category:    audit.CategoryNetwork,
			Title:       "Sensitive service port(s) bound to all interfaces",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityCritical,
			Description: "Database, cache, or insecure management ports are listening on 0.0.0.0 / :: instead of localhost.",
			Evidence:    strings.Join(list, ", "),
			Remediation: "Reconfigure these services to bind to 127.0.0.1 (or private VPN/WireGuard IP) and block external access in your firewall.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "NET-001",
			Category:    audit.CategoryNetwork,
			Title:       "No high-risk database/legacy ports exposed publicly",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityCritical,
			Description: "No common database, cache, or unencrypted Docker API ports are bound to 0.0.0.0 / ::.",
		})
	}

	if len(publicPorts) > 6 {
		var ports []string
		for p := range publicPorts {
			ports = append(ports, p)
		}
		sort.Strings(ports)
		findings = append(findings, audit.Finding{
			ID:          "NET-002",
			Category:    audit.CategoryNetwork,
			Title:       fmt.Sprintf("Many wildcard listening ports (%d)", len(publicPorts)),
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityLow,
			Description: "A large number of ports are bound to all interfaces, widening the server's attack surface.",
			Evidence:    "Ports: " + strings.Join(ports, ", "),
			Remediation: "Audit 'sudo ss -tulnp' and bind internal services to 127.0.0.1.",
		})
	}

	return findings
}

func splitHostPort(addr string) (string, string) {
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return "", ""
	}
	return addr[:idx], addr[idx+1:]
}

func isWildcardBind(host string) bool {
	switch host {
	case "0.0.0.0", "*", "::", "[::]":
		return true
	default:
		return false
	}
}
