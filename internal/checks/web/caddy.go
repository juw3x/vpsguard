package web

import (
	"fmt"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// CaddyChecker audits /etc/caddy/Caddyfile for HTTPS and security header misconfigurations.
type CaddyChecker struct{}

func (CaddyChecker) Name() string   { return "Caddy Web & TLS" }
func (CaddyChecker) Module() string { return "web" }

func (CaddyChecker) Run(sys audit.Sys) []audit.Finding {
	data, err := sys.ReadFile("/etc/caddy/Caddyfile")
	if err != nil {
		return nil // Caddy not installed; keep output clean
	}

	content := string(data)
	lower := strings.ToLower(content)

	var findings []audit.Finding

	// WEB-004: auto_https off or plain http:// site blocks
	var insecureBlocks []string
	if strings.Contains(lower, "auto_https off") {
		insecureBlocks = append(insecureBlocks, "global 'auto_https off'")
	}
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		l := strings.ToLower(line)
		if strings.HasPrefix(l, "http://") && !strings.Contains(l, "localhost") && !strings.Contains(l, "127.0.0.1") {
			insecureBlocks = append(insecureBlocks, line)
		}
	}

	if len(insecureBlocks) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "WEB-004",
			Category:    audit.CategoryWeb,
			Title:       "Caddy serves unencrypted HTTP or disables auto_https",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityHigh,
			Description: "Disabling automatic HTTPS or serving public domains over plain http:// exposes traffic to interception.",
			Evidence:    strings.Join(insecureBlocks, " | "),
			Remediation: "Remove 'auto_https off' and use domain names without 'http://' prefix in /etc/caddy/Caddyfile, then run 'sudo systemctl reload caddy'.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "WEB-004",
			Category:    audit.CategoryWeb,
			Title:       "Caddy automatic HTTPS is enabled",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityHigh,
			Description: "No 'auto_https off' or public plain-HTTP site blocks found in /etc/caddy/Caddyfile.",
		})
	}

	// WEB-005: Security headers (HSTS / X-Content-Type-Options)
	var missingHeaders []string
	if !strings.Contains(lower, "strict-transport-security") {
		missingHeaders = append(missingHeaders, "Strict-Transport-Security")
	}
	if !strings.Contains(lower, "x-content-type-options") {
		missingHeaders = append(missingHeaders, "X-Content-Type-Options")
	}

	if len(missingHeaders) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "WEB-005",
			Category:    audit.CategoryWeb,
			Title:       "Caddyfile missing recommended HTTP security headers",
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityLow,
			Description: "Adding HSTS and X-Content-Type-Options hardens browsers against downgrade and MIME-sniffing attacks.",
			Evidence:    fmt.Sprintf("Missing in /etc/caddy/Caddyfile: %s", strings.Join(missingHeaders, ", ")),
			Remediation: `Add a header block to Caddyfile: header { Strict-Transport-Security "max-age=31536000;" ; X-Content-Type-Options "nosniff" }`,
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "WEB-005",
			Category:    audit.CategoryWeb,
			Title:       "Caddyfile sets core HTTP security headers",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityLow,
			Description: "Both Strict-Transport-Security and X-Content-Type-Options are configured in /etc/caddy/Caddyfile.",
		})
	}

	return findings
}
