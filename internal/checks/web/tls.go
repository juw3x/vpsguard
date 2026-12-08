package web

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/juw3x/vpsguard/internal/audit"
)

// TLSChecker audits Nginx security settings and Let's Encrypt certificate expiry.
type TLSChecker struct {
	Now func() time.Time // optional clock override for tests
}

func (TLSChecker) Name() string   { return "Web & TLS" }
func (TLSChecker) Module() string { return "web" }

func (t TLSChecker) Run(sys audit.Sys) []audit.Finding {
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}

	var findings []audit.Finding
	findings = append(findings, checkNginx(sys)...)
	findings = append(findings, checkLetsEncryptCerts(sys, now())...)

	if len(findings) == 0 {
		return []audit.Finding{{
			ID:          "WEB-000",
			Category:    audit.CategoryWeb,
			Title:       "No Nginx or Let's Encrypt configs detected",
			Status:      audit.StatusSkip,
			Severity:    audit.SeverityInfo,
			Description: "Skipped web/TLS checks because neither /etc/nginx/nginx.conf nor /etc/letsencrypt/live certificates were found.",
		}}
	}

	return findings
}

func checkNginx(sys audit.Sys) []audit.Finding {
	mainCfg, err := sys.ReadFile("/etc/nginx/nginx.conf")
	if err != nil {
		return nil
	}

	files := map[string]string{"/etc/nginx/nginx.conf": string(mainCfg)}
	for _, pattern := range []string{"/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"} {
		matches, err := sys.Glob(pattern)
		if err != nil {
			continue
		}
		for _, p := range matches {
			if data, err := sys.ReadFile(p); err == nil {
				files[p] = string(data)
			}
		}
	}

	var legacyTLS []string
	serverTokensOff := false

	for path, content := range files {
		for _, raw := range strings.Split(content, "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			lower := strings.ToLower(line)
			if strings.Contains(lower, "server_tokens") && strings.Contains(lower, "off") {
				serverTokensOff = true
			}
			if strings.HasPrefix(lower, "ssl_protocols") {
				if strings.Contains(lower, "tlsv1 ") || strings.Contains(lower, "tlsv1;") ||
					strings.Contains(lower, "tlsv1.1") || strings.Contains(lower, "sslv3") {
					legacyTLS = append(legacyTLS, fmt.Sprintf("%s: %s", path, line))
				}
			}
		}
	}

	var findings []audit.Finding

	if len(legacyTLS) > 0 {
		findings = append(findings, audit.Finding{
			ID:          "WEB-001",
			Category:    audit.CategoryWeb,
			Title:       "Nginx allows deprecated TLS/SSL protocols",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityHigh,
			Description: "SSLv3, TLSv1, and TLSv1.1 have known cryptographic weaknesses and should be disabled.",
			Evidence:    strings.Join(legacyTLS, " | "),
			Remediation: "Set 'ssl_protocols TLSv1.2 TLSv1.3;' in your Nginx config and run 'sudo nginx -t && sudo systemctl reload nginx'.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "WEB-001",
			Category:    audit.CategoryWeb,
			Title:       "No deprecated TLS protocols configured in Nginx",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityHigh,
			Description: "No SSLv3, TLSv1, or TLSv1.1 directives were detected in Nginx configs.",
		})
	}

	if serverTokensOff {
		findings = append(findings, audit.Finding{
			ID:          "WEB-002",
			Category:    audit.CategoryWeb,
			Title:       "Nginx version disclosure disabled (server_tokens off)",
			Status:      audit.StatusPass,
			Severity:    audit.SeverityLow,
			Description: "Nginx hides its exact version number from HTTP response headers and error pages.",
		})
	} else {
		findings = append(findings, audit.Finding{
			ID:          "WEB-002",
			Category:    audit.CategoryWeb,
			Title:       "Nginx exposes server version (server_tokens on)",
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityLow,
			Description: "Exposing exact Nginx version numbers makes automated fingerprinting easier.",
			Evidence:    "'server_tokens off;' not found in /etc/nginx/nginx.conf",
			Remediation: "Add 'server_tokens off;' inside the http {} block of /etc/nginx/nginx.conf and reload nginx.",
		})
	}

	return findings
}

func checkLetsEncryptCerts(sys audit.Sys, now time.Time) []audit.Finding {
	certs, err := sys.Glob("/etc/letsencrypt/live/*/fullchain.pem")
	if err != nil || len(certs) == 0 {
		return nil
	}

	var expired, expiringSoon []string
	checked := 0

	for _, path := range certs {
		data, err := sys.ReadFile(path)
		if err != nil {
			continue
		}
		block, _ := pem.Decode(data)
		if block == nil {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		checked++
		daysLeft := int(cert.NotAfter.Sub(now).Hours() / 24)
		name := cert.Subject.CommonName
		if name == "" {
			name = path
		}
		if cert.NotAfter.Before(now) {
			expired = append(expired, fmt.Sprintf("%s (expired %s)", name, cert.NotAfter.Format("2006-01-02")))
		} else if daysLeft <= 14 {
			expiringSoon = append(expiringSoon, fmt.Sprintf("%s (%d days left)", name, daysLeft))
		}
	}

	if checked == 0 {
		return nil
	}

	if len(expired) > 0 {
		return []audit.Finding{{
			ID:          "WEB-003",
			Category:    audit.CategoryWeb,
			Title:       "Expired TLS certificate(s) found",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityHigh,
			Description: "One or more Let's Encrypt certificates have expired (certbot auto-renewal may be broken).",
			Evidence:    strings.Join(expired, ", "),
			Remediation: "Run 'sudo certbot renew --dry-run' and check 'systemctl status certbot.timer'.",
		}}
	}

	if len(expiringSoon) > 0 {
		return []audit.Finding{{
			ID:          "WEB-003",
			Category:    audit.CategoryWeb,
			Title:       "TLS certificate(s) expiring within 14 days",
			Status:      audit.StatusWarn,
			Severity:    audit.SeverityMedium,
			Description: "Certificates nearing expiration indicate auto-renewal may not be running.",
			Evidence:    strings.Join(expiringSoon, ", "),
			Remediation: "Check 'sudo certbot renew' and verify your certbot systemd timer or cron job.",
		}}
	}

	return []audit.Finding{{
		ID:          "WEB-003",
		Category:    audit.CategoryWeb,
		Title:       fmt.Sprintf("All %d Let's Encrypt certificate(s) are valid", checked),
		Status:      audit.StatusPass,
		Severity:    audit.SeverityMedium,
		Description: "All inspected TLS certificates have more than 14 days remaining.",
	}}
}
