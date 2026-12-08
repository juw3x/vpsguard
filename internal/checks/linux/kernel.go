package linux

import (
	"fmt"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// KernelChecker verifies essential Linux sysctl hardening parameters.
type KernelChecker struct{}

func (KernelChecker) Name() string   { return "Kernel Hardening" }
func (KernelChecker) Module() string { return "linux" }

type sysctlRule struct {
	ID          string
	Param       string
	ProcPath    string
	Expected    string
	TitlePass   string
	TitleFail   string
	Severity    audit.Severity
	Description string
	Remediation string
}

var kernelRules = []sysctlRule{
	{
		ID:          "KRN-001",
		Param:       "net.ipv4.tcp_syncookies",
		ProcPath:    "/proc/sys/net/ipv4/tcp_syncookies",
		Expected:    "1",
		TitlePass:   "TCP SYN cookies enabled",
		TitleFail:   "TCP SYN cookies disabled",
		Severity:    audit.SeverityMedium,
		Description: "SYN cookies help protect the server against TCP SYN flood denial-of-service attacks.",
		Remediation: "sudo sysctl -w net.ipv4.tcp_syncookies=1 && echo 'net.ipv4.tcp_syncookies=1' | sudo tee -a /etc/sysctl.d/99-vpsguard.conf",
	},
	{
		ID:          "KRN-002",
		Param:       "kernel.randomize_va_space",
		ProcPath:    "/proc/sys/kernel/randomize_va_space",
		Expected:    "2",
		TitlePass:   "Full ASLR memory randomization enabled",
		TitleFail:   "Full ASLR is not enabled",
		Severity:    audit.SeverityHigh,
		Description: "ASLR (value 2) randomizes memory layouts, making memory-corruption exploits significantly harder.",
		Remediation: "sudo sysctl -w kernel.randomize_va_space=2 && echo 'kernel.randomize_va_space=2' | sudo tee -a /etc/sysctl.d/99-vpsguard.conf",
	},
	{
		ID:          "KRN-003",
		Param:       "net.ipv4.conf.all.accept_redirects",
		ProcPath:    "/proc/sys/net/ipv4/conf/all/accept_redirects",
		Expected:    "0",
		TitlePass:   "ICMP redirects disabled",
		TitleFail:   "ICMP redirects accepted",
		Severity:    audit.SeverityLow,
		Description: "Accepting ICMP redirects can allow MITM routing table manipulation on untrusted networks.",
		Remediation: "sudo sysctl -w net.ipv4.conf.all.accept_redirects=0 && echo 'net.ipv4.conf.all.accept_redirects=0' | sudo tee -a /etc/sysctl.d/99-vpsguard.conf",
	},
}

func (KernelChecker) Run(sys audit.Sys) []audit.Finding {
	var findings []audit.Finding

	for _, rule := range kernelRules {
		data, err := sys.ReadFile(rule.ProcPath)
		if err != nil {
			continue
		}
		val := strings.TrimSpace(string(data))
		if val == rule.Expected {
			findings = append(findings, audit.Finding{
				ID:          rule.ID,
				Category:    audit.CategoryKernel,
				Title:       rule.TitlePass,
				Status:      audit.StatusPass,
				Severity:    rule.Severity,
				Description: rule.Description,
				Evidence:    fmt.Sprintf("%s = %s", rule.Param, val),
			})
		} else {
			findings = append(findings, audit.Finding{
				ID:          rule.ID,
				Category:    audit.CategoryKernel,
				Title:       rule.TitleFail,
				Status:      audit.StatusWarn,
				Severity:    rule.Severity,
				Description: rule.Description,
				Evidence:    fmt.Sprintf("%s = %s (expected %s)", rule.Param, val, rule.Expected),
				Remediation: rule.Remediation,
			})
		}
	}

	return findings
}
