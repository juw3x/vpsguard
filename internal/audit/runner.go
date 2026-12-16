package audit

import (
	"os"
	"runtime"
	"strings"
	"time"
)

// Checker is implemented by each security audit module.
type Checker interface {
	Name() string
	Module() string // "linux" or "docker"
	Run(sys Sys) []Finding
}

// Options configures a scan run.
type Options struct {
	Version string
	Modules map[string]bool // nil or empty means run all modules
}

// Run executes all enabled checkers and assembles the final Report.
func Run(sys Sys, checkers []Checker, opts Options) Report {
	var findings []Finding
	for _, c := range checkers {
		if len(opts.Modules) > 0 && !opts.Modules[c.Module()] {
			continue
		}
		findings = append(findings, c.Run(sys)...)
	}

	return Report{
		Version:     opts.Version,
		GeneratedAt: time.Now().UTC(),
		Host:        collectHostInfo(sys),
		Summary:     CalculateSummary(findings),
		Findings:    findings,
	}
}

func collectHostInfo(sys Sys) HostInfo {
	hostname := ""
	if out, err := sys.RunCommand("hostname"); err == nil && out != "" {
		hostname = strings.TrimSpace(out)
	}
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	if hostname == "" {
		hostname = "unknown"
	}

	osName := runtime.GOOS
	if data, err := sys.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				osName = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"'")
				break
			}
		}
	}

	kernel := "unknown"
	if out, err := sys.RunCommand("uname", "-r"); err == nil && out != "" {
		kernel = out
	}

	arch := runtime.GOARCH
	if out, err := sys.RunCommand("uname", "-m"); err == nil && out != "" {
		arch = out
	}

	return HostInfo{
		Hostname: hostname,
		OS:       osName,
		Kernel:   kernel,
		Arch:     arch,
		IsRoot:   sys.EffectiveUID() == 0,
	}
}
