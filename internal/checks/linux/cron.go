package linux

import (
	"fmt"
	"sort"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// CronChecker detects world-writable system cron files (classic privilege escalation vector).
type CronChecker struct{}

func (CronChecker) Name() string   { return "Cron Permissions" }
func (CronChecker) Module() string { return "linux" }

func (CronChecker) Run(sys audit.Sys) []audit.Finding {
	paths := []string{"/etc/crontab"}
	patterns := []string{
		"/etc/cron.d/*",
		"/etc/cron.hourly/*",
		"/etc/cron.daily/*",
		"/etc/cron.weekly/*",
		"/etc/cron.monthly/*",
	}
	for _, pat := range patterns {
		if matches, err := sys.Glob(pat); err == nil {
			paths = append(paths, matches...)
		}
	}

	var bad []string
	checked := 0
	for _, p := range paths {
		info, err := sys.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		checked++
		perm := info.Mode().Perm()
		if perm&0o002 != 0 {
			bad = append(bad, fmt.Sprintf("%s (%04o)", p, perm))
		}
	}

	if checked == 0 {
		return nil
	}

	if len(bad) > 0 {
		sort.Strings(bad)
		return []audit.Finding{{
			ID:          "USR-005",
			Category:    audit.CategoryUsers,
			Title:       "World-writable system cron file(s) detected",
			Status:      audit.StatusFail,
			Severity:    audit.SeverityCritical,
			Description: "Any local user can edit world-writable system cron jobs and execute arbitrary commands as root.",
			Evidence:    strings.Join(bad, ", "),
			Remediation: "Remove world-write permission immediately: sudo chmod o-w /etc/crontab /etc/cron.d/* /etc/cron.*/*",
		}}
	}

	return []audit.Finding{{
		ID:          "USR-005",
		Category:    audit.CategoryUsers,
		Title:       fmt.Sprintf("System cron file permissions are safe (%d checked)", checked),
		Status:      audit.StatusPass,
		Severity:    audit.SeverityCritical,
		Description: "No world-writable files found in /etc/crontab or /etc/cron.* directories.",
	}}
}
