package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// TerminalOptions controls terminal output rendering.
type TerminalOptions struct {
	NoColor bool
	ShowAll bool
}

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
	ansiWhite  = "\033[97m"
	ansiBgRed  = "\033[41;97m"
)

// WriteTerminal renders a human-friendly colored audit summary to w.
func WriteTerminal(w io.Writer, rep audit.Report, opts TerminalOptions) {
	c := func(code, text string) string {
		if opts.NoColor {
			return text
		}
		return code + text + ansiReset
	}

	fmt.Fprintln(w)
	title := fmt.Sprintf("  VPSGUARD %s — Linux & Docker Security Audit", rep.Version)
	if rep.Host.DemoMode {
		title += " [DEMO MODE]"
	}
	fmt.Fprintln(w, c(ansiBold+ansiCyan, title))
	fmt.Fprintln(w, c(ansiDim, "  "+strings.Repeat("─", 66)))

	fmt.Fprintf(w, "  Host:   %s (%s / %s)\n", c(ansiBold, rep.Host.Hostname), rep.Host.OS, rep.Host.Arch)
	fmt.Fprintf(w, "  Kernel: %s   |   Scanned: %s\n", rep.Host.Kernel, rep.GeneratedAt.Format("2006-01-02 15:04:05 UTC"))
	if !rep.Host.IsRoot && !rep.Host.DemoMode {
		fmt.Fprintln(w, c(ansiYellow, "  Note:   Running without root — some checks (/etc/shadow, ufw, iptables) may be skipped. Use 'sudo vpsguard'."))
	}

	// Score bar
	fmt.Fprintln(w)
	scoreColor := ansiGreen
	if rep.Summary.Score < 50 {
		scoreColor = ansiRed
	} else if rep.Summary.Score < 80 {
		scoreColor = ansiYellow
	}
	bar := renderBar(rep.Summary.Score, 24)
	fmt.Fprintf(w, "  Security Score: %s %s  (Grade %s)\n",
		c(scoreColor, bar),
		c(ansiBold+scoreColor, fmt.Sprintf("%d/100", rep.Summary.Score)),
		c(ansiBold+scoreColor, rep.Summary.Grade),
	)
	fmt.Fprintf(w, "  Checks: %s  %s  %s  %s\n",
		c(ansiRed, fmt.Sprintf("FAIL: %d", rep.Summary.Failed)),
		c(ansiYellow, fmt.Sprintf("WARN: %d", rep.Summary.Warnings)),
		c(ansiGreen, fmt.Sprintf("PASS: %d", rep.Summary.Passed)),
		c(ansiDim, fmt.Sprintf("SKIP: %d", rep.Summary.Skipped)),
	)
	fmt.Fprintf(w, "  Issues: %s  %s  %s  %s\n",
		c(ansiRed, fmt.Sprintf("Critical: %d", rep.Summary.Critical)),
		c(ansiYellow, fmt.Sprintf("High: %d", rep.Summary.High)),
		c(ansiCyan, fmt.Sprintf("Medium: %d", rep.Summary.Medium)),
		c(ansiDim, fmt.Sprintf("Low: %d", rep.Summary.Low)),
	)
	fmt.Fprintln(w, c(ansiDim, "  "+strings.Repeat("─", 66)))

	// Sort findings: FAIL -> WARN -> PASS -> SKIP, then by severity desc
	sorted := make([]audit.Finding, len(rep.Findings))
	copy(sorted, rep.Findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := statusRank(sorted[i].Status), statusRank(sorted[j].Status)
		if ri != rj {
			return ri > rj
		}
		return audit.SeverityRank(sorted[i].Severity) > audit.SeverityRank(sorted[j].Severity)
	})

	issuesPrinted := 0
	for _, f := range sorted {
		if !opts.ShowAll && (f.Status == audit.StatusPass || f.Status == audit.StatusSkip) {
			continue
		}
		issuesPrinted++

		badge := statusBadge(f.Status, f.Severity, c)
		fmt.Fprintf(w, "\n  %s %s %s\n",
			badge,
			c(ansiDim, "["+f.ID+" / "+string(f.Category)+"]"),
			c(ansiBold, f.Title),
		)
		fmt.Fprintf(w, "      %s\n", f.Description)
		if f.Evidence != "" {
			fmt.Fprintf(w, "      %s %s\n", c(ansiDim, "Evidence:"), f.Evidence)
		}
		if f.Remediation != "" && (f.Status == audit.StatusFail || f.Status == audit.StatusWarn) {
			fmt.Fprintf(w, "      %s %s\n", c(ansiCyan, "Fix:"), f.Remediation)
		}
	}

	if issuesPrinted == 0 {
		fmt.Fprintln(w, c(ansiGreen, "\n  All checks passed! No issues found."))
	} else if !opts.ShowAll && rep.Summary.Passed > 0 {
		fmt.Fprintf(w, "\n  %s\n", c(ansiDim, fmt.Sprintf("(%d passed checks hidden — run with --all to show everything)", rep.Summary.Passed)))
	}

	fmt.Fprintln(w)
}

func renderBar(score, width int) string {
	filled := (score * width) / 100
	if filled < 0 {
		filled = 0
	}
	if filled > width {
		filled = width
	}
	return "[" + strings.Repeat("█", filled) + strings.Repeat("░", width-filled) + "]"
}

func statusRank(s audit.Status) int {
	switch s {
	case audit.StatusFail:
		return 4
	case audit.StatusWarn:
		return 3
	case audit.StatusPass:
		return 2
	default:
		return 1
	}
}

func statusBadge(st audit.Status, sev audit.Severity, c func(string, string) string) string {
	switch st {
	case audit.StatusFail:
		if sev == audit.SeverityCritical {
			return c(ansiBgRed, " FAIL "+string(sev)+" ")
		}
		return c(ansiBold+ansiRed, fmt.Sprintf("[FAIL %-8s]", sev))
	case audit.StatusWarn:
		return c(ansiBold+ansiYellow, fmt.Sprintf("[WARN %-8s]", sev))
	case audit.StatusPass:
		return c(ansiGreen, "[PASS         ]")
	default:
		return c(ansiDim, "[SKIP         ]")
	}
}
