package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
)

// WriteMarkdown outputs a clean GitHub-flavored Markdown audit report
// suitable for pasting into GitHub Issues, Jira, Notion, or PR comments.
func WriteMarkdown(w io.Writer, rep audit.Report) error {
	var b strings.Builder

	fmt.Fprintf(&b, "# vpsguard Security Report — `%s`\n\n", rep.Host.Hostname)
	fmt.Fprintf(&b, "- **Score:** **%d/100 (Grade %s)**\n", rep.Summary.Score, rep.Summary.Grade)
	fmt.Fprintf(&b, "- **Host:** `%s` (%s / %s, kernel `%s`)\n", rep.Host.Hostname, rep.Host.OS, rep.Host.Arch, rep.Host.Kernel)
	fmt.Fprintf(&b, "- **Scanned:** %s (`vpsguard %s`)\n", rep.GeneratedAt.Format("2006-01-02 15:04 UTC"), rep.Version)
	fmt.Fprintf(&b, "- **Checks:** %d failed · %d warnings · %d passed · %d skipped\n\n",
		rep.Summary.Failed, rep.Summary.Warnings, rep.Summary.Passed, rep.Summary.Skipped)

	sorted := make([]audit.Finding, len(rep.Findings))
	copy(sorted, rep.Findings)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := statusRank(sorted[i].Status), statusRank(sorted[j].Status)
		if ri != rj {
			return ri > rj
		}
		return audit.SeverityRank(sorted[i].Severity) > audit.SeverityRank(sorted[j].Severity)
	})

	b.WriteString("| Status | Severity | ID | Category | Finding |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
	for _, f := range sorted {
		fmt.Fprintf(&b, "| **%s** | %s | `%s` | %s | %s |\n", f.Status, f.Severity, f.ID, f.Category, f.Title)
	}

	b.WriteString("\n## Remediation Details\n\n")
	issues := 0
	for _, f := range sorted {
		if f.Status != audit.StatusFail && f.Status != audit.StatusWarn {
			continue
		}
		issues++
		fmt.Fprintf(&b, "### [%s] `%s` — %s\n\n", f.Status, f.ID, f.Title)
		fmt.Fprintf(&b, "%s\n\n", f.Description)
		if f.Evidence != "" {
			fmt.Fprintf(&b, "- **Evidence:** `%s`\n", f.Evidence)
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "- **Fix:** `%s`\n", f.Remediation)
		}
		b.WriteString("\n")
	}
	if issues == 0 {
		b.WriteString("No failed or warning checks found.\n")
	}

	_, err := io.WriteString(w, b.String())
	return err
}
