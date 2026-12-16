package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/juw3x/vpsguard/internal/audit"
	"github.com/juw3x/vpsguard/internal/checks/docker"
	"github.com/juw3x/vpsguard/internal/checks/linux"
	"github.com/juw3x/vpsguard/internal/checks/web"
	"github.com/juw3x/vpsguard/internal/report"
)

var version = "v0.1.0"

func main() {
	var (
		modulesFlag = flag.String("modules", "linux,docker,web", "Comma-separated modules to run (linux,docker,web)")
		sshTarget   = flag.String("ssh", "", "Audit a remote Linux host over SSH without installing vpsguard (e.g. root@1.2.3.4)")
		jsonOut     = flag.String("json", "", "Write JSON report to file (use '-' for stdout)")
		htmlOut     = flag.String("html", "", "Write self-contained HTML report to file")
		mdOut       = flag.String("md", "", "Write GitHub-flavored Markdown report to file")
		sarifOut    = flag.String("sarif", "", "Write SARIF 2.1.0 report for GitHub Code Scanning")
		fixOut      = flag.String("fix-script", "", "Generate a reviewable bash remediation script")
		showAll     = flag.Bool("all", false, "Show passed and skipped checks in terminal output")
		noColor     = flag.Bool("no-color", false, "Disable ANSI colors in terminal output")
		failUnder   = flag.Int("fail-under", 0, "Exit with code 1 if security score is below this threshold (for CI/CD)")
		demoMode    = flag.Bool("demo", false, "Run with realistic demo data (useful for previewing reports on any OS)")
		showVer     = flag.Bool("version", false, "Print version and exit")
	)

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "vpsguard %s — Fast Linux VPS & Docker security auditor\n\n", version)
		fmt.Fprintf(os.Stderr, "Usage:\n  vpsguard [flags]\n\nFlags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  sudo vpsguard\n")
		fmt.Fprintf(os.Stderr, "  vpsguard --ssh root@my-vps.com --html audit-report.html\n")
		fmt.Fprintf(os.Stderr, "  sudo vpsguard --html audit-report.html --json audit.json --sarif vpsguard.sarif\n")
		fmt.Fprintf(os.Stderr, "  sudo vpsguard --modules docker --fail-under 80\n")
		fmt.Fprintf(os.Stderr, "  vpsguard --demo --html demo-report.html\n")
	}
	flag.Parse()

	if *showVer {
		fmt.Println("vpsguard", version)
		return
	}

	var rep audit.Report
	if *demoMode {
		rep = audit.DemoReport(version)
	} else {
		enabled := parseModules(*modulesFlag)
		checkers := []audit.Checker{
			linux.SSHChecker{},
			linux.FirewallChecker{},
			linux.PortsChecker{},
			linux.UsersChecker{},
			linux.CronChecker{},
			linux.BruteforceChecker{},
			linux.UpdatesChecker{},
			linux.KernelChecker{},
			docker.DaemonChecker{},
			docker.ContainersChecker{},
			web.TLSChecker{},
			web.CaddyChecker{},
		}
		var sys audit.Sys = audit.NewRealSys()
		if *sshTarget != "" {
			sys = audit.NewSSHRemoteSys(*sshTarget)
		}
		rep = audit.Run(sys, checkers, audit.Options{
			Version: version,
			Modules: enabled,
		})
	}

	// JSON output to stdout suppresses terminal table to keep stdout machine-readable.
	if *jsonOut == "-" {
		if err := report.WriteJSON(os.Stdout, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing JSON: %v\n", err)
			os.Exit(2)
		}
	} else {
		disableColor := *noColor || os.Getenv("NO_COLOR") != ""
		report.WriteTerminal(os.Stdout, rep, report.TerminalOptions{
			NoColor: disableColor,
			ShowAll: *showAll,
		})
		if *jsonOut != "" {
			if err := writeJSONFile(*jsonOut, rep); err != nil {
				fmt.Fprintf(os.Stderr, "error writing JSON file: %v\n", err)
				os.Exit(2)
			}
			fmt.Printf("  Saved JSON report -> %s\n", *jsonOut)
		}
	}

	if *htmlOut != "" {
		if err := writeHTMLFile(*htmlOut, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing HTML file: %v\n", err)
			os.Exit(2)
		}
		if *jsonOut != "-" {
			fmt.Printf("  Saved HTML report -> %s\n", *htmlOut)
		}
	}

	if *mdOut != "" {
		if err := writeMDFile(*mdOut, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing Markdown file: %v\n", err)
			os.Exit(2)
		}
		if *jsonOut != "-" {
			fmt.Printf("  Saved Markdown report -> %s\n", *mdOut)
		}
	}

	if *sarifOut != "" {
		if err := writeSARIFFile(*sarifOut, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing SARIF file: %v\n", err)
			os.Exit(2)
		}
		if *jsonOut != "-" {
			fmt.Printf("  Saved SARIF report -> %s\n", *sarifOut)
		}
	}

	if *fixOut != "" {
		if err := writeFixFile(*fixOut, rep); err != nil {
			fmt.Fprintf(os.Stderr, "error writing fix script: %v\n", err)
			os.Exit(2)
		}
		if *jsonOut != "-" {
			fmt.Printf("  Saved remediation script -> %s\n", *fixOut)
		}
	}

	if *failUnder > 0 && rep.Summary.Score < *failUnder {
		os.Exit(1)
	}
}

func parseModules(raw string) map[string]bool {
	res := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		m := strings.ToLower(strings.TrimSpace(part))
		if m != "" {
			res[m] = true
		}
	}
	return res
}

func writeJSONFile(path string, rep audit.Report) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return report.WriteJSON(f, rep)
}

func writeHTMLFile(path string, rep audit.Report) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return report.WriteHTML(f, rep)
}

func writeMDFile(path string, rep audit.Report) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return report.WriteMarkdown(f, rep)
}

func writeSARIFFile(path string, rep audit.Report) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return report.WriteSARIF(f, rep)
}

func writeFixFile(path string, rep audit.Report) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer f.Close()
	return report.WriteFixScript(f, rep)
}
