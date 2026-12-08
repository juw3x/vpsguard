package report

import (
	"html/template"
	"io"
	"sort"

	"github.com/juw3x/vpsguard/internal/audit"
)

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>vpsguard Security Report — {{.Host.Hostname}}</title>
<style>
  :root {
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --critical: #f85149;
    --high: #f0883e;
    --medium: #d29922;
    --low: #58a6ff;
    --pass: #3fb950;
    --accent: #58a6ff;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    padding: 32px 20px;
  }
  .container { max-width: 1020px; margin: 0 auto; }
  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 16px;
    padding-bottom: 24px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 24px;
  }
  .brand h1 { font-size: 24px; letter-spacing: 0.5px; }
  .brand h1 span { color: var(--accent); }
  .meta { color: var(--muted); font-size: 13px; margin-top: 4px; }
  .score-card {
    display: flex;
    align-items: center;
    gap: 16px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px 20px;
  }
  .score-num { font-size: 36px; font-weight: 800; line-height: 1; }
  .score-grade {
    font-size: 20px;
    font-weight: 700;
    padding: 4px 12px;
    border-radius: 8px;
    background: rgba(88, 166, 255, 0.15);
  }
  .grade-A, .grade-B { color: var(--pass); }
  .grade-C { color: var(--medium); }
  .grade-D, .grade-F { color: var(--critical); }
  .stats {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    margin-bottom: 24px;
  }
  .stat {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .stat .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.6px; }
  .stat .val { font-size: 26px; font-weight: 700; margin-top: 4px; }
  .c-crit { color: var(--critical); }
  .c-high { color: var(--high); }
  .c-med  { color: var(--medium); }
  .c-pass { color: var(--pass); }
  .filters {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 18px;
  }
  .filters button {
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 14px;
    cursor: pointer;
    font-size: 13px;
  }
  .filters button.active, .filters button:hover {
    border-color: var(--accent);
    color: var(--accent);
  }
  .finding {
    background: var(--surface);
    border: 1px solid var(--border);
    border-left: 4px solid var(--border);
    border-radius: 10px;
    padding: 16px 18px;
    margin-bottom: 12px;
  }
  .finding.status-FAIL { border-left-color: var(--critical); }
  .finding.status-WARN { border-left-color: var(--medium); }
  .finding.status-PASS { border-left-color: var(--pass); }
  .finding-head {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 8px;
  }
  .badge {
    font-size: 11px;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: 6px;
    text-transform: uppercase;
  }
  .badge-FAIL { background: rgba(248, 81, 73, 0.2); color: var(--critical); }
  .badge-WARN { background: rgba(210, 153, 34, 0.2); color: var(--medium); }
  .badge-PASS { background: rgba(63, 185, 80, 0.2); color: var(--pass); }
  .badge-SKIP { background: rgba(139, 148, 158, 0.2); color: var(--muted); }
  .badge-sev { background: rgba(255,255,255,0.06); color: var(--muted); }
  .finding-title { font-weight: 600; font-size: 15px; }
  .finding-desc { color: var(--muted); font-size: 14px; margin-bottom: 8px; }
  .code-block {
    background: #090d13;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12.5px;
    color: #c9d1d9;
    overflow-x: auto;
    margin-top: 6px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
  }
  .copy-btn {
    background: transparent;
    border: 1px solid var(--border);
    color: var(--muted);
    border-radius: 5px;
    padding: 3px 8px;
    font-size: 11px;
    cursor: pointer;
    flex-shrink: 0;
  }
  .copy-btn:hover { color: var(--text); border-color: var(--accent); }
  footer {
    margin-top: 32px;
    padding-top: 16px;
    border-top: 1px solid var(--border);
    color: var(--muted);
    font-size: 12px;
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <h1><span>vpsguard</span> Security Audit Report</h1>
      <div class="meta">
        Host: <strong>{{.Host.Hostname}}</strong> &bull;
        OS: {{.Host.OS}} ({{.Host.Arch}}) &bull;
        Kernel: {{.Host.Kernel}} &bull;
        {{.GeneratedAt.Format "2006-01-02 15:04 UTC"}}
        {{if .Host.DemoMode}}&bull; <strong>DEMO DATA</strong>{{end}}
      </div>
    </div>
    <div class="score-card">
      <div>
        <div class="meta">Security Score</div>
        <div class="score-num grade-{{.Summary.Grade}}">{{.Summary.Score}}<span style="font-size:16px;color:var(--muted)">/100</span></div>
      </div>
      <div class="score-grade grade-{{.Summary.Grade}}">Grade {{.Summary.Grade}}</div>
    </div>
  </header>

  <section class="stats">
    <div class="stat"><div class="label">Critical Issues</div><div class="val c-crit">{{.Summary.Critical}}</div></div>
    <div class="stat"><div class="label">High Issues</div><div class="val c-high">{{.Summary.High}}</div></div>
    <div class="stat"><div class="label">Medium Issues</div><div class="val c-med">{{.Summary.Medium}}</div></div>
    <div class="stat"><div class="label">Passed Checks</div><div class="val c-pass">{{.Summary.Passed}}</div></div>
  </section>

  <div class="filters">
    <button class="active" onclick="filterFindings('ALL', this)">All ({{.Summary.Total}})</button>
    <button onclick="filterFindings('ISSUES', this)">Issues Only</button>
    <button onclick="filterFindings('FAIL', this)">Failed ({{.Summary.Failed}})</button>
    <button onclick="filterFindings('WARN', this)">Warnings ({{.Summary.Warnings}})</button>
    <button onclick="filterFindings('PASS', this)">Passed ({{.Summary.Passed}})</button>
  </div>

  <main id="findings">
    {{range .Findings}}
    <article class="finding status-{{.Status}}" data-status="{{.Status}}">
      <div class="finding-head">
        <span class="badge badge-{{.Status}}">{{.Status}}</span>
        <span class="badge badge-sev">{{.Severity}}</span>
        <span class="badge badge-sev">{{.ID}} &middot; {{.Category}}</span>
        <span class="finding-title">{{.Title}}</span>
      </div>
      <div class="finding-desc">{{.Description}}</div>
      {{if .Evidence}}
      <div class="code-block"><span><strong>Evidence:</strong> {{.Evidence}}</span></div>
      {{end}}
      {{if .Remediation}}
      <div class="code-block">
        <span><strong>Fix:</strong> <code>{{.Remediation}}</code></span>
        <button class="copy-btn" data-fix="{{.Remediation}}" onclick="copyText(this)">Copy</button>
      </div>
      {{end}}
    </article>
    {{end}}
  </main>

  <footer>
    <span>Generated by vpsguard {{.Version}}</span>
    <span>github.com/juw3x/vpsguard</span>
  </footer>
</div>

<script>
function filterFindings(mode, btn) {
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.finding').forEach(el => {
    const st = el.getAttribute('data-status');
    const show = mode === 'ALL' || (mode === 'ISSUES' ? (st === 'FAIL' || st === 'WARN') : st === mode);
    el.style.display = show ? 'block' : 'none';
  });
}
function copyText(btn) {
  navigator.clipboard.writeText(btn.dataset.fix || '').then(() => {
    btn.textContent = 'Copied!';
    setTimeout(() => btn.textContent = 'Copy', 1500);
  });
}
</script>
</body>
</html>
`

// WriteHTML renders a self-contained dark-mode HTML audit report.
func WriteHTML(w io.Writer, rep audit.Report) error {
	sorted := rep
	sorted.Findings = make([]audit.Finding, len(rep.Findings))
	copy(sorted.Findings, rep.Findings)
	sort.SliceStable(sorted.Findings, func(i, j int) bool {
		ri, rj := statusRank(sorted.Findings[i].Status), statusRank(sorted.Findings[j].Status)
		if ri != rj {
			return ri > rj
		}
		return audit.SeverityRank(sorted.Findings[i].Severity) > audit.SeverityRank(sorted.Findings[j].Severity)
	})

	tmpl, err := template.New("report").Parse(htmlTemplate)
	if err != nil {
		return err
	}
	return tmpl.Execute(w, sorted)
}
