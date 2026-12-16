package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/juw3x/vpsguard/internal/audit"
)

func TestReporters_JSON_HTML_FixScript(t *testing.T) {
	rep := audit.DemoReport("v0.1.1-test")

	// JSON
	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	var decoded audit.Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded.Summary.Score != rep.Summary.Score {
		t.Errorf("score mismatch: got %d want %d", decoded.Summary.Score, rep.Summary.Score)
	}

	// HTML
	var htmlBuf bytes.Buffer
	if err := WriteHTML(&htmlBuf, rep); err != nil {
		t.Fatalf("WriteHTML failed: %v", err)
	}
	htmlStr := htmlBuf.String()
	if !strings.Contains(htmlStr, "<!DOCTYPE html>") || !strings.Contains(htmlStr, rep.Host.Hostname) {
		t.Errorf("HTML report missing expected structure")
	}

	// FixScript
	var fixBuf bytes.Buffer
	if err := WriteFixScript(&fixBuf, rep); err != nil {
		t.Fatalf("WriteFixScript failed: %v", err)
	}
	fixStr := fixBuf.String()
	if !strings.HasPrefix(fixStr, "#!/usr/bin/env bash") || !strings.Contains(fixStr, "SSH-001") {
		t.Errorf("fix script missing header or SSH-001 remediation")
	}

	// Markdown
	var mdBuf bytes.Buffer
	if err := WriteMarkdown(&mdBuf, rep); err != nil {
		t.Fatalf("WriteMarkdown failed: %v", err)
	}
	mdStr := mdBuf.String()
	if !strings.Contains(mdStr, "# vpsguard Security Report") || !strings.Contains(mdStr, "| Status |") {
		t.Errorf("markdown report missing expected table")
	}

	// SARIF 2.1.0
	var sarifBuf bytes.Buffer
	if err := WriteSARIF(&sarifBuf, rep); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}
	var sarifDecoded sarifLog
	if err := json.Unmarshal(sarifBuf.Bytes(), &sarifDecoded); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarifDecoded.Version != "2.1.0" || len(sarifDecoded.Runs) != 1 || len(sarifDecoded.Runs[0].Results) == 0 {
		t.Errorf("unexpected SARIF output: %+v", sarifDecoded)
	}
}
