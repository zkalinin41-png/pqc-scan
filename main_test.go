package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
	"github.com/zkalinin41-png/pqc-scan/internal/plan"
	"github.com/zkalinin41-png/pqc-scan/internal/report"
)

func TestParseArgsFlagsAnywhere(t *testing.T) {
	c, targets, err := parseArgs([]string{"a.com", "--json", "b.com", "--fail-on", "high", "-v"})
	if err != nil {
		t.Fatal(err)
	}
	if c.format != "json" || c.failOn != "high" || !c.verbose || len(targets) != 2 {
		t.Fatalf("bad parse: %+v %v", c, targets)
	}
	if _, _, err := parseArgs([]string{"--format", "xml", "x"}); err == nil {
		t.Error("expected error for bad format")
	}
}

func TestGitURLDetection(t *testing.T) {
	yes := []string{"github.com/org/repo", "https://github.com/org/repo", "https://gitlab.com/a/b.git", "git@github.com:a/b.git"}
	no := []string{"github.com", "example.com", "example.com:443", "https://example.com"}
	for _, s := range yes {
		if !gitURL.MatchString(s) {
			t.Errorf("%s should be a git URL", s)
		}
	}
	for _, s := range no {
		if gitURL.MatchString(s) {
			t.Errorf("%s should not be a git URL", s)
		}
	}
}

func sampleReport(t *testing.T) *model.Report {
	cfg := &config{maxSteps: 8}
	tg := scanRepo(filepath.Join("internal", "repo", "testdata", "sample"), "sample", cfg)
	return buildReport([]model.Target{tg}, 8)
}

func TestReportsRender(t *testing.T) {
	r := sampleReport(t)
	if len(r.Plan) == 0 || r.Plan[0].Severity != model.Critical {
		t.Fatalf("plan should start with the critical committed key: %+v", r.Plan)
	}

	var b bytes.Buffer
	if err := report.JSON(&b, r); err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if back["fix_plan"] == nil || back["targets"] == nil {
		t.Error("JSON missing keys")
	}

	b.Reset()
	if err := report.SARIF(&b, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"version": "2.1.0"`) || !strings.Contains(b.String(), "svc/crypto.go") {
		t.Error("SARIF missing content")
	}

	b.Reset()
	report.Markdown(&b, r)
	if !strings.Contains(b.String(), "Fix this first") {
		t.Error("markdown missing plan")
	}

	b.Reset()
	report.Text(&b, r, report.TextOptions{})
	if !strings.Contains(b.String(), "Fix this first") || !strings.Contains(b.String(), "Private key committed") {
		t.Error("text output missing content")
	}
}

func TestFailOnExitCode(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\nvar _ = rsa.EncryptOAEP(nil, nil, nil, nil, nil)\n"), 0o644)
	out := filepath.Join(dir, "r.json")
	if code := run([]string{dir, "--fail-on", "high", "-f", "json", "-o", out}); code != 2 {
		t.Errorf("want exit 2, got %d", code)
	}
	if code := run([]string{dir, "--fail-on", "critical", "-f", "json", "-o", out}); code != 0 {
		t.Errorf("want exit 0, got %d", code)
	}
}

func TestPlanCollapsesByFix(t *testing.T) {
	r := sampleReport(t)
	seen := map[string]bool{}
	for _, s := range r.Plan {
		if seen[s.Title] {
			t.Errorf("duplicate plan step %q", s.Title)
		}
		seen[s.Title] = true
	}
	_ = plan.Build
}
