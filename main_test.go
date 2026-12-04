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

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const fakeKey = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"

func TestCommittedKeyGrades(t *testing.T) {
	prod := t.TempDir()
	writeFile(t, filepath.Join(prod, "server.key"), fakeKey)
	tg := scanRepo(prod, "prod", &config{})
	if tg.Grade != "F" || tg.Verdict != "NOT READY" {
		t.Errorf("committed key: got %d %s %s, want F / NOT READY", tg.Score, tg.Grade, tg.Verdict)
	}
	fixture := t.TempDir()
	writeFile(t, filepath.Join(fixture, "testdata", "server.key"), fakeKey)
	tg = scanRepo(fixture, "fixture", &config{})
	if tg.Verdict == "QUANTUM-READY" {
		t.Errorf("a fixture key must not be QUANTUM-READY (score %d)", tg.Score)
	}
	out := filepath.Join(t.TempDir(), "r.json")
	if code := run([]string{fixture, "--fail-on", "critical", "-f", "json", "-o", out}); code != 0 {
		t.Errorf("test keys don't gate by default, got exit %d", code)
	}
	if code := run([]string{fixture, "--fail-on", "critical", "--include-tests", "-f", "json", "-o", out}); code != 2 {
		t.Errorf("--include-tests should gate on fixture keys, got exit %d", code)
	}
}

func TestPlanPutsKeyAboveTestNoise(t *testing.T) {
	r := sampleReport(t)
	keyRank, jwtRank := 0, 0
	for _, s := range r.Plan {
		if strings.Contains(s.Title, "private keys") {
			keyRank = s.Rank
		}
		if strings.Contains(s.Title, "JWT") {
			jwtRank = s.Rank
		}
	}
	if keyRank != 1 {
		t.Errorf("committed key should be step 1, got %d (jwt %d)", keyRank, jwtRank)
	}

	// Low findings that only occur in tests must sort after real ones.
	targets := []model.Target{{Findings: []model.Finding{
		{RuleID: "jwt-classical-alg", Severity: model.Low, FixKey: "code-jwt", Test: true},
		{RuleID: "go-ecdsa", Severity: model.Low, FixKey: "code-sig"},
	}}}
	p := plan.Build(targets, 0)
	if len(p) != 2 || p[0].Title == p[1].Title || !strings.Contains(p[1].Why, "test") {
		t.Errorf("test-only low step should come last and say so: %+v", p)
	}
}

func TestSARIFCleanTargetHasArrays(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module x\n\ngo 1.25\n")
	out := filepath.Join(t.TempDir(), "c.sarif")
	if code := run([]string{dir, "-f", "sarif", "-o", out}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	data, _ := os.ReadFile(out)
	if strings.Contains(string(data), "null") {
		t.Errorf("SARIF must not contain null arrays:\n%s", data)
	}
	var doc struct {
		Runs []struct {
			Results []any `json:"results"`
			Tool    struct {
				Driver struct {
					Rules []any `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Runs[0].Results == nil || doc.Runs[0].Tool.Driver.Rules == nil {
		t.Errorf("bad SARIF: %v", err)
	}
}

func TestCBOM(t *testing.T) {
	r := sampleReport(t)
	var b bytes.Buffer
	if err := report.CBOM(&b, r); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type        string `json:"type"`
			Name        string `json:"name"`
			CryptoProps struct {
				AssetType string `json:"assetType"`
				Alg       struct {
					Primitive string `json:"primitive"`
					Level     int    `json:"nistQuantumSecurityLevel"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
			Evidence struct {
				Occurrences []struct {
					Location string `json:"location"`
				} `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.6" {
		t.Errorf("header %s %s", doc.BomFormat, doc.SpecVersion)
	}
	seen := map[string]bool{}
	for _, c := range doc.Components {
		if c.Type != "cryptographic-asset" || len(c.Evidence.Occurrences) == 0 {
			t.Errorf("bad component %+v", c)
		}
		seen[c.Name] = true
	}
	for _, want := range []string{"RSA", "ECDH", "ECDSA"} {
		if !seen[want] {
			t.Errorf("CBOM missing %s", want)
		}
	}
}

func TestBaseline(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.go"), "package a\nvar _ = rsa.EncryptOAEP(nil, nil, nil, nil, nil)\n")
	base := filepath.Join(t.TempDir(), "base.json")
	if code := run([]string{dir, "--json", "-o", base}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	out := filepath.Join(t.TempDir(), "r.json")
	// Same code, shifted down a line: still in the baseline.
	writeFile(t, filepath.Join(dir, "a.go"), "package a\n\nvar _ = rsa.EncryptOAEP(nil, nil, nil, nil, nil)\n")
	if code := run([]string{dir, "--baseline", base, "--fail-on", "high", "--json", "-o", out}); code != 0 {
		t.Errorf("baselined finding should not fail, got %d", code)
	}
	writeFile(t, filepath.Join(dir, "b.go"), "package a\nvar _ = rsa.DecryptOAEP(nil, nil, nil, nil, nil)\n")
	if code := run([]string{dir, "--baseline", base, "--fail-on", "high", "--json", "-o", out}); code != 2 {
		t.Errorf("new finding should fail, got %d", code)
	}
}

func TestBadTargetsExitNonZero(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	for _, target := range []string{"/tmp/does-not-exist-notes.git", "./no/such/dir"} {
		if code := run([]string{target, "--json", "-o", out}); code != 1 {
			t.Errorf("%s: want exit 1, got %d", target, code)
		}
		data, _ := os.ReadFile(out)
		if strings.Contains(string(data), "git clone") {
			t.Errorf("%s should not be cloned", target)
		}
	}
}

func TestMultiTargetRepoScan(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(a, "requirements.txt"), "pycrypto==2.6.1\n")
	writeFile(t, filepath.Join(b, "requirements.txt"), "pycrypto==2.6.1\n")
	out := filepath.Join(t.TempDir(), "r.json")
	run([]string{a, b, "--json", "-o", out})
	var r model.Report
	data, _ := os.ReadFile(out)
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	for _, tg := range r.Targets {
		if len(tg.Findings) != 1 || tg.Findings[0].RuleID != "dep-py-pycrypto" {
			t.Errorf("%s: %+v", tg.Name, tg.Findings)
		}
	}
}
