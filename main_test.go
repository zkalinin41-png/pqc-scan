package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	no := []string{"github.com", "example.com", "example.com:443", "https://example.com", "git@-Fcfg:a/b", "git@-V:a/b", "https://-bad/a.git"}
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
	if strings.Contains(b.String(), "🔐") || strings.Contains(b.String(), "✅") || strings.Contains(b.String(), "❌") || strings.Contains(b.String(), "⚠️") {
		t.Error("markdown report still has an emoji")
	}

	b.Reset()
	report.Text(&b, r, report.TextOptions{})
	if !strings.Contains(b.String(), "Fix this first") || !strings.Contains(b.String(), "Private key committed") {
		t.Error("text output missing content")
	}
	if strings.Contains(b.String(), "🔐") {
		t.Error("text report still has an emoji")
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

func TestExplainCloneDistinct(t *testing.T) {
	cases := []struct {
		out, kind, want, not string
	}{
		{"fatal: unable to access 'https://github.com/a/b/': Could not resolve host: github.com", "clone-dns", "DNS lookup failed", "repository was not found"},
		{"fatal: unable to access 'https://github.com/a/b/': Failed to connect to github.com port 443: Connection refused", "clone-network", "could not be reached", "DNS lookup failed"},
		{"fatal: could not read Username for 'https://github.com': terminal prompts disabled", "clone-auth", "requires credentials", "repository was not found"},
		{"fatal: Authentication failed for 'https://github.com/a/private/'", "clone-auth", "requires credentials", "DNS lookup failed"},
		{"fatal: repository 'https://github.com/a/b.git/' not found", "clone-not-found", "repository was not found", "DNS lookup failed"},
		{"fatal: unable to access 'https://github.com/a/b/': The requested URL returned error: 404", "clone-not-found", "private", "DNS lookup failed"},
	}
	for _, c := range cases {
		msg, kind := explainClone(c.out, errors.New("exit status 128"))
		if kind != c.kind || !strings.Contains(msg, c.want) || strings.Contains(msg, c.not) {
			t.Errorf("out %q:\n  kind %s (want %s)\n  msg %s", c.out, kind, c.kind, msg)
		}
	}
	msg, kind := explainClone("", &exec.Error{Name: "git", Err: exec.ErrNotFound})
	if kind != "clone-git" || !strings.Contains(msg, "not installed") {
		t.Fatalf("missing git: %s %s", kind, msg)
	}
	msg, kind = explainClone("fatal: repository 'https://github.com/a/b.git/' not found", context.Canceled)
	if kind != "clone-interrupted" || strings.Contains(msg, "repository was not found") {
		t.Fatalf("cancel must not be reported as a missing repo: %s %s", kind, msg)
	}
	msg, kind = explainClone("", errors.New("exit status 128"))
	if kind != "clone-failed" || !strings.Contains(msg, "no reason") {
		t.Fatalf("empty git output: %s %s", kind, msg)
	}
}

func TestCloneUsesClassifier(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "git")
	script := "#!/bin/sh\necho \"$GIT_FAIL\" >&2\nexit 128\n"
	if runtime.GOOS == "windows" {
		path = filepath.Join(dir, "git.bat")
		script = "@echo off\r\necho %GIT_FAIL% 1>&2\r\nexit /b 128\r\n"
	}
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	sep := ":"
	if runtime.GOOS == "windows" {
		sep = ";"
	}
	t.Setenv("PATH", dir+sep+os.Getenv("PATH"))
	t.Setenv("GIT_FAIL", "fatal: repository 'https://github.com/a/b.git/' not found")
	res, tmp := scanTarget(context.Background(), "github.com/a/b", &config{})
	if tmp != "" {
		t.Cleanup(func() { os.RemoveAll(tmp) })
	}
	if res.Verdict != "ERROR" || res.ErrorKind != "clone-not-found" {
		t.Fatalf("kind %s verdict %s msg %v", res.ErrorKind, res.Verdict, res.Checks)
	}
	if strings.Contains(res.Checks[0].Value, "DNS lookup failed") {
		t.Fatal(res.Checks[0].Value)
	}
}

func TestUnwritableOutput(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.go"), "package a\n")
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	defer func() { os.Stderr = old }()
	code := run([]string{dir, "--json", "-o", dir})
	w.Close()
	os.Stderr = old
	buf, _ := io.ReadAll(r)
	if code != 1 || !strings.Contains(string(buf), "cannot write") || !strings.Contains(string(buf), "Hint:") {
		t.Fatalf("code %d stderr %s", code, buf)
	}

	missing := filepath.Join(t.TempDir(), "no-such-parent", "out.json")
	r, w, err = os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	code = run([]string{dir, "--json", "-o", missing})
	w.Close()
	os.Stderr = old
	buf, _ = io.ReadAll(r)
	if code != 1 || !strings.Contains(string(buf), "cannot write") {
		t.Fatalf("missing parent: code %d stderr %s", code, buf)
	}
}

func TestInvalidPortExit(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	if code := run([]string{"example.com:70000", "--json", "-o", out}); code != 1 {
		t.Fatalf("exit %d", code)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "65535") || !strings.Contains(string(data), `"error_kind": "port"`) {
		t.Fatalf("bad port report: %s", data)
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

func startMockSSHServer(t *testing.T, kex, hostKeys []string) string {
	t.Helper()
	var payload bytes.Buffer
	payload.WriteByte(20) // SSH_MSG_KEXINIT
	payload.Write(make([]byte, 16))
	lists := [][]string{kex, hostKeys, {"aes256-gcm@openssh.com"}, {"aes256-gcm@openssh.com"}, {"hmac-sha2-256"}, {"hmac-sha2-256"}, {"none"}, {"none"}, nil, nil}
	for _, list := range lists {
		s := strings.Join(list, ",")
		_ = binary.Write(&payload, binary.BigEndian, uint32(len(s)))
		payload.WriteString(s)
	}
	payload.WriteByte(0)
	_ = binary.Write(&payload, binary.BigEndian, uint32(0))
	padLen := 8 - ((5 + payload.Len()) % 8)
	if padLen < 4 {
		padLen += 8
	}
	var pkt bytes.Buffer
	_ = binary.Write(&pkt, binary.BigEndian, uint32(1+payload.Len()+padLen))
	pkt.WriteByte(byte(padLen))
	pkt.Write(payload.Bytes())
	pkt.Write(make([]byte, padLen))
	wire := pkt.Bytes()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("SSH-2.0-OpenSSH_10.0\r\n"))
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = c.Write(wire)
			}()
		}
	}()
	return ln.Addr().String()
}

func TestSSHEndToEnd(t *testing.T) {
	pqAddr := startMockSSHServer(t, []string{"mlkem768x25519-sha256", "curve25519-sha256"}, []string{"ssh-ed25519"})
	classicalAddr := startMockSSHServer(t, []string{"curve25519-sha256"}, []string{"ssh-ed25519"})

	// ssh:// scheme routes to SSH probe and renders all formats.
	out := filepath.Join(t.TempDir(), "ssh.json")
	if code := run([]string{"ssh://" + pqAddr, "--fail-on", "high", "--json", "-o", out}); code != 0 {
		t.Fatalf("PQ SSH server should exit 0, got %d", code)
	}
	data, _ := os.ReadFile(out)
	var rep model.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Targets) != 1 || rep.Targets[0].Kind != "ssh" || rep.Targets[0].SSH == nil || !rep.Targets[0].SSH.HybridPQ {
		t.Fatalf("unexpected SSH report: %+v", rep.Targets)
	}
	if rep.Targets[0].Verdict != "QUANTUM-READY" {
		t.Errorf("want QUANTUM-READY, got %s (%d)", rep.Targets[0].Verdict, rep.Targets[0].Score)
	}

	var buf bytes.Buffer
	report.Text(&buf, &rep, report.TextOptions{})
	if !strings.Contains(buf.String(), "mlkem768x25519-sha256") {
		t.Errorf("text report missing PQ KEX:\n%s", buf.String())
	}
	buf.Reset()
	report.Markdown(&buf, &rep)
	if !strings.Contains(buf.String(), "Hybrid PQ key exchange") {
		t.Errorf("markdown report missing SSH checks:\n%s", buf.String())
	}
	buf.Reset()
	if err := report.CBOM(&buf, &rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"type": "ssh"`) || !strings.Contains(buf.String(), "mlkem768x25519-sha256") {
		t.Errorf("CBOM missing SSH protocol/KEX:\n%s", buf.String())
	}

	// --ssh flag scans bare host:port as SSH and caps classical-only server at 59.
	out2 := filepath.Join(t.TempDir(), "ssh-classical.json")
	if code := run([]string{"--ssh", classicalAddr, "--fail-on", "high", "--json", "-o", out2}); code != 2 {
		t.Fatalf("classical SSH server should trip --fail-on high (exit 2), got %d", code)
	}
	data, _ = os.ReadFile(out2)
	var rep2 model.Report
	if err := json.Unmarshal(data, &rep2); err != nil {
		t.Fatal(err)
	}
	if rep2.Targets[0].Score > 59 || rep2.Targets[0].Verdict != "NOT READY" {
		t.Errorf("classical SSH server should be capped at 59 / NOT READY, got %d / %s", rep2.Targets[0].Score, rep2.Targets[0].Verdict)
	}
}

func TestReportSanitizesUntrustedOutput(t *testing.T) {
	rep := &model.Report{
		Tool: "pqc-scan", Version: "test",
		Targets: []model.Target{{
			Kind: "ssh", Name: "ssh://evil\x1b[31m|`<script>`:22",
			Score: 59, Grade: "D", Verdict: "NOT READY",
			Checks: []model.Check{{
				Name:   "SSH banner",
				Status: "info",
				Value:  "SSH-2.0-Evil\x1b]52;c;abc\x07|<img src=x>",
				Note:   "\x1b[2Jspoof",
			}},
		}},
	}
	var txt bytes.Buffer
	report.Text(&txt, rep, report.TextOptions{})
	if strings.Contains(txt.String(), "\x1b]52;") || strings.Contains(txt.String(), "\x1b[2J") {
		t.Errorf("text report leaked raw terminal escape sequences:\n%q", txt.String())
	}

	var md bytes.Buffer
	report.Markdown(&md, rep)
	out := md.String()
	if strings.Contains(out, "<script>") || strings.Contains(out, "<img") || strings.Contains(out, "\x1b") {
		t.Errorf("markdown report leaked raw HTML or ESC:\n%s", out)
	}
	if !strings.Contains(out, "\\|") || !strings.Contains(out, "&lt;img") {
		t.Errorf("markdown report did not escape table/HTML chars:\n%s", out)
	}
}
