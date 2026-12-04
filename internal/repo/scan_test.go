package repo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

func scanSample(t *testing.T) []model.Finding {
	t.Helper()
	fs, stats, err := Scan("testdata/sample", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if stats.FilesScanned == 0 {
		t.Fatal("no files scanned")
	}
	return fs
}

func TestSampleFindsExpectedRules(t *testing.T) {
	fs := scanSample(t)
	want := []string{
		"key-private-committed", "key-certificate",
		"go-rsa-encrypt", "go-rsa-keygen", "go-ecdh", "go-tls-curves-pinned",
		"py-rsa-encrypt", "py-rsa-keygen", "py-ecdh",
		"js-rsa-encrypt", "js-keygen", "js-ecdh", "jwt-classical-alg",
		"nginx-curves", "nginx-protocols", "ssh-kex",
		"dep-go-version", "dep-node-version", "dep-npm-classical", "dep-py-pycrypto", "dep-py-cryptography",
		"dep-docker-go", "dep-docker-openssl", "pq-library-present",
	}
	got := map[string]int{}
	for _, f := range fs {
		got[f.RuleID]++
	}
	for _, id := range want {
		if got[id] == 0 {
			t.Errorf("expected rule %s to fire", id)
		}
	}
}

func TestNoFalsePositives(t *testing.T) {
	fs := scanSample(t)
	for _, f := range fs {
		// The MLKEM-first tls.Config on line 20 must not be flagged.
		if f.RuleID == "go-tls-curves-pinned" && f.Line == 20 {
			t.Errorf("flagged PQ-enabled CurvePreferences")
		}
		// Commented-out nginx directive must not be flagged.
		if f.File == "deploy/nginx.conf" && f.Line == 5 {
			t.Errorf("flagged a commented nginx line")
		}
		if f.RuleID == "dep-npm-classical" && f.Evidence != "" && strings.Contains(f.Evidence, "express") {
			t.Errorf("express flagged as crypto lib")
		}
	}
}

func TestCleanRepo(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\ngo 1.25\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nimport \"crypto/mlkem\"\nfunc main(){ mlkem.GenerateKey768() }\n"), 0o644)
	fs, _, err := Scan(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if !f.Good {
			t.Errorf("unexpected finding in clean repo: %s %s", f.RuleID, f.Title)
		}
	}
	if model.Score(fs) != 100 {
		t.Errorf("clean repo score %d", model.Score(fs))
	}
}

func TestTestPathsAreMarked(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "pkg"), 0o755)
	os.WriteFile(filepath.Join(dir, "pkg", "x_test.go"), []byte("package pkg\nvar k, _ = rsa.GenerateKey(rand.Reader, 2048)\n"), 0o644)
	fs, _, _ := Scan(dir, Options{})
	if len(fs) != 1 || !fs[0].Test {
		t.Fatalf("want 1 test finding, got %+v", fs)
	}
}

func TestExclude(t *testing.T) {
	fs, _, err := Scan("testdata/sample", Options{ExcludeGlobs: []string{"certs/**", "*.py"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if filepath.Dir(f.File) == "certs" || filepath.Ext(f.File) == ".py" {
			t.Errorf("excluded file reported: %s", f.File)
		}
	}
}

func TestSkipsVendorAndNodeModules(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"node_modules/x", "vendor/y"} {
		os.MkdirAll(filepath.Join(dir, d), 0o755)
		os.WriteFile(filepath.Join(dir, d, "a.js"), []byte("crypto.createECDH('prime256v1')\n"), 0o644)
	}
	fs, _, _ := Scan(dir, Options{})
	if len(fs) != 0 {
		t.Errorf("scanned dependency dirs: %+v", fs)
	}
}

func TestDockerAndVersions(t *testing.T) {
	cases := []struct {
		file, body, rule string
		want             bool
	}{
		{"Dockerfile", "FROM alpine:3.20\n", "dep-docker-openssl", true},
		{"Dockerfile", "FROM alpine:3.22\n", "dep-docker-openssl", false},
		{"Dockerfile", "FROM ubuntu:22.04\n", "dep-docker-openssl", true},
		{"Dockerfile", "FROM debian:trixie-slim\n", "dep-docker-openssl", false},
		{"Dockerfile", "FROM node:22-alpine3.22\n", "dep-node-version", true},
		{"Dockerfile", "FROM node:24.8\n", "dep-node-version", false},
		{"Dockerfile", "FROM golang:1.25 AS b\n", "dep-docker-go", false},
		{"go.mod", "module x\ngo 1.23.4\n", "dep-go-version-lib", true},
		{"go.mod", "module x\ngo 1.25\n", "dep-go-version-lib", false},
		{".nvmrc", "v20.11.1\n", "dep-node-version", true},
		{"pom.xml", "<artifactId>bcprov-jdk18on</artifactId>\n<version>1.78.1</version>\n", "dep-bouncycastle", true},
		{"build.gradle", "implementation 'org.bouncycastle:bcprov-jdk18on:1.80'\n", "dep-bouncycastle", false},
		{"Cargo.toml", "[dependencies]\nrsa = \"0.9\"\n", "dep-rust-rsa", true},
		{"requirements.txt", "cryptography>=42\n", "dep-py-cryptography", false},
		{"pyproject.toml", "dependencies = [\"cryptography==46.0.1\", \"pycrypto\"]\n", "dep-py-pycrypto", true},
	}
	for _, c := range cases {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, c.file), []byte(c.body), 0o644)
		fs, _, _ := Scan(dir, Options{})
		got := false
		for _, f := range fs {
			if f.RuleID == c.rule {
				got = true
			}
		}
		if got != c.want {
			t.Errorf("%s %q: rule %s fired=%v, want %v", c.file, c.body, c.rule, got, c.want)
		}
	}
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func rules(fs []model.Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.RuleID]++
	}
	return m
}

// Regression: a package-global dedup map made parallel scans drop findings and race.
func TestParallelScansDontShareState(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	write(t, a, "requirements.txt", "pycrypto==2.6.1\n")
	write(t, b, "requirements.txt", "pycrypto==2.6.1\n")
	for i := 0; i < 20; i++ {
		var fa, fb []model.Finding
		done := make(chan bool)
		go func() { fa, _, _ = Scan(a, Options{}); done <- true }()
		go func() { fb, _, _ = Scan(b, Options{}); done <- true }()
		<-done
		<-done
		if rules(fa)["dep-py-pycrypto"] != 1 || rules(fb)["dep-py-pycrypto"] != 1 {
			t.Fatalf("iteration %d: a=%v b=%v", i, rules(fa), rules(fb))
		}
	}
}

func TestGoDirectiveMainVsLibrary(t *testing.T) {
	bin := t.TempDir()
	write(t, bin, "go.mod", "module x\n\ngo 1.22\ntoolchain go1.25.1\n")
	write(t, bin, "cmd/x/main.go", "package main\nimport _ \"net/http\"\nfunc main(){}\n")
	fs, _, _ := Scan(bin, Options{})
	if rules(fs)["dep-go-version"] != 1 {
		t.Errorf("binary module with go 1.22 should be high dep-go-version: %v", rules(fs))
	}
	lib := t.TempDir()
	write(t, lib, "go.mod", "module x\n\ngo 1.21\n")
	write(t, lib, "x.go", "package x\n")
	fs, _, _ = Scan(lib, Options{})
	r := rules(fs)
	if r["dep-go-version"] != 0 || r["dep-go-version-lib"] != 1 {
		t.Errorf("library should only get the low rule: %v", r)
	}
}

func TestCommentsAreNotFindings(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "note.go", "package x\n// rsa.EncryptOAEP(h, r, pub, m, nil) in a comment\n/*\n rsa.EncryptOAEP(h, r, pub, m, nil)\n*/\n")
	write(t, dir, "n.py", "# padding.OAEP(mgf=None)\n")
	write(t, dir, "kdf.c", "int f(){\n return EVP_PKEY_derive(pctx, out, outlen);\n}\n")
	fs, _, _ := Scan(dir, Options{})
	for _, f := range fs {
		t.Errorf("unexpected finding %s at %s:%d", f.RuleID, f.File, f.Line)
	}
	write(t, dir, "real.go", "package x\nfunc f(){ /* note */ rsa.EncryptOAEP(h, r, pub, m, nil) }\n")
	fs, _, _ = Scan(dir, Options{})
	if rules(fs)["go-rsa-encrypt"] != 1 {
		t.Errorf("code after an inline comment must still be found: %v", rules(fs))
	}
}

func TestHybridPackageIsSoftened(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "kem/hybrid/hybrid.go", "package hybrid\nimport \"crypto/mlkem\"\nvar _ = mlkem.GenerateKey768\n")
	write(t, dir, "kem/hybrid/ckem.go", "package hybrid\nfunc f(){ k, _ := ecdh.P256().GenerateKey(nil); _ = k }\n")
	write(t, dir, "other/x.go", "package other\nfunc f(){ k, _ := ecdh.P256().GenerateKey(nil); _ = k }\n")
	fs, _, _ := Scan(dir, Options{})
	for _, f := range fs {
		if f.RuleID != "go-ecdh" {
			continue
		}
		switch f.File {
		case "kem/hybrid/ckem.go":
			if f.Severity != model.Low {
				t.Errorf("ECDH next to ML-KEM should be low, got %s", f.Severity)
			}
		case "other/x.go":
			if f.Severity != model.High {
				t.Errorf("standalone ECDH should stay high, got %s", f.Severity)
			}
		}
	}
}

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"internal/repo/testdata/**", "internal/repo/testdata/sample/a.go", true},
		{"**/testdata/**", "a/b/testdata/x.pem", true},
		{"**/*.pem", "certs/x.pem", true},
		{"**/*.pem", "x.pem", true},
		{"docs", "docs/a/b.md", true},
		{"*.py", "py/app.py", false},
		{"py/*.py", "py/app.py", true},
		{"py/*.py", "py/sub/app.py", false},
	}
	for _, c := range cases {
		if got := globMatch(c.glob, c.path); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v, want %v", c.glob, c.path, got, c.want)
		}
	}
	if !(Options{ExcludeGlobs: []string{"*.py"}}).excluded("py/app.py") {
		t.Error("slash-less pattern should match base names")
	}
}
