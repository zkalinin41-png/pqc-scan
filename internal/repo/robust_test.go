package repo

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

func TestScanSkipsBinaryHugeFifoAndLongLines(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bin.go"), []byte("package p\x00\nvar _ = rsa.EncryptOAEP(nil, nil, nil, nil, nil)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	small := "package p\nvar _ = rsa.EncryptOAEP(nil, nil, nil, nil, nil)\n"
	if err := os.WriteFile(filepath.Join(dir, "small.go"), []byte(small), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "big.go"), bytes.Repeat([]byte("var _ = rsa.EncryptOAEP\n"), 400), 0o644); err != nil {
		t.Fatal(err)
	}
	long := "package p\n// " + strings.Repeat("x", 3000) + " rsa.EncryptOAEP\n"
	if err := os.WriteFile(filepath.Join(dir, "long.go"), []byte(long), 0o644); err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked, "secret.go"), []byte(small), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(blocked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(blocked, 0o755) })

	fs, stats, err := Scan(dir, Options{MaxFileBytes: 4000})
	if err != nil {
		t.Fatal(err)
	}
	if stats.FilesSkipped == 0 {
		t.Fatal("a file over MaxFileBytes should be skipped")
	}
	for _, f := range fs {
		if strings.Contains(f.File, "bin.go") || strings.Contains(f.File, "big.go") || strings.Contains(f.File, "fifo.go") {
			t.Errorf("unexpected finding in skipped file: %+v", f)
		}
	}
	if !hasRule(fs, "go-rsa-encrypt") {
		t.Fatalf("small.go should still be scanned: %+v", fs)
	}
}

func TestScanSkipsOversizedManifestAndSymlinkGoFile(t *testing.T) {
	dir := t.TempDir()
	hugeReq := "pycrypto==2.6.1\n" + strings.Repeat("# padding\n", 600)
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(hugeReq), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, stats, err := Scan(dir, Options{MaxFileBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if stats.FilesSkipped == 0 {
		t.Fatal("oversized manifest should increment FilesSkipped")
	}
	if hasRule(fs, "dep-py-pycrypto") {
		t.Fatalf("oversized manifest must not be scanned: %+v", fs)
	}

	// Symlinked .go file outside module must not be read by goModuleInfo.
	outside := filepath.Join(t.TempDir(), "outside.go")
	if err := os.WriteFile(outside, []byte("package main\nimport \"crypto/tls\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module ex\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(modDir, "link.go")); err == nil {
		hasMain, usesNet := goModuleInfo(modDir)
		if hasMain || usesNet {
			t.Fatalf("goModuleInfo followed symlink: hasMain=%v usesNet=%v", hasMain, usesNet)
		}
	}
}

func TestP256CACertFlaggedLeafIsNot(t *testing.T) {
	dir := t.TempDir()
	caPEM := certPEM(t, elliptic.P256(), true, nil, nil, "Repo P256 CA")
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	leaf := certPEM(t, elliptic.P256(), false, caPEM.cert, caPEM.key, "leaf.example")
	if err := os.WriteFile(filepath.Join(dir, "leaf.crt"), leaf.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	p384 := certPEM(t, elliptic.P384(), true, nil, nil, "Repo P384 CA")
	if err := os.WriteFile(filepath.Join(dir, "p384.crt"), p384.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	fs, _, err := Scan(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var ca, leafHits, p384Hits int
	for _, f := range fs {
		if f.RuleID != "cert-chrome-p256-ca" {
			continue
		}
		switch {
		case strings.Contains(f.File, "ca.crt"):
			ca++
			if f.Severity != model.High || !strings.Contains(f.Detail, "15 March 2027") {
				t.Errorf("finding %+v", f)
			}
		case strings.Contains(f.File, "leaf.crt"):
			leafHits++
		case strings.Contains(f.File, "p384.crt"):
			p384Hits++
		}
	}
	if ca != 1 || leafHits != 0 || p384Hits != 0 {
		t.Fatalf("ca %d leaf %d p384 %d\n%v", ca, leafHits, p384Hits, fs)
	}
}

type minted struct {
	pem  []byte
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func certPEM(t *testing.T, curve elliptic.Curve, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, cn string) minted {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: isCA, BasicConstraintsValid: true,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	signer, parentCert := k, tmpl
	if parent != nil {
		signer, parentCert = parentKey, parent
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &k.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return minted{pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert: parsed, key: k}
}

func hasRule(fs []model.Finding, id string) bool {
	for _, f := range fs {
		if f.RuleID == id {
			return true
		}
	}
	return false
}
