package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// serve starts a TLS server and returns host, port.
func serve(t *testing.T, cfg *tls.Config) (string, string) {
	t.Helper()
	cfg.Certificates = []tls.Certificate{testCert(t)}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func TestProbeHybridServer(t *testing.T) {
	h, p := serve(t, &tls.Config{}) // Go defaults: X25519MLKEM768 first
	r := Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second, Insecure: true})
	if !r.Reachable {
		t.Fatalf("unreachable: %s", r.Error)
	}
	if !r.HybridPQ || r.NegotiatedGroup != "X25519MLKEM768" {
		t.Fatalf("want hybrid X25519MLKEM768, got %q (hybrid=%v)", r.NegotiatedGroup, r.HybridPQ)
	}
	for _, g := range []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"} {
		if !r.GroupSupport[g] {
			t.Errorf("expected %s supported", g)
		}
	}
	if r.TLSVersion != "TLS 1.3" {
		t.Errorf("version %s", r.TLSVersion)
	}
	if len(r.Chain) != 1 || r.Chain[0].KeyType != "ECDSA P-256" {
		t.Errorf("chain %+v", r.Chain)
	}
	checks, fs := Analyze(r)
	if checks[0].Status != "pass" {
		t.Errorf("headline check %+v", checks[0])
	}
	for _, f := range fs {
		if f.Severity >= model.Medium {
			t.Errorf("unexpected finding %s", f.RuleID)
		}
	}
}

func TestProbeClassicalServer(t *testing.T) {
	h, p := serve(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	r := Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second, Insecure: true})
	if r.HybridPQ {
		t.Fatal("classical server reported as hybrid")
	}
	if r.NegotiatedGroup != "X25519" {
		t.Errorf("group %s", r.NegotiatedGroup)
	}
	_, fs := Analyze(r)
	if !has(fs, "tls-no-hybrid-pq") {
		t.Errorf("missing tls-no-hybrid-pq: %+v", fs)
	}
}

func TestProbeTLS12Only(t *testing.T) {
	h, p := serve(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	r := Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second, Insecure: true})
	if r.TLSVersion != "TLS 1.2" {
		t.Fatalf("version %s", r.TLSVersion)
	}
	_, fs := Analyze(r)
	if !has(fs, "tls-no-tls13") {
		t.Errorf("missing tls-no-tls13")
	}
}

func TestProbeUnreachable(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	r := Probe(context.Background(), "127.0.0.1", p, Options{Timeout: time.Second})
	if r.Reachable {
		t.Fatal("closed port reported reachable")
	}
}

func TestParseTarget(t *testing.T) {
	cases := map[string][2]string{
		"example.com":               {"example.com", "443"},
		"example.com:8443":          {"example.com", "8443"},
		"https://example.com/a/b?c": {"example.com", "443"},
		"https://example.com:9443/": {"example.com", "9443"},
		"example.com/path":          {"example.com", "443"},
		"[2001:db8::1]:443":         {"2001:db8::1", "443"},
	}
	for in, want := range cases {
		h, p, err := ParseTarget(in)
		if err != nil || h != want[0] || p != want[1] {
			t.Errorf("%s -> %s %s %v, want %v", in, h, p, err, want)
		}
	}
}

func has(fs []model.Finding, id string) bool {
	for _, f := range fs {
		if f.RuleID == id {
			return true
		}
	}
	return false
}
