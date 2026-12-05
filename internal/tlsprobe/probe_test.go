package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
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
	if len(cfg.Certificates) == 0 {
		cfg.Certificates = []tls.Certificate{testCert(t)}
	}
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

func TestSimplifyErrDistinct(t *testing.T) {
	dns := &net.DNSError{Err: "no such host", Name: "missing.invalid", IsNotFound: true}
	msg, kind := simplifyErr(fmt.Errorf("dial tcp: lookup missing.invalid: %w", dns))
	if kind != "dns" || !strings.Contains(msg, "missing.invalid") || strings.Contains(msg, "connection timed out") {
		t.Fatalf("nxdomain: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(&net.DNSError{Err: "i/o timeout", Name: "slow.invalid", IsTimeout: true})
	if kind != "dns-timeout" || strings.Contains(msg, "connection timed out before") {
		t.Fatalf("dns timeout mislabeled as a connect timeout: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(&net.DNSError{Err: "server misbehaving", Name: "bad.invalid", IsTemporary: true})
	if kind != "dns" || strings.Contains(msg, "connection timed out") {
		t.Fatalf("servfail: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(errors.New("dial tcp 127.0.0.1:1: connect: connection refused"))
	if kind != "refused" || strings.Contains(msg, "DNS") {
		t.Fatalf("refused: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(errors.New("dial tcp 127.0.0.1:1: connectex: No connection could be made because the target machine actively refused it."))
	if kind != "refused" || strings.Contains(msg, "DNS") {
		t.Fatalf("windows refused: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(errors.New("dial tcp [2001:db8::1]:443: connect: network is unreachable"))
	if kind != "ipv6" || !strings.Contains(msg, "IPv6") {
		t.Fatalf("ipv6: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(errors.New("tls: first record does not look like a TLS handshake"))
	if kind != "tls" || strings.Contains(msg, "DNS") {
		t.Fatalf("handshake: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(errors.New("read tcp 127.0.0.1:1->127.0.0.1:2: wsarecv: An established connection was aborted by the software in your host machine."))
	if kind != "tls" {
		t.Fatalf("windows abort: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(context.DeadlineExceeded)
	if kind != "timeout" || !strings.Contains(msg, "timed out") || strings.Contains(msg, "DNS") {
		t.Fatalf("deadline: %s %s", kind, msg)
	}
}

func TestParseTargetRejectsBadPort(t *testing.T) {
	for _, in := range []string{"example.com:0", "example.com:70000", "example.com:https", "https://example.com:99999/"} {
		if _, _, err := ParseTarget(in); err == nil || !strings.Contains(err.Error(), "65535") {
			t.Errorf("%s: %v", in, err)
		}
	}
	h, p, err := ParseTarget("https://127.0.0.1:8443/x")
	if err != nil || h != "127.0.0.1" || p != "8443" {
		t.Fatalf("unusual but valid port: %s %s %v", h, p, err)
	}
}

func TestProbeFailureModes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, refusedPort, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	r := Probe(context.Background(), "127.0.0.1", refusedPort, Options{Timeout: time.Second})
	if r.Reachable || r.ErrorKind != "refused" || strings.Contains(r.Error, "DNS") {
		t.Fatalf("closed port: %s %s", r.ErrorKind, r.Error)
	}

	blackhole, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blackhole.Close() })
	go func() {
		for {
			c, err := blackhole.Accept()
			if err != nil {
				return
			}
			time.Sleep(2 * time.Second)
			c.Close()
		}
	}()
	_, p, _ := net.SplitHostPort(blackhole.Addr().String())
	r = Probe(context.Background(), "127.0.0.1", p, Options{Timeout: 200 * time.Millisecond})
	if r.Reachable || r.ErrorKind != "timeout" || strings.Contains(r.Error, "DNS") {
		t.Fatalf("timeout: %s %s", r.ErrorKind, r.Error)
	}

	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { plain.Close() })
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("not tls\n"))
			c.Close()
		}
	}()
	_, p, _ = net.SplitHostPort(plain.Addr().String())
	r = Probe(context.Background(), "127.0.0.1", p, Options{Timeout: 2 * time.Second})
	if r.Reachable || r.ErrorKind != "tls" {
		t.Fatalf("plain tcp on a high port: %s %s", r.ErrorKind, r.Error)
	}
}

func TestProbeIPv6Loopback(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip(err)
	}
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	r := Probe(context.Background(), "::1", p, Options{Timeout: time.Second})
	if r.Reachable || r.ErrorKind == "dns" || r.ErrorKind == "timeout" {
		t.Fatalf("ipv6 closed port: %s %s", r.ErrorKind, r.Error)
	}
}

func TestProbeNXDOMAIN(t *testing.T) {
	r := Probe(context.Background(), "pqc-scan-no-such-host.invalid", "443", Options{Timeout: 3 * time.Second})
	if r.Reachable {
		t.Fatal("nxdomain reported reachable")
	}
	if r.ErrorKind != "dns" && r.ErrorKind != "dns-timeout" {
		t.Fatalf("kind %s msg %s", r.ErrorKind, r.Error)
	}
	if strings.Contains(r.Error, "connection timed out before") {
		t.Fatal(r.Error)
	}
}

func eccert(t *testing.T, curve elliptic.Curve, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, cn string) ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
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
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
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
	return der, parsed, k
}

func TestChromeP256CAChain(t *testing.T) {
	caDER, ca, caKey := eccert(t, elliptic.P256(), true, nil, nil, "P256 Test CA")
	leafDER, _, leafKey := eccert(t, elliptic.P256(), false, ca, caKey, "localhost")
	h, p := serve(t, &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey,
	}}})
	r := Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second, Insecure: true})
	if !r.Reachable {
		t.Fatalf("unreachable: %s", r.Error)
	}
	if len(r.P256CAs) != 1 || r.P256CAs[0] != "P256 Test CA" {
		t.Fatalf("cas %+v", r.P256CAs)
	}
	_, fs := Analyze(r)
	if !has(fs, "cert-chrome-p256-ca") {
		t.Fatalf("missing chrome finding: %+v", fs)
	}
	for _, f := range fs {
		if f.RuleID == "cert-chrome-p256-ca" && !strings.Contains(f.Detail, "P256 Test CA") {
			t.Errorf("detail should name the CA, not only the leaf: %s", f.Detail)
		}
		if f.RuleID == "cert-chrome-p256-ca" && !strings.Contains(f.Detail, "15 March 2027") {
			t.Errorf("detail missing the enforcement date: %s", f.Detail)
		}
	}

	// A P-256 leaf under a P-384 CA is not the Chrome CA-key block.
	caDER, ca, caKey = eccert(t, elliptic.P384(), true, nil, nil, "P384 Test CA")
	leafDER, _, leafKey = eccert(t, elliptic.P256(), false, ca, caKey, "localhost")
	h, p = serve(t, &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey,
	}}})
	r = Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second, Insecure: true})
	if !r.Reachable {
		t.Fatalf("unreachable: %s", r.Error)
	}
	_, fs = Analyze(r)
	if has(fs, "cert-chrome-p256-ca") || len(r.P256CAs) != 0 {
		t.Fatalf("P-384 CA must not be flagged: %+v %+v", r.P256CAs, fs)
	}
}

func TestP256RootOmittedFromHandshake(t *testing.T) {
	_, ca, caKey := eccert(t, elliptic.P256(), true, nil, nil, "Omitted P256 Root")
	_, leaf, _ := eccert(t, elliptic.P384(), false, ca, caKey, "localhost")
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	names := p256CANamesWithRoots([]*x509.Certificate{leaf}, "localhost", pool)
	if len(names) != 1 || names[0] != "Omitted P256 Root" {
		t.Fatalf("root omitted from the handshake should still be found: %+v", names)
	}

	_, ca384, ca384Key := eccert(t, elliptic.P384(), true, nil, nil, "Omitted P384 Root")
	_, leaf, _ = eccert(t, elliptic.P256(), false, ca384, ca384Key, "localhost")
	pool = x509.NewCertPool()
	pool.AddCert(ca384)
	if names = p256CANamesWithRoots([]*x509.Certificate{leaf}, "localhost", pool); len(names) != 0 {
		t.Fatalf("P-256 leaf must not count: %+v", names)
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
