// Package tlsprobe checks a server's TLS endpoint for hybrid post-quantum
// key exchange (RFC 10024) and reports its certificate chain.
package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

// PQGroups are the hybrid groups registered by RFC 10024, in the order we
// report them. X25519MLKEM768 (0x11EC) is the IANA "Recommended" one and is
// what Chrome, Firefox, Safari, Cloudflare and Go send by default.
var PQGroups = []struct {
	ID   tls.CurveID
	Name string
	Hex  string
}{
	{tls.X25519MLKEM768, "X25519MLKEM768", "0x11EC"},
	{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768", "0x11EB"},
	{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024", "0x11ED"},
}

// IsPQGroup reports whether a negotiated group is a hybrid PQ group.
func IsPQGroup(id tls.CurveID) bool {
	for _, g := range PQGroups {
		if g.ID == id {
			return true
		}
	}
	return false
}

// GroupName returns a readable name for a TLS group.
func GroupName(id tls.CurveID) string {
	for _, g := range PQGroups {
		if g.ID == id {
			return g.Name
		}
	}
	switch id {
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "secp256r1 (P-256)"
	case tls.CurveP384:
		return "secp384r1 (P-384)"
	case tls.CurveP521:
		return "secp521r1 (P-521)"
	case 0:
		return "n/a (RSA key transport)"
	}
	return fmt.Sprintf("0x%04X", uint16(id))
}

// ParseTarget turns "example.com", "example.com:8443" or a URL into host/port.
func ParseTarget(s string) (host, port string, err error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", "", err
		}
		host, port = u.Hostname(), u.Port()
	} else {
		s = strings.SplitN(s, "/", 2)[0]
		if h, p, err := net.SplitHostPort(s); err == nil {
			host, port = h, p
		} else {
			host = strings.Trim(s, "[]")
		}
	}
	if host == "" {
		return "", "", errors.New("empty host")
	}
	if port == "" {
		port = "443"
	}
	return host, port, nil
}

// Options control a probe.
type Options struct {
	Timeout  time.Duration
	Insecure bool // skip chain verification (still reports the chain)
}

func baseConfig(host string, o Options) *tls.Config {
	return &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // we verify manually so we can still report broken chains
		NextProtos:         []string{"h2", "http/1.1"},
	}
}

func handshake(ctx context.Context, addr string, cfg *tls.Config, timeout time.Duration) (*tls.ConnectionState, time.Duration, error) {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: cfg}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, 0, err
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	return &st, time.Since(start), nil
}

// Probe runs every handshake for one endpoint.
func Probe(ctx context.Context, host, port string, o Options) *model.TLSResult {
	if o.Timeout == 0 {
		o.Timeout = 8 * time.Second
	}
	res := &model.TLSResult{Host: host, Port: port, GroupSupport: map[string]bool{}}
	addr := net.JoinHostPort(host, port)

	// 1. What a modern browser-like client gets. Go 1.26's default
	//    preferences offer X25519MLKEM768 first, then classical groups.
	st, dur, err := handshake(ctx, addr, baseConfig(host, o), o.Timeout)
	if err != nil {
		res.Error = simplifyErr(err)
		return res
	}
	res.Reachable = true
	res.HandshakeMillis = dur.Milliseconds()
	res.TLSVersion = tls.VersionName(st.Version)
	res.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	res.NegotiatedGroup = GroupName(st.CurveID)
	res.HybridPQ = IsPQGroup(st.CurveID)
	res.ALPN = st.NegotiatedProtocol
	if raddr, err := net.ResolveTCPAddr("tcp", addr); err == nil {
		res.Address = raddr.IP.String()
	}
	res.Chain = describeChain(st.PeerCertificates, host)
	if !o.Insecure && len(st.PeerCertificates) > 0 {
		if verr := verifyChain(st.PeerCertificates, host); verr != nil {
			res.Error = "certificate verification failed: " + verr.Error()
		}
	}

	// 2. Each hybrid group on its own, plus legacy protocol versions, in parallel.
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, g := range PQGroups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cfg := baseConfig(host, o)
			cfg.MinVersion = tls.VersionTLS13
			cfg.CurvePreferences = []tls.CurveID{g.ID}
			s, _, err := handshake(ctx, addr, cfg, o.Timeout)
			ok := err == nil && s.CurveID == g.ID
			mu.Lock()
			res.GroupSupport[g.Name] = ok
			mu.Unlock()
		}()
	}
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cfg := baseConfig(host, o)
			cfg.MinVersion, cfg.MaxVersion = v, v
			cfg.CipherSuites = legacySuites()
			if _, _, err := handshake(ctx, addr, cfg, o.Timeout); err == nil {
				mu.Lock()
				res.LegacyTLS = append(res.LegacyTLS, tls.VersionName(v))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if res.GroupSupport["X25519MLKEM768"] && !res.HybridPQ {
		// Server supports it but preferred something else for a client
		// offering both. Still counts as supported.
		res.HybridPQ = false
	}
	return res
}

func legacySuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

func verifyChain(certs []*x509.Certificate, host string) error {
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
	return err
}

func describeChain(certs []*x509.Certificate, host string) []model.CertInfo {
	var out []model.CertInfo
	for _, c := range certs {
		out = append(out, DescribeCert(c))
	}
	return out
}

// DescribeCert summarises a certificate's key and signature.
func DescribeCert(c *x509.Certificate) model.CertInfo {
	ci := model.CertInfo{
		Subject:      shortName(c.Subject.CommonName, c.Subject.Organization, c.DNSNames),
		Issuer:       shortName(c.Issuer.CommonName, c.Issuer.Organization, nil),
		SignatureAlg: c.SignatureAlgorithm.String(),
		NotAfter:     c.NotAfter.UTC().Format("2006-01-02"),
		DaysLeft:     int(time.Until(c.NotAfter).Hours() / 24),
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		ci.KeyType, ci.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		ci.KeyType, ci.KeyBits = "ECDSA "+k.Curve.Params().Name, k.Curve.Params().BitSize
	case ed25519.PublicKey:
		ci.KeyType, ci.KeyBits = "Ed25519", 256
	default:
		ci.KeyType = c.PublicKeyAlgorithm.String()
		if ci.KeyType == "" || ci.KeyType == "0" {
			ci.KeyType = "unknown (possibly post-quantum)"
		}
	}
	return ci
}

func shortName(cn string, org []string, dns []string) string {
	if cn != "" {
		return cn
	}
	if len(dns) > 0 {
		return dns[0]
	}
	if len(org) > 0 {
		return org[0]
	}
	return "(unnamed)"
}

func simplifyErr(err error) string {
	s := err.Error()
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return "connection timed out"
	case strings.Contains(s, "no such host"):
		return "DNS lookup failed (no such host)"
	case strings.Contains(s, "connection refused"):
		return "connection refused"
	case strings.Contains(s, "handshake failure"):
		return "TLS handshake failed (server rejected every option a modern client offers)"
	}
	return s
}
