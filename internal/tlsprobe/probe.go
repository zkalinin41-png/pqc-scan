// Package tlsprobe checks a server's TLS endpoint for hybrid post-quantum
// key exchange (RFC 10024) and reports its certificate chain.
package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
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
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("invalid port %q (use a number from 1 to 65535, for example host:8443)", port)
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

func handshake(ctx context.Context, addr string, cfg *tls.Config, timeout time.Duration) (*tls.ConnectionState, string, time.Duration, error) {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: cfg}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", 0, err
	}
	defer c.Close()
	remoteIP := ""
	if raddr, ok := c.RemoteAddr().(*net.TCPAddr); ok && raddr.IP != nil {
		remoteIP = raddr.IP.String()
	}
	st := c.(*tls.Conn).ConnectionState()
	return &st, remoteIP, time.Since(start), nil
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
	st, remoteIP, dur, err := handshake(ctx, addr, baseConfig(host, o), o.Timeout)
	if err != nil {
		res.Error, res.ErrorKind = simplifyErr(err)
		return res
	}
	res.Reachable = true
	res.HandshakeMillis = dur.Milliseconds()
	res.TLSVersion = tls.VersionName(st.Version)
	res.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	res.NegotiatedGroup = GroupName(st.CurveID)
	res.HybridPQ = IsPQGroup(st.CurveID)
	res.ALPN = st.NegotiatedProtocol
	res.Address = remoteIP
	res.Chain = describeChain(st.PeerCertificates, host)
	res.P256CAs = p256CANames(st.PeerCertificates, host)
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
			s, _, _, err := handshake(ctx, addr, cfg, o.Timeout)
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
			if st, _, _, err := handshake(ctx, addr, cfg, o.Timeout); err == nil && st.Version == v {
				mu.Lock()
				res.LegacyTLS = append(res.LegacyTLS, tls.VersionName(v))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Strings(res.LegacyTLS) // probes finish in any order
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
		if k.Curve == nil || k.Curve.Params() == nil {
			ci.KeyType = "ECDSA"
			break
		}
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

var ipv6Addr = regexp.MustCompile(`\[[0-9A-Fa-f:]+\]`)

// simplifyErr turns a dial or handshake error into a distinct message and a
// stable error_kind. DNS failures are classified before generic timeouts:
// a DNS timeout implements net.Error and would otherwise look like a dead host.
func simplifyErr(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		name := dns.Name
		if name == "" {
			name = "the host"
		}
		switch {
		case dns.IsNotFound:
			return fmt.Sprintf("DNS lookup failed: no such host %q. Check the name for a typo.", name), "dns"
		case dns.IsTimeout:
			return fmt.Sprintf("DNS lookup timed out for %q. Check your resolver and network, then retry.", name), "dns-timeout"
		default:
			return fmt.Sprintf("DNS lookup failed for %q (%s). Check the name and your resolver.", name, dns.Err), "dns"
		}
	}
	s := err.Error()
	low := strings.ToLower(s)
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) || strings.Contains(low, "i/o timeout") || strings.Contains(low, "context deadline exceeded"):
		return "connection timed out before the TLS handshake finished. The host may be down, filtered, or not accepting connections on this port.", "timeout"
	case strings.Contains(low, "no such host") || strings.Contains(low, "name or service not known") || strings.Contains(low, "temporary failure in name resolution") || strings.Contains(low, "server misbehaving"):
		return "DNS lookup failed: no such host. Check the name for a typo and that DNS works from this machine.", "dns"
	case strings.Contains(low, "connection refused") || strings.Contains(low, "actively refused"):
		return "connection refused. Nothing is accepting connections on this host and port. Check the port (443 is the default).", "refused"
	case ipv6Addr.MatchString(s) && (strings.Contains(low, "network is unreachable") || strings.Contains(low, "no route to host")):
		return "this address is IPv6-only and this machine has no route to it. Retry from a network with IPv6, or use a hostname that has an IPv4 address.", "ipv6"
	case strings.Contains(low, "network is unreachable") || strings.Contains(low, "no route to host"):
		return "network is unreachable. Check routing and that this machine can open a TCP connection to the host.", "network"
	case strings.Contains(low, "invalid port") || strings.Contains(low, "unknown port"):
		return "invalid port. Use a port from 1 to 65535, for example example.com:8443.", "port"
	case strings.Contains(low, "first record does not look like a tls handshake"):
		return "TLS handshake failed: this port did not speak TLS. Check the host and port.", "tls"
	case strings.Contains(low, "unrecognized name") || strings.Contains(low, "unrecognized_name"):
		return "TLS handshake failed: the server has no certificate for this name (SNI). Check the hostname.", "tls"
	case s == "EOF" || strings.HasSuffix(s, ": EOF") || strings.Contains(low, "connection was aborted") || strings.Contains(low, "forcibly closed") || strings.Contains(low, "connection reset"):
		return "the connection closed before a TLS handshake completed. Check that the host and port speak TLS.", "tls"
	case strings.Contains(low, "handshake failure") || strings.Contains(low, "protocol version") || strings.Contains(low, "handshake"):
		return "TLS handshake failed: the server rejected every option a modern client offers. It may only speak old TLS, or it may not be a TLS service.", "tls"
	default:
		return s, "network"
	}
}

// p256CANames lists CA certificates (never the leaf) that use an ECDSA P-256
// key. The served chain is checked, and so is a chain built to a system root
// when verification succeeds, because servers often omit the root.
func p256CANames(certs []*x509.Certificate, host string) []string {
	return p256CANamesWithRoots(certs, host, nil)
}

func p256CANamesWithRoots(certs []*x509.Certificate, host string, roots *x509.CertPool) []string {
	if len(certs) == 0 || certs[0] == nil {
		return nil
	}
	seen := map[string]bool{}
	var names []string
	consider := func(chain []*x509.Certificate) {
		for i, c := range chain {
			if i == 0 || c == nil || !c.IsCA || !isP256(c) {
				continue
			}
			name := shortName(c.Subject.CommonName, c.Subject.Organization, c.DNSNames)
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			names = append(names, name)
		}
	}
	consider(certs)
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		if c != nil {
			inter.AddCert(c)
		}
	}
	opts := x509.VerifyOptions{DNSName: host, Intermediates: inter, Roots: roots}
	if verified, err := certs[0].Verify(opts); err == nil {
		for _, ch := range verified {
			consider(ch)
		}
	}
	sort.Strings(names)
	return names
}

func isP256(c *x509.Certificate) bool {
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Curve == elliptic.P256()
}
