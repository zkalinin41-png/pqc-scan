// Package sshprobe checks an SSH server's advertised key exchange and host key
// algorithms from its RFC 4253 identification banner and SSH_MSG_KEXINIT packet.
package sshprobe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
	"github.com/zkalinin41-png/pqc-scan/internal/ui"
)

const (
	clientBanner  = "SSH-2.0-pqc-scan\r\n"
	msgDisconnect = 1
	msgIgnore     = 2
	msgDebug      = 4
	msgKexInit    = 20

	maxBannerLines  = 64
	maxBannerLen    = 1024
	maxPacketLen    = 262144 // 256 KiB cap against malformed length prefixes
	maxControlReads = 8
)

// Options control an SSH probe.
type Options struct {
	Timeout time.Duration
}

// ParseTarget turns "ssh://example.com", "ssh://example.com:2222",
// "example.com", or "example.com:2222" into host and port (default "22").
func ParseTarget(s string) (host, port string, err error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", "", err
		}
		if u.Scheme != "" && !strings.EqualFold(u.Scheme, "ssh") {
			return "", "", fmt.Errorf("unsupported SSH URL scheme %q (expected ssh://)", u.Scheme)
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
		port = "22"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("invalid port %q (use a number from 1 to 65535, for example ssh://host:2222)", port)
	}
	return host, port, nil
}

type sshProtoErr struct {
	msg string
}

func (e sshProtoErr) Error() string { return e.msg }

type kexInit struct {
	kexAlgos     []string
	hostKeyAlgos []string
}

// Probe connects to an SSH server, exchanges the RFC 4253 version banner,
// reads the server's SSH_MSG_KEXINIT packet, and disconnects without
// performing key exchange or authentication.
func Probe(ctx context.Context, host, port string, o Options) *model.SSHResult {
	if o.Timeout == 0 {
		o.Timeout = 8 * time.Second
	}
	res := &model.SSHResult{Host: host, Port: port, KexSupport: map[string]bool{}}
	addr := net.JoinHostPort(host, port)

	dialer := &net.Dialer{Timeout: o.Timeout}
	dialCtx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	start := time.Now()
	conn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		res.Error, res.ErrorKind = simplifyErr(err)
		return res
	}
	defer conn.Close()

	if raddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && raddr.IP != nil {
		res.Address = raddr.IP.String()
	}
	deadline := time.Now().Add(o.Timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	br := bufio.NewReaderSize(conn, 8192)
	banner, err := readBanner(br)
	if err != nil {
		res.Error, res.ErrorKind = simplifyErr(err)
		return res
	}
	if _, err := io.WriteString(conn, clientBanner); err != nil {
		res.Error, res.ErrorKind = simplifyErr(err)
		return res
	}

	ki, err := readKexInit(br)
	if err != nil {
		res.Error, res.ErrorKind = simplifyErr(err)
		return res
	}

	res.Reachable = true
	res.HandshakeMillis = time.Since(start).Milliseconds()
	res.Banner = ui.SanitizeLine(banner)
	res.KexAlgorithms = sanitizeSlice(ki.kexAlgos)
	res.HostKeyAlgorithms = sanitizeSlice(ki.hostKeyAlgos)

	for _, name := range PQKexOrder {
		res.KexSupport[name] = false
	}
	for _, alg := range res.KexAlgorithms {
		if IsPQKex(alg) {
			res.PQKex = append(res.PQKex, alg)
			res.HybridPQ = true
			if alg == "sntrup761x25519-sha512@openssh.com" {
				res.KexSupport["sntrup761x25519-sha512"] = true
			} else {
				res.KexSupport[alg] = true
			}
		}
		if IsWeakKex(alg) {
			res.WeakKex = append(res.WeakKex, alg)
		}
	}
	return res
}

// readBanner reads RFC 4253 §4.2 pre-banner lines until the "SSH-"
// identification line arrives.
func readBanner(br *bufio.Reader) (string, error) {
	for range maxBannerLines {
		line, err := readLimitedLine(br, maxBannerLen)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, "SSH-") {
			if strings.HasPrefix(line, "SSH-2.0-") || strings.HasPrefix(line, "SSH-1.99-") {
				return line, nil
			}
			if strings.HasPrefix(line, "SSH-1.") {
				return "", sshProtoErr{"SSH protocol 1 server (" + line + "): SSHv1 is obsolete and does not support SSH_MSG_KEXINIT or post-quantum key exchange."}
			}
			return "", sshProtoErr{"SSH probe failed: malformed SSH identification banner."}
		}
		if strings.HasPrefix(line, "HTTP/") {
			return "", sshProtoErr{"SSH probe failed: this port spoke HTTP, not SSH. Check the host and port."}
		}
		for i := 0; i < len(line); i++ {
			b := line[i]
			if b == 0 || (b < 0x20 && b != '\t') {
				return "", sshProtoErr{"SSH probe failed: this port did not speak SSH. Check the host and port."}
			}
		}
	}
	return "", sshProtoErr{"SSH probe failed: did not receive an SSH identification string. Check that the host and port speak SSH."}
}

func readLimitedLine(br *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for len(buf) < limit {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return strings.TrimSuffix(string(buf), "\r"), nil
		}
		if b == 0 {
			return "", sshProtoErr{"SSH probe failed: this port did not speak SSH. Check the host and port."}
		}
		buf = append(buf, b)
	}
	return "", sshProtoErr{"SSH probe failed: server banner exceeded RFC 4253 line limit; this port may not speak SSH."}
}

func readKexInit(br *bufio.Reader) (*kexInit, error) {
	var hdr [4]byte
	for range maxControlReads {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return nil, err
		}
		pktLen := binary.BigEndian.Uint32(hdr[:])
		if pktLen < 2 || pktLen > maxPacketLen {
			return nil, sshProtoErr{"SSH probe failed: invalid SSH binary packet length. Check that the host and port speak SSH."}
		}
		pkt := make([]byte, pktLen)
		if _, err := io.ReadFull(br, pkt); err != nil {
			return nil, err
		}
		padLen := int(pkt[0])
		if padLen >= len(pkt)-1 {
			return nil, sshProtoErr{"SSH probe failed: invalid SSH packet padding."}
		}
		payload := pkt[1 : len(pkt)-padLen]
		switch payload[0] {
		case msgIgnore, msgDebug:
			continue
		case msgDisconnect:
			return nil, sshProtoErr{"SSH probe failed: server disconnected before sending SSH_MSG_KEXINIT."}
		case msgKexInit:
			return parseKexInitPayload(payload)
		default:
			return nil, sshProtoErr{fmt.Sprintf("SSH probe failed: expected SSH_MSG_KEXINIT (20), got message type %d.", payload[0])}
		}
	}
	return nil, sshProtoErr{"SSH probe failed: too many control packets before SSH_MSG_KEXINIT."}
}

func parseKexInitPayload(payload []byte) (*kexInit, error) {
	// 1 byte msg_type + 16 bytes cookie
	if len(payload) < 17 {
		return nil, sshProtoErr{"SSH probe failed: truncated SSH_MSG_KEXINIT payload."}
	}
	pos := 17
	var lists [10][]string
	for i := range lists {
		if pos+4 > len(payload) {
			return nil, sshProtoErr{"SSH probe failed: truncated name-list in SSH_MSG_KEXINIT."}
		}
		n := int(binary.BigEndian.Uint32(payload[pos : pos+4]))
		pos += 4
		if n < 0 || pos+n > len(payload) {
			return nil, sshProtoErr{"SSH probe failed: invalid name-list length in SSH_MSG_KEXINIT."}
		}
		raw := string(payload[pos : pos+n])
		pos += n
		if raw != "" {
			lists[i] = strings.Split(raw, ",")
		}
	}
	// 1 byte first_kex_packet_follows + 4 bytes reserved
	if pos+5 > len(payload) {
		return nil, sshProtoErr{"SSH probe failed: truncated SSH_MSG_KEXINIT trailer."}
	}
	return &kexInit{
		kexAlgos:     lists[0],
		hostKeyAlgos: lists[1],
	}, nil
}

func sanitizeSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = ui.SanitizeLine(s)
	}
	return out
}

var ipv6Addr = regexp.MustCompile(`\[[0-9A-Fa-f:]+\]`)

// simplifyErr turns a dial or SSH protocol error into a clear message and
// stable error_kind matching internal/tlsprobe's taxonomy.
func simplifyErr(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	var pe sshProtoErr
	if errors.As(err, &pe) {
		return pe.msg, "ssh"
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
		return "connection timed out before the SSH handshake finished. The host may be down, filtered, or not accepting connections on this port.", "timeout"
	case strings.Contains(low, "no such host") || strings.Contains(low, "name or service not known") || strings.Contains(low, "temporary failure in name resolution") || strings.Contains(low, "server misbehaving"):
		return "DNS lookup failed: no such host. Check the name for a typo and that DNS works from this machine.", "dns"
	case strings.Contains(low, "connection refused") || strings.Contains(low, "actively refused"):
		return "connection refused. Nothing is accepting connections on this host and port. Check the port (22 is the default for SSH).", "refused"
	case ipv6Addr.MatchString(s) && (strings.Contains(low, "network is unreachable") || strings.Contains(low, "no route to host")):
		return "this address is IPv6-only and this machine has no route to it. Retry from a network with IPv6, or use a hostname that has an IPv4 address.", "ipv6"
	case strings.Contains(low, "network is unreachable") || strings.Contains(low, "no route to host"):
		return "network is unreachable. Check routing and that this machine can open a TCP connection to the host.", "network"
	case strings.Contains(low, "invalid port") || strings.Contains(low, "unknown port"):
		return "invalid port. Use a port from 1 to 65535, for example ssh://host:2222.", "port"
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || s == "EOF" || strings.HasSuffix(s, ": EOF") || strings.Contains(low, "connection was aborted") || strings.Contains(low, "forcibly closed") || strings.Contains(low, "connection reset"):
		return "the connection closed before SSH_MSG_KEXINIT completed. Check that the host and port speak SSH.", "ssh"
	default:
		return s, "network"
	}
}
