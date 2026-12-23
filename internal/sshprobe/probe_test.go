package sshprobe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

func buildSSHBinaryPacket(payload []byte) []byte {
	// RFC 4253 §6: total length = 4 + 1 + len(payload) + padding_len,
	// multiple of 8, with padding_len >= 4.
	padLen := 8 - ((5 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	pktLen := uint32(1 + len(payload) + padLen)
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, pktLen)
	b.WriteByte(byte(padLen))
	b.Write(payload)
	b.Write(make([]byte, padLen))
	return b.Bytes()
}

func buildKexInitPacket(kex, hostKeys []string) []byte {
	var payload bytes.Buffer
	payload.WriteByte(msgKexInit)
	payload.Write(make([]byte, 16)) // cookie
	lists := [][]string{
		kex,
		hostKeys,
		{"aes256-gcm@openssh.com"},
		{"aes256-gcm@openssh.com"},
		{"hmac-sha2-256"},
		{"hmac-sha2-256"},
		{"none"},
		{"none"},
		nil,
		nil,
	}
	for _, list := range lists {
		s := strings.Join(list, ",")
		_ = binary.Write(&payload, binary.BigEndian, uint32(len(s)))
		payload.WriteString(s)
	}
	payload.WriteByte(0)                                    // first_kex_packet_follows
	_ = binary.Write(&payload, binary.BigEndian, uint32(0)) // reserved
	return buildSSHBinaryPacket(payload.Bytes())
}

// serveSSH starts a mock SSH server calling fn for each accepted connection.
func serveSSH(t *testing.T, fn func(net.Conn)) (string, string) {
	t.Helper()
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
				fn(c)
			}()
		}
	}()
	h, p, _ := net.SplitHostPort(ln.Addr().String())
	return h, p
}

func standardMockSSH(banner string, kex, hostKeys []string) func(net.Conn) {
	pkt := buildKexInitPacket(kex, hostKeys)
	return func(c net.Conn) {
		_, _ = c.Write([]byte(banner + "\r\n"))
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')
		_, _ = c.Write(pkt)
	}
}

func TestProbeMLKEMHybridServer(t *testing.T) {
	h, p := serveSSH(t, standardMockSSH(
		"SSH-2.0-OpenSSH_10.0",
		[]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "kex-strict-s-v00@openssh.com"},
		[]string{"ssh-ed25519", "rsa-sha2-512"},
	))
	r := Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second})
	if !r.Reachable {
		t.Fatalf("unreachable: %s (%s)", r.Error, r.ErrorKind)
	}
	if !r.HybridPQ {
		t.Fatal("expected HybridPQ=true")
	}
	if r.Banner != "SSH-2.0-OpenSSH_10.0" {
		t.Errorf("banner %q", r.Banner)
	}
	if !r.KexSupport["mlkem768x25519-sha256"] || !r.KexSupport["sntrup761x25519-sha512"] {
		t.Errorf("kex support %+v", r.KexSupport)
	}
	checks, fs := Analyze(r)
	if checks[0].Status != "pass" || checks[0].Value != "mlkem768x25519-sha256" {
		t.Errorf("headline check %+v", checks[0])
	}
	for _, f := range fs {
		if f.Severity >= model.Medium {
			t.Errorf("unexpected finding %s (%s)", f.RuleID, f.Severity)
		}
	}
	if s := model.Score(fs); s < 90 {
		t.Errorf("PQ SSH server should score >= 90, got %d", s)
	}
}

func TestProbeSntrupOnlyServer(t *testing.T) {
	h, p := serveSSH(t, standardMockSSH(
		"SSH-2.0-OpenSSH_9.6",
		[]string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
		[]string{"ssh-ed25519"},
	))
	r := Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second})
	if !r.Reachable || !r.HybridPQ {
		t.Fatalf("expected reachable hybrid PQ server: %+v", r)
	}
	if !r.KexSupport["sntrup761x25519-sha512"] || r.KexSupport["mlkem768x25519-sha256"] {
		t.Errorf("unexpected support map: %+v", r.KexSupport)
	}
	checks, fs := Analyze(r)
	if checks[0].Status != "pass" {
		t.Errorf("headline check %+v", checks[0])
	}
	if has(fs, "ssh-no-hybrid-pq") {
		t.Errorf("should not emit ssh-no-hybrid-pq when sntrup761x25519 is supported")
	}
}

func TestProbeSanitizesMaliciousBanner(t *testing.T) {
	h, p := serveSSH(t, standardMockSSH(
		"SSH-2.0-OpenSSH_10.0\x1b]52;c;ZGF0YQ==\x07\x1b[32mFAKE\x1b[0m",
		[]string{"mlkem768x25519-sha256"},
		[]string{"ssh-ed25519"},
	))
	r := Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second})
	if !r.Reachable {
		t.Fatalf("unreachable: %s", r.Error)
	}
	if strings.Contains(r.Banner, "\x1b") || strings.Contains(r.Banner, "\x07") {
		t.Fatalf("banner retained control/escape characters: %q", r.Banner)
	}
	if r.Banner != "SSH-2.0-OpenSSH_10.0FAKE" {
		t.Errorf("unexpected sanitized banner: %q", r.Banner)
	}
}

func TestProbeClassicalWeakServer(t *testing.T) {
	h, p := serveSSH(t, standardMockSSH(
		"SSH-2.0-OpenSSH_7.4",
		[]string{"curve25519-sha256", "diffie-hellman-group14-sha1"},
		[]string{"ssh-rsa", "ssh-dss"},
	))
	r := Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second})
	if !r.Reachable {
		t.Fatalf("unreachable: %s", r.Error)
	}
	if r.HybridPQ {
		t.Fatal("classical server reported as hybrid PQ")
	}
	if len(r.WeakKex) != 1 || r.WeakKex[0] != "diffie-hellman-group14-sha1" {
		t.Errorf("weak kex %+v", r.WeakKex)
	}
	_, fs := Analyze(r)
	for _, want := range []string{"ssh-no-hybrid-pq", "ssh-weak-kex", "ssh-hostkey-dss", "ssh-classical-hostkey"} {
		if !has(fs, want) {
			t.Errorf("missing %s in %+v", want, fs)
		}
	}
}

func TestProbePreBannerCoalescedAndFragmented(t *testing.T) {
	// Pre-banner lines + coalesced banner and KEXINIT in one write, preceded by SSH_MSG_IGNORE.
	ignorePkt := buildSSHBinaryPacket([]byte{msgIgnore, 0, 0, 0, 0})
	kexPkt := buildKexInitPacket([]string{"mlkem768x25519-sha256"}, []string{"ssh-ed25519"})
	h, p := serveSSH(t, func(c net.Conn) {
		var combined bytes.Buffer
		combined.WriteString("Welcome to SSH\r\n")
		combined.WriteString("Authorized users only\r\n")
		combined.WriteString("SSH-2.0-OpenSSH_10.0\r\n")
		combined.Write(ignorePkt)
		combined.Write(kexPkt)
		_, _ = c.Write(combined.Bytes())
	})
	r := Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second})
	if !r.Reachable || !r.HybridPQ {
		t.Fatalf("coalesced pre-banner failed: %+v", r)
	}

	// Fragmented KEXINIT across multiple TCP writes.
	h, p = serveSSH(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_10.0\r\n"))
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')
		for i := 0; i < len(kexPkt); i += 7 {
			end := min(i+7, len(kexPkt))
			_, _ = c.Write(kexPkt[i:end])
			time.Sleep(2 * time.Millisecond)
		}
	})
	r = Probe(context.Background(), h, p, Options{Timeout: 3 * time.Second})
	if !r.Reachable || !r.HybridPQ {
		t.Fatalf("fragmented KEXINIT failed: %+v", r)
	}
}

func TestProbeFailureModes(t *testing.T) {
	// Closed port -> refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, refusedPort, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	r := Probe(context.Background(), "127.0.0.1", refusedPort, Options{Timeout: time.Second})
	if r.Reachable || r.ErrorKind != "refused" {
		t.Fatalf("closed port: %s %s", r.ErrorKind, r.Error)
	}

	// Non-SSH HTTP server -> ssh error.
	h, p := serveSSH(t, func(c net.Conn) {
		_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	})
	r = Probe(context.Background(), h, p, Options{Timeout: 2 * time.Second})
	if r.Reachable || r.ErrorKind != "ssh" {
		t.Fatalf("http server: %s %s", r.ErrorKind, r.Error)
	}

	// Server closes after banner without sending KEXINIT -> ssh error.
	h, p = serveSSH(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')
	})
	r = Probe(context.Background(), h, p, Options{Timeout: 2 * time.Second})
	if r.Reachable || r.ErrorKind != "ssh" {
		t.Fatalf("eof before kexinit: %s %s", r.ErrorKind, r.Error)
	}

	// Blackhole timeout -> timeout.
	h, p = serveSSH(t, func(c net.Conn) {
		time.Sleep(2 * time.Second)
	})
	r = Probe(context.Background(), h, p, Options{Timeout: 150 * time.Millisecond})
	if r.Reachable || r.ErrorKind != "timeout" {
		t.Fatalf("timeout: %s %s", r.ErrorKind, r.Error)
	}
}

func TestParseTarget(t *testing.T) {
	cases := map[string][2]string{
		"ssh://example.com":         {"example.com", "22"},
		"ssh://example.com:2222":    {"example.com", "2222"},
		"ssh://user@example.com:22": {"example.com", "22"},
		"ssh://[2001:db8::1]:2222":  {"2001:db8::1", "2222"},
		"example.com":               {"example.com", "22"},
		"example.com:2222":          {"example.com", "2222"},
		"[::1]:2222":                {"::1", "2222"},
	}
	for in, want := range cases {
		h, p, err := ParseTarget(in)
		if err != nil || h != want[0] || p != want[1] {
			t.Errorf("%s -> %s %s %v, want %v", in, h, p, err, want)
		}
	}
	for _, bad := range []string{"ssh://example.com:0", "ssh://example.com:70000", "https://example.com"} {
		if _, _, err := ParseTarget(bad); err == nil {
			t.Errorf("%s: expected error", bad)
		}
	}
}

func TestSimplifyErrDistinct(t *testing.T) {
	dns := &net.DNSError{Err: "no such host", Name: "missing.invalid", IsNotFound: true}
	msg, kind := simplifyErr(fmt.Errorf("dial tcp: lookup missing.invalid: %w", dns))
	if kind != "dns" || !strings.Contains(msg, "missing.invalid") {
		t.Fatalf("nxdomain: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(&net.DNSError{Err: "i/o timeout", Name: "slow.invalid", IsTimeout: true})
	if kind != "dns-timeout" {
		t.Fatalf("dns timeout: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(errors.New("dial tcp 127.0.0.1:22: connectex: No connection could be made because the target machine actively refused it."))
	if kind != "refused" {
		t.Fatalf("windows refused: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(errors.New("read tcp 127.0.0.1:1->127.0.0.1:2: wsarecv: An established connection was aborted by the software in your host machine."))
	if kind != "ssh" {
		t.Fatalf("windows abort: %s %s", kind, msg)
	}
	msg, kind = simplifyErr(context.DeadlineExceeded)
	if kind != "timeout" {
		t.Fatalf("deadline: %s %s", kind, msg)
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
