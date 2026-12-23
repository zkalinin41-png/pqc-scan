package sshprobe

import "strings"

// KexInfo describes a known SSH key exchange algorithm.
type KexInfo struct {
	Name   string
	PQ     bool // standardized or widely deployed PQ / hybrid PQ KEX
	Hybrid bool // combines a classical KEX with a PQ KEM
	MLKEM  bool // NIST FIPS 203 ML-KEM hybrid
	Weak   bool // classically broken / deprecated (SHA-1 DH)
}

// PQKexOrder lists the headline PQ SSH KEX algorithms in display order.
var PQKexOrder = []string{
	"mlkem768x25519-sha256",
	"mlkem768nistp256-sha256",
	"mlkem1024nistp384-sha384",
	"sntrup761x25519-sha512",
}

// knownKex classifies SSH KEX algorithms advertised in SSH_MSG_KEXINIT.
// Classification follows IETF draft-ietf-sshm-mlkem-hybrid-kex, OpenSSH's
// deployed sntrup761x25519 hybrids, and RFC 4253 / RFC 8268 / RFC 8731.
var knownKex = map[string]KexInfo{
	// Standardized / deployed PQ and hybrid PQ key exchange algorithms.
	"mlkem768x25519-sha256":              {Name: "mlkem768x25519-sha256", PQ: true, Hybrid: true, MLKEM: true},
	"mlkem768nistp256-sha256":            {Name: "mlkem768nistp256-sha256", PQ: true, Hybrid: true, MLKEM: true},
	"mlkem1024nistp384-sha384":           {Name: "mlkem1024nistp384-sha384", PQ: true, Hybrid: true, MLKEM: true},
	"sntrup761x25519-sha512":             {Name: "sntrup761x25519-sha512", PQ: true, Hybrid: true},
	"sntrup761x25519-sha512@openssh.com": {Name: "sntrup761x25519-sha512@openssh.com", PQ: true, Hybrid: true},
	"sntrup761-sha512":                   {Name: "sntrup761-sha512", PQ: true, Hybrid: false},

	// Weak / deprecated SHA-1 Diffie-Hellman key exchange.
	"diffie-hellman-group1-sha1":         {Name: "diffie-hellman-group1-sha1", Weak: true},
	"diffie-hellman-group14-sha1":        {Name: "diffie-hellman-group14-sha1", Weak: true},
	"diffie-hellman-group-exchange-sha1": {Name: "diffie-hellman-group-exchange-sha1", Weak: true},
}

// IsPQKex reports whether an SSH KEX algorithm name is a recognized
// post-quantum or hybrid post-quantum key exchange algorithm.
func IsPQKex(name string) bool {
	info, ok := knownKex[name]
	return ok && info.PQ
}

// IsWeakKex reports whether an SSH KEX algorithm name uses broken/deprecated
// SHA-1 Diffie-Hellman.
func IsWeakKex(name string) bool {
	info, ok := knownKex[name]
	return ok && info.Weak
}

// isPseudoKex identifies RFC 8308 / OpenSSH extension pseudo-algorithms that
// appear in kex_algorithms but are not key exchange methods.
func isPseudoKex(name string) bool {
	switch name {
	case "ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com":
		return true
	}
	return false
}

// isPQHostKey checks whether a host key algorithm name indicates a PQ signature.
func isPQHostKey(name string) bool {
	low := strings.ToLower(name)
	return strings.Contains(low, "mldsa") || strings.Contains(low, "ml-dsa") ||
		strings.Contains(low, "slh-dsa") || strings.Contains(low, "slhdsa")
}
