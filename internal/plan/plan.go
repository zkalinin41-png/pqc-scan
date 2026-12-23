// Package plan turns findings into a short, ordered "fix this first" list.
package plan

import (
	"fmt"
	"sort"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

type meta struct {
	Title  string
	Why    string
	Effort string
}

// generic actions used when one plan step covers several different rules
// (e.g. an nginx curve list and a Go tls.Config).
var genericAction = map[string]string{
	"config-tls-groups":  "Remove explicit curve/group lists so your TLS library's PQ-first defaults apply, or add X25519MLKEM768: first in nginx ssl_ecdh_curve and OpenSSL SSL_CTX_set1_groups_list (order matters there); anywhere in Go's tls.Config.CurvePreferences (Go ignores the order).",
	"dep-go-version":     "Bump go.mod's go/toolchain directive and your golang build images to Go 1.25+ and rebuild.",
	"dep-node-version":   "Move to Node.js 24 LTS (24.7+) in engines, .nvmrc and Docker images.",
	"lib-classical-only": "Swap classical-only libraries for maintained ones with PQ algorithms (OpenSSL 3.5+, pyca/cryptography 48+, node:crypto on Node 24.7+, Bouncy Castle 1.79+, liboqs).",
}

// Steps known by FixKey. Unknown keys fall back to the finding's own text.
var steps = map[string]meta{
	"key-private-committed": {"Rotate and remove committed private keys", "Leaked keys are exploitable today, no quantum computer needed.", "hours"},
	"tls-enable-13":         {"Enable TLS 1.3", "Hybrid PQ key exchange only exists in TLS 1.3, so this unblocks everything else.", "hours"},
	"tls-enable-hybrid":     {"Turn on hybrid X25519MLKEM768 at your TLS edge", "Recorded traffic can be decrypted later (harvest now, decrypt later). This is the single highest-leverage fix and is usually a config change or upgrade.", "hours–days"},
	"tls-prefer-hybrid":     {"Prefer X25519MLKEM768 over classical groups", "The server supports PQ but picks classical when a client offers both, so real users don't get it.", "minutes"},
	"config-tls-groups":     {"Stop pinning classical TLS groups in config/code", "An explicit curve list silently turns off the PQ defaults your TLS library already ships.", "minutes"},
	"config-ssh-kex":        {"Add mlkem768x25519-sha256 to SSH KexAlgorithms", "SSH sessions are as harvestable as TLS; OpenSSH 10 does this by default unless you override it.", "minutes"},
	"ssh-weak-kex":          {"Disable SHA-1 SSH key exchange algorithms", "SHA-1 Diffie-Hellman key exchange is cryptographically weak today and removed from modern OpenSSH.", "minutes"},
	"ssh-host-keys":         {"Plan SSH host key migration when PQ signatures land", "Host key authentication is future-forgery risk only; wait for standardized PQ SSH host key algorithms.", "later"},
	"dep-go-version":        {"Raise the go directive to 1.24+", "Your binaries keep hybrid PQ TLS switched off until go.mod says go 1.24 or later (and the build uses Go 1.24+).", "hours"},
	"dep-node-version":      {"Upgrade Node.js to 24 LTS (24.7+)", "Brings OpenSSL 3.5: hybrid PQ TLS plus ML-KEM/ML-DSA in node:crypto.", "hours–days"},
	"dep-docker-openssl":    {"Rebase containers on images with OpenSSL 3.5+", "Everything that links the system OpenSSL inherits PQ TLS from the base image.", "hours"},
	"dep-py-pycrypto":       {"Replace abandoned PyCrypto", "Unmaintained since 2013 with known vulnerabilities, and will never get PQ algorithms.", "days"},
	"dep-py-cryptography":   {"Upgrade pyca/cryptography to 48+", "Adds ML-KEM and ML-DSA (with OpenSSL 3.5+).", "hours"},
	"dep-bouncycastle":      {"Upgrade Bouncy Castle to 1.79+", "Adds the final FIPS 203/204/205 algorithms.", "hours"},
	"dep-rustls-ring":       {"Use rustls with the aws-lc-rs provider", "That provider is what offers X25519MLKEM768.", "hours"},
	"dep-rust-rsa":          {"Retire the rsa crate from network-facing code", "Unfixed Marvin timing attack today, quantum-vulnerable tomorrow.", "days"},
	"dep-java-version":      {"Plan a JDK upgrade to 24+/25 LTS", "Built-in ML-KEM and ML-DSA providers.", "weeks"},
	"code-rsa-encrypt":      {"Replace RSA encryption with ML-KEM hybrids", "RSA-encrypted data stored or sent today is the classic harvest-now-decrypt-later target.", "days–weeks"},
	"code-kex":              {"Move custom (EC)DH key agreement to hybrid ML-KEM", "Session keys derived with classical ECDH/DH can be recovered from recordings.", "days–weeks"},
	"tls-disable-legacy":    {"Disable TLS 1.0/1.1", "Deprecated protocols weaken the whole endpoint.", "minutes"},
	"cert-renew":            {"Renew expiring certificates", "Outages and warnings today.", "minutes"},
	"cert-chain":            {"Fix the certificate chain", "Clients that verify will fail.", "minutes"},
	"cert-chrome-p256-ca":   {"Replace chains that use an ECDSA P-256 CA", "From 15 March 2027, Chrome 164+ rejects TLS chains to a Chrome Root Store root that include an ECDSA P-256 CA key. Leaf keys are not part of that block.", "hours"},
	"cert-weak":             {"Replace weak RSA certificates", "Under 2048 bits is breakable classically.", "hours"},
	"code-dsa":              {"Remove DSA", "Withdrawn by FIPS 186-5 and removed from OpenSSH 10.", "hours"},
	"config-kms":            {"Use ML-DSA key specs for new KMS signing keys", "Long-lived signing keys should be the first signatures to migrate.", "days"},
	"lib-classical-only":    {"Replace classical-only crypto libraries", "They have no PQ algorithms, so they block every later migration step.", "days"},
	"code-keygen":           {"Make key algorithms configurable (crypto agility)", "Keys generated today will still be in use when quantum attacks matter.", "days"},
	"cert-longlived":        {"Inventory long-lived CA certificates", "Roots that outlive 2030 are the first signatures to replace.", "days"},
	"code-sig":              {"Plan the move from RSA/ECDSA signatures to ML-DSA", "No harvest-now risk, so this comes after key exchange; start with long-lived keys.", "weeks"},
	"code-jwt":              {"Keep JWT algorithms configurable", "Short-lived tokens are low risk; just avoid hard-coding RS256/ES256.", "hours"},
	"cert-agility":          {"Automate certificate issuance for a future PQ swap", "PQ certificates are not available in the Web PKI yet; ACME + short lifetimes make the switch painless.", "hours"},
	"ssh-keys":              {"Rotate SSH user keys when PQ signatures land", "Authentication keys are low urgency.", "later"},
}

var threatRank = map[model.Threat]int{
	model.ThreatNow: 4, model.ThreatHNDL: 3, model.ThreatBlocker: 2, model.ThreatForgery: 1, model.ThreatNone: 0,
}

type group struct {
	key     string
	sev     model.Severity
	testSev model.Severity
	threat  model.Threat
	count   int
	nonTest int
	where   []string
	sample  model.Finding
	rules   map[string]bool
}

// Build makes the plan from every target's findings.
func Build(targets []model.Target, max int) []model.PlanStep {
	groups := map[string]*group{}
	var order []string
	for _, t := range targets {
		for _, f := range t.Findings {
			if f.Good || f.Severity == model.Info {
				continue
			}
			key := f.FixKey
			if key == "" {
				key = f.RuleID
			}
			g, ok := groups[key]
			if !ok {
				g = &group{key: key, sample: f, threat: f.Threat, rules: map[string]bool{}}
				groups[key] = g
				order = append(order, key)
			}
			sev := f.Severity
			if f.Test {
				if sev > model.Low && f.RuleID != "key-private-committed" {
					sev-- // test-only usage is less urgent (a leaked key is still a leaked key)
				}
				if sev > g.testSev {
					g.testSev = sev
				}
			} else {
				g.nonTest++
				if sev > g.sev {
					g.sev = sev
				}
			}
			if threatRank[f.Threat] > threatRank[g.threat] {
				g.threat = f.Threat
			}
			g.count++
			g.rules[f.RuleID] = true
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			if len(g.where) < 5 && loc != "" && !contains(g.where, loc) {
				g.where = append(g.where, loc)
			}
		}
	}
	var gs []*group
	for _, k := range order {
		g := groups[k]
		if g.nonTest == 0 {
			g.sev = g.testSev // rank real code by real findings, test-only groups by their (downgraded) test severity
		}
		gs = append(gs, g)
	}
	sort.SliceStable(gs, func(i, j int) bool {
		a, b := gs[i], gs[j]
		if (a.nonTest > 0) != (b.nonTest > 0) {
			return a.nonTest > 0 // real code before test fixtures
		}
		if a.sev != b.sev {
			return a.sev > b.sev
		}
		if threatRank[a.threat] != threatRank[b.threat] {
			return threatRank[a.threat] > threatRank[b.threat]
		}
		return a.count > b.count
	})
	var out []model.PlanStep
	for i, g := range gs {
		if max > 0 && i >= max {
			break
		}
		m, ok := steps[g.key]
		if !ok {
			m = meta{Title: g.sample.Title, Why: g.sample.Detail, Effort: "varies"}
		}
		why := m.Why
		if g.nonTest == 0 {
			why += " (Only seen in test/example code.)"
		}
		action := g.sample.Fix
		if ga, ok := genericAction[g.key]; ok && len(g.rules) > 1 {
			action = ga
		}
		out = append(out, model.PlanStep{
			Rank: i + 1, Severity: g.sev, Threat: g.threat, Title: m.Title, Why: why,
			Action: action, Effort: m.Effort, Count: g.count, Where: g.where,
		})
	}
	return out
}

func contains(s []string, x string) bool {
	for _, v := range s {
		if v == x {
			return true
		}
	}
	return false
}
