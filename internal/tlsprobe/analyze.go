package tlsprobe

import (
	"fmt"
	"strings"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

// chromeP256Fix is the action for a chain that includes an ECDSA P-256 CA key.
// Chrome Root Program notice, 3 Dec 2026:
// https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
// Chrome Security blog, 3 Dec 2026:
// https://blog.google/security/keeping-https-connections-safe-in-chrome/
const chromeP256Fix = "Reissue the certificate from a CA whose chain contains no ECDSA P-256 key. " +
	"Chrome recommends a P-384 CA, or an RSA CA of at least 3072 bits, and installing that chain before 15 March 2027. " +
	"A leaf that itself uses P-256 can stay. " +
	"https://blog.google/security/keeping-https-connections-safe-in-chrome/"

const enableHybridFix = "Turn on X25519MLKEM768 where TLS terminates. " +
	"nginx/HAProxy/Apache: build against OpenSSL 3.5+ (it offers X25519MLKEM768 by default) and drop any curve list that pins classical groups, " +
	"or set e.g. `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. " +
	"Go 1.24+, Caddy, Traefik and rustls (aws-lc-rs) servers do it by default. " +
	"CDNs/LBs: Cloudflare has it on by default; on AWS pick a post-quantum TLS security policy for ALB/NLB/CloudFront."

// Analyze turns a probe result into checks and findings.
func Analyze(r *model.TLSResult) ([]model.Check, []model.Finding) {
	var checks []model.Check
	var fs []model.Finding
	loc := r.Host + ":" + r.Port

	if !r.Reachable {
		checks = append(checks, model.Check{Name: "Connection", Status: "fail", Value: r.Error})
		return checks, fs
	}

	// Hybrid PQ key exchange: the headline check.
	switch {
	case r.HybridPQ:
		checks = append(checks, model.Check{Name: "Hybrid PQ key exchange", Status: "pass",
			Value: r.NegotiatedGroup, Note: "negotiated with a browser-like client"})
	case r.GroupSupport["X25519MLKEM768"] || r.GroupSupport["SecP256r1MLKEM768"] || r.GroupSupport["SecP384r1MLKEM1024"]:
		checks = append(checks, model.Check{Name: "Hybrid PQ key exchange", Status: "warn",
			Value: "supported but not preferred", Note: "server picked " + r.NegotiatedGroup + " when offered both"})
		fs = append(fs, model.Finding{
			RuleID: "tls-pq-not-preferred", Severity: model.Medium, Category: "tls", Algorithm: "ECDH",
			Threat: model.ThreatHNDL, File: loc,
			Title:  "Hybrid PQ key exchange supported but not preferred",
			Detail: fmt.Sprintf("The server accepts a hybrid ML-KEM group when it is the only option, but chose %s for a client that offered X25519MLKEM768 first. Real browsers will usually get the classical group.", r.NegotiatedGroup),
			Fix:    "Put X25519MLKEM768 first in the server's group/curve preference list (or let the server honour client preference).",
			FixKey: "tls-prefer-hybrid",
		})
	case r.TLSVersion != "TLS 1.3":
		checks = append(checks, model.Check{Name: "Hybrid PQ key exchange", Status: "fail",
			Value: "impossible on " + r.TLSVersion, Note: "hybrid groups require TLS 1.3"})
	default:
		checks = append(checks, model.Check{Name: "Hybrid PQ key exchange", Status: "fail",
			Value: "not supported", Note: "negotiated " + r.NegotiatedGroup + " (classical, quantum-vulnerable)"})
		fs = append(fs, model.Finding{
			RuleID: "tls-no-hybrid-pq", Severity: model.High, Category: "tls", Algorithm: "ECDH",
			Threat: model.ThreatHNDL, File: loc,
			Title:  "No hybrid post-quantum key exchange",
			Detail: fmt.Sprintf("Traffic is protected by %s only. Anyone recording it today can decrypt it once a cryptographically relevant quantum computer exists (harvest now, decrypt later).", r.NegotiatedGroup),
			Fix:    enableHybridFix,
			FixKey: "tls-enable-hybrid",
		})
	}

	// Protocol version.
	if r.TLSVersion == "TLS 1.3" {
		checks = append(checks, model.Check{Name: "TLS version", Status: "pass", Value: "TLS 1.3", Note: r.CipherSuite})
	} else {
		checks = append(checks, model.Check{Name: "TLS version", Status: "fail", Value: r.TLSVersion, Note: r.CipherSuite})
		fs = append(fs, model.Finding{
			RuleID: "tls-no-tls13", Severity: model.High, Category: "tls", Threat: model.ThreatBlocker, File: loc,
			Title:  "TLS 1.3 not available",
			Detail: "The best version this server speaks is " + r.TLSVersion + ". Hybrid post-quantum key exchange only exists in TLS 1.3.",
			Fix:    "Enable TLS 1.3 on the terminator (OpenSSL 1.1.1+, any current load balancer), then enable X25519MLKEM768.",
			FixKey: "tls-enable-13",
		})
	}

	// Per-group support table.
	for _, g := range PQGroups {
		st, val := "fail", "no"
		if r.GroupSupport[g.Name] {
			st, val = "pass", "yes"
		} else if g.Name != "X25519MLKEM768" {
			st = "info" // optional groups
		}
		checks = append(checks, model.Check{Name: "  " + g.Name + " (" + g.Hex + ")", Status: st, Value: val})
	}

	if len(r.LegacyTLS) > 0 {
		checks = append(checks, model.Check{Name: "Legacy protocols", Status: "warn", Value: strings.Join(r.LegacyTLS, ", ") + " enabled"})
		fs = append(fs, model.Finding{
			RuleID: "tls-legacy-versions", Severity: model.Low, Category: "tls", Threat: model.ThreatNow, File: loc,
			Title:  "Deprecated TLS versions enabled (" + strings.Join(r.LegacyTLS, ", ") + ")",
			Detail: "TLS 1.0 and 1.1 were deprecated by RFC 8996 and allow downgrade-prone, weak cipher configurations.",
			Fix:    "Disable TLS 1.0/1.1; allow TLS 1.2 and 1.3 only.",
			FixKey: "tls-disable-legacy",
		})
	} else {
		checks = append(checks, model.Check{Name: "Legacy protocols", Status: "pass", Value: "TLS 1.0/1.1 disabled"})
	}

	// Certificate.
	if len(r.Chain) > 0 {
		leaf := r.Chain[0]
		key := leaf.KeyType
		if leaf.KeyType == "RSA" {
			key = fmt.Sprintf("RSA-%d", leaf.KeyBits)
		}
		status, note := "info", "quantum-vulnerable signature; no PQ certificates in the Web PKI yet"
		if leaf.KeyType == "RSA" && leaf.KeyBits < 2048 {
			status = "fail"
		}
		checks = append(checks, model.Check{Name: "Certificate key", Status: status, Value: key + " · " + leaf.SignatureAlg, Note: note})
		if leaf.KeyType == "RSA" && leaf.KeyBits < 2048 {
			fs = append(fs, model.Finding{
				RuleID: "cert-weak-rsa", Severity: model.High, Category: "certificate", Algorithm: "RSA", Threat: model.ThreatNow, File: loc,
				Title: fmt.Sprintf("Weak RSA-%d certificate key", leaf.KeyBits),
				Fix:   "Reissue with ECDSA P-256 or RSA-3072+ now.", FixKey: "cert-weak",
			})
		}
		fs = append(fs, model.Finding{
			RuleID: "cert-classical-signature", Severity: model.Low, Category: "certificate",
			Algorithm: algFamily(leaf.KeyType), Threat: model.ThreatForgery, File: loc,
			Title:  "Certificate uses a quantum-vulnerable key (" + key + ")",
			Detail: "Expected today: browsers and CAs do not issue ML-DSA certificates yet. Forgery needs a quantum computer at attack time, so this is less urgent than key exchange.",
			Fix:    "Nothing to buy yet. Automate issuance (ACME) and keep lifetimes short so you can swap to ML-DSA or Merkle Tree Certificates the day your CA offers them.",
			FixKey: "cert-agility",
		})

		exp := fmt.Sprintf("%s (%d days)", leaf.NotAfter, leaf.DaysLeft)
		switch {
		case leaf.DaysLeft < 0:
			checks = append(checks, model.Check{Name: "Certificate expiry", Status: "fail", Value: "EXPIRED " + exp})
			fs = append(fs, model.Finding{RuleID: "cert-expired", Severity: model.High, Category: "certificate", Threat: model.ThreatNow, File: loc,
				Title: "Certificate expired", Fix: "Renew the certificate (and automate renewal).", FixKey: "cert-renew"})
		case leaf.DaysLeft < 14:
			checks = append(checks, model.Check{Name: "Certificate expiry", Status: "warn", Value: exp})
			fs = append(fs, model.Finding{RuleID: "cert-expiring", Severity: model.Medium, Category: "certificate", Threat: model.ThreatNow, File: loc,
				Title: fmt.Sprintf("Certificate expires in %d days", leaf.DaysLeft), Fix: "Renew the certificate (and automate renewal).", FixKey: "cert-renew"})
		default:
			checks = append(checks, model.Check{Name: "Certificate expiry", Status: "pass", Value: exp})
		}
		checks = append(checks, model.Check{Name: "Issuer", Status: "info", Value: leaf.Issuer})
	}
	if len(r.P256CAs) > 0 {
		names := strings.Join(r.P256CAs, ", ")
		checks = append(checks, model.Check{Name: "Chrome P-256 CA policy", Status: "fail", Value: "P-256 CA: " + names, Note: "Chrome 164+ blocks this from 15 Mar 2027"})
		fs = append(fs, model.Finding{
			RuleID: "cert-chrome-p256-ca", Severity: model.High, Category: "certificate", Algorithm: "ECDSA",
			Threat: model.ThreatForgery, File: loc,
			Title:  "Certificate chain includes an ECDSA P-256 CA key",
			Detail: fmt.Sprintf("CA certificate %s uses ECDSA P-256. Starting 00:00 UTC on 15 March 2027, Chrome 164 and later reject TLS certificates that chain to a Chrome Root Store root when any CA in the chain (root, intermediate, or cross-certificate) has an ECDSA P-256 key. The site's own leaf key is not part of this block. A private CA that is not in the Chrome Root Store is outside that program; the key type is still P-256. Sources: Chrome Root Program notice (3 Dec 2026) and the Chrome Security blog of the same day.", names),
			Fix:    chromeP256Fix,
			FixKey: "cert-chrome-p256-ca",
		})
	} else if len(r.Chain) > 0 {
		checks = append(checks, model.Check{Name: "Chrome P-256 CA policy", Status: "pass", Value: "no P-256 CA in chain", Note: "leaf keys are not part of this rule"})
	}
	if strings.HasPrefix(r.Error, "certificate verification failed") {
		checks = append(checks, model.Check{Name: "Chain trust", Status: "fail", Value: strings.TrimPrefix(r.Error, "certificate verification failed: ")})
		fs = append(fs, model.Finding{RuleID: "cert-untrusted", Severity: model.Medium, Category: "certificate", Threat: model.ThreatNow, File: loc,
			Title: "Certificate chain does not verify", Detail: r.Error, Fix: "Serve a complete chain from a publicly trusted CA that matches the hostname.", FixKey: "cert-chain"})
	}
	return checks, fs
}

func algFamily(keyType string) string {
	switch {
	case strings.HasPrefix(keyType, "RSA"):
		return "RSA"
	case strings.HasPrefix(keyType, "ECDSA"):
		return "ECDSA"
	case strings.HasPrefix(keyType, "Ed25519"):
		return "EdDSA"
	}
	return keyType
}
