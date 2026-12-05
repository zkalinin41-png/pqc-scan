package repo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

var (
	pemBegin   = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----`)
	sshPubLine = regexp.MustCompile(`(^|\s)(ssh-rsa|ssh-dss|ecdsa-sha2-nistp\d+|ssh-ed25519) AAAA[0-9A-Za-z+/]{40,}`)
)

func lineOf(data []byte, off int) int {
	return strings.Count(string(data[:off]), "\n") + 1
}

func scanPEM(rel string, data []byte, isTest bool) []model.Finding {
	var out []model.Finding
	if !strings.Contains(string(data), "-----BEGIN ") && !strings.Contains(string(data), " AAAA") {
		return nil
	}
	for _, m := range pemBegin.FindAllSubmatchIndex(data, 20) {
		kind := string(data[m[2]:m[3]])
		ln := lineOf(data, m[0])
		switch {
		case strings.HasSuffix(kind, "PRIVATE KEY"):
			alg := strings.TrimSpace(strings.TrimSuffix(kind, "PRIVATE KEY"))
			if alg == "" || alg == "ENCRYPTED" {
				alg = guessPKCS8(data[m[0]:])
			}
			out = append(out, model.Finding{
				RuleID: "key-private-committed", Severity: model.Critical, Category: "key-material",
				Algorithm: normAlg(alg), Threat: model.ThreatNow, File: rel, Line: ln, Test: isTest,
				Title:    "Private key committed to the repository" + algSuffix(alg),
				Detail:   "Anyone with read access to the repo (or its history) has this key. This is a problem today, before any quantum computer.",
				Evidence: "-----BEGIN " + kind + "-----",
				Fix:      "Revoke/rotate the key, remove it from git history (git filter-repo), and load keys from a secret manager. If it is a test fixture, generate it at test time instead.",
				FixKey:   "key-private-committed",
			})
		case kind == "CERTIFICATE":
			block, _ := pem.Decode(data[m[0]:])
			if block == nil {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			key := c.PublicKeyAlgorithm.String()
			bits := ""
			if c.PublicKeyAlgorithm == x509.RSA {
				if k, ok := c.PublicKey.(interface{ Size() int }); ok {
					bits = fmt.Sprintf("-%d", k.Size()*8)
				}
			}
			sev := model.Info
			title := fmt.Sprintf("Certificate with %s%s key (%s)", key, bits, c.Subject.CommonName)
			detail := fmt.Sprintf("Signed with %s, valid until %s.", c.SignatureAlgorithm, c.NotAfter.Format("2006-01-02"))
			if c.IsCA && c.NotAfter.After(time.Date(2030, 12, 31, 0, 0, 0, 0, time.UTC)) {
				sev = model.Medium
				title = fmt.Sprintf("Long-lived CA certificate with %s%s key expires %s", key, bits, c.NotAfter.Format("2006"))
				detail += " Roots and CAs that outlive 2030 are the first signatures to migrate (NIST IR 8547 deprecates quantum-vulnerable signatures after 2030)."
			}
			out = append(out, model.Finding{
				RuleID: "key-certificate", Severity: sev, Category: "certificate", Algorithm: normAlg(key),
				Threat: model.ThreatForgery, File: rel, Line: ln, Test: isTest, Title: title, Detail: detail,
				Fix:    "Inventory where this certificate is trusted; plan ML-DSA or composite replacements for long-lived CAs first.",
				FixKey: "cert-longlived",
			})
			if c.IsCA && isP256Cert(c) {
				out = append(out, model.Finding{
					RuleID: "cert-chrome-p256-ca", Severity: model.High, Category: "certificate", Algorithm: "ECDSA",
					Threat: model.ThreatForgery, File: rel, Line: ln, Test: isTest,
					Title:  "CA certificate uses an ECDSA P-256 key",
					Detail: fmt.Sprintf("CA certificate %s uses ECDSA P-256. Starting 00:00 UTC on 15 March 2027, Chrome 164 and later reject TLS certificates that chain to a Chrome Root Store root when any CA in the chain has an ECDSA P-256 key. Leaf keys are not part of that block. A private CA that is not in the Chrome Root Store is outside that program. Sources: Chrome Root Program notice (3 Dec 2026) and the Chrome Security blog of the same day.", c.Subject.CommonName),
					Fix:    "Reissue from a CA whose chain contains no ECDSA P-256 key (Chrome recommends P-384, or RSA of at least 3072 bits) before 15 March 2027. https://blog.google/security/keeping-https-connections-safe-in-chrome/",
					FixKey: "cert-chrome-p256-ca",
				})
			}
		case kind == "DH PARAMETERS":
			out = append(out, model.Finding{
				RuleID: "key-dhparams", Severity: model.Medium, Category: "config", Algorithm: "DH",
				Threat: model.ThreatHNDL, File: rel, Line: ln, Test: isTest,
				Title: "Finite-field DH parameters file", Fix: fixKEX, FixKey: "code-kex",
			})
		}
	}
	for _, m := range sshPubLine.FindAllSubmatchIndex(data, 20) {
		typ := string(data[m[4]:m[5]])
		sev := model.Info
		if typ == "ssh-dss" {
			sev = model.Medium
		}
		out = append(out, model.Finding{
			RuleID: "key-ssh-public", Severity: sev, Category: "key-material", Algorithm: normAlg(typ),
			Threat: model.ThreatForgery, File: rel, Line: lineOf(data, m[0]), Test: isTest,
			Title:  "SSH public key (" + typ + ")",
			Fix:    "SSH user keys are authentication only; low urgency. Make sure servers negotiate mlkem768x25519-sha256 for the session itself.",
			FixKey: "ssh-keys",
		})
	}
	return out
}

func guessPKCS8(rest []byte) string {
	block, _ := pem.Decode(rest)
	if block == nil {
		return ""
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return ""
	}
	switch fmt.Sprintf("%T", k) {
	case "*rsa.PrivateKey":
		return "RSA"
	case "*ecdsa.PrivateKey":
		return "EC"
	case "ed25519.PrivateKey":
		return "Ed25519"
	case "*ecdh.PrivateKey":
		return "X25519"
	}
	return ""
}

func algSuffix(a string) string {
	if a == "" || a == "ENCRYPTED" || a == "OPENSSH" {
		return ""
	}
	return " (" + normAlg(a) + ")"
}

func isP256Cert(c *x509.Certificate) bool {
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && pub != nil && pub.Curve == elliptic.P256()
}

func normAlg(a string) string {
	a = strings.ToUpper(strings.TrimSpace(a))
	switch {
	case strings.Contains(a, "RSA"):
		return "RSA"
	case a == "EC" || strings.Contains(a, "ECDSA"):
		return "ECDSA"
	case strings.Contains(a, "DSA") || strings.Contains(a, "DSS"):
		return "DSA"
	case strings.Contains(a, "ED25519"):
		return "EdDSA"
	case strings.Contains(a, "X25519"):
		return "ECDH"
	}
	return a
}
