package sshprobe

import (
	"fmt"
	"slices"
	"strings"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

const enableSSHPQFix = "Upgrade to OpenSSH 9.9+ (10.0+ enables mlkem768x25519-sha256 by default) and ensure KexAlgorithms in sshd_config does not override PQ defaults, " +
	"or explicitly list `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256`."

// Analyze turns an SSH probe result into checks and findings.
func Analyze(r *model.SSHResult) ([]model.Check, []model.Finding) {
	var checks []model.Check
	var fs []model.Finding
	loc := "ssh://" + r.Host + ":" + r.Port

	if !r.Reachable {
		checks = append(checks, model.Check{Name: "Connection", Status: "fail", Value: r.Error})
		return checks, fs
	}

	// Headline check: post-quantum / hybrid PQ key exchange advertised.
	if r.HybridPQ && len(r.PQKex) > 0 {
		note := "advertised in SSH_MSG_KEXINIT"
		if len(r.PQKex) > 1 {
			note = fmt.Sprintf("+%d more PQ KEX advertised", len(r.PQKex)-1)
		}
		checks = append(checks, model.Check{
			Name:   "Hybrid PQ key exchange",
			Status: "pass",
			Value:  r.PQKex[0],
			Note:   note,
		})
	} else {
		classical := firstClassicalKex(r.KexAlgorithms)
		note := "classical KEX only (quantum-vulnerable)"
		if classical != "" {
			note = "e.g. " + classical + " (classical, quantum-vulnerable)"
		}
		checks = append(checks, model.Check{
			Name:   "Hybrid PQ key exchange",
			Status: "fail",
			Value:  "not supported",
			Note:   note,
		})
		fs = append(fs, model.Finding{
			RuleID:    "ssh-no-hybrid-pq",
			Severity:  model.High,
			Category:  "ssh",
			Algorithm: "ECDH",
			Threat:    model.ThreatHNDL,
			File:      loc,
			Title:     "No post-quantum SSH key exchange advertised",
			Detail:    "SSH_MSG_KEXINIT advertises only classical key exchange algorithms. Recorded SSH sessions can be decrypted once a cryptographically relevant quantum computer exists (harvest now, decrypt later).",
			Fix:       enableSSHPQFix,
			FixKey:    "config-ssh-kex",
		})
	}

	if r.Banner != "" {
		checks = append(checks, model.Check{Name: "SSH banner", Status: "info", Value: r.Banner})
	}

	// Per-algorithm support table.
	for _, name := range PQKexOrder {
		st, val, note := "info", "no", ""
		if r.KexSupport[name] {
			st, val = "pass", "yes"
			if name == "sntrup761x25519-sha512" && !slices.Contains(r.KexAlgorithms, name) && slices.Contains(r.KexAlgorithms, "sntrup761x25519-sha512@openssh.com") {
				note = "@openssh.com variant"
			}
		} else if name == "mlkem768x25519-sha256" && !r.HybridPQ {
			st = "fail"
		}
		checks = append(checks, model.Check{Name: "  " + name, Status: st, Value: val, Note: note})
	}

	// Weak SHA-1 DH key exchange.
	if len(r.WeakKex) > 0 {
		checks = append(checks, model.Check{
			Name:   "Legacy KEX",
			Status: "warn",
			Value:  strings.Join(r.WeakKex, ", "),
		})
		fs = append(fs, model.Finding{
			RuleID:    "ssh-weak-kex",
			Severity:  model.Medium,
			Category:  "ssh",
			Algorithm: "DH",
			Threat:    model.ThreatNow,
			File:      loc,
			Title:     "Weak SHA-1 SSH key exchange enabled (" + strings.Join(r.WeakKex, ", ") + ")",
			Detail:    "SHA-1 Diffie-Hellman key exchange is cryptographically weak today and removed from current OpenSSH releases.",
			Fix:       "Remove SHA-1 KEX algorithms (diffie-hellman-group1-sha1, diffie-hellman-group14-sha1, diffie-hellman-group-exchange-sha1) from sshd_config KexAlgorithms.",
			FixKey:    "ssh-weak-kex",
		})
	} else {
		checks = append(checks, model.Check{Name: "Legacy KEX", Status: "pass", Value: "SHA-1 DH disabled"})
	}

	// Host key algorithms.
	if len(r.HostKeyAlgorithms) > 0 {
		hasDSS := slices.Contains(r.HostKeyAlgorithms, "ssh-dss")
		hasPQHostKey := false
		for _, hk := range r.HostKeyAlgorithms {
			if isPQHostKey(hk) {
				hasPQHostKey = true
				break
			}
		}
		if hasDSS {
			checks = append(checks, model.Check{
				Name:   "SSH DSA host key",
				Status: "fail",
				Value:  "ssh-dss advertised",
				Note:   "withdrawn by FIPS 186-5 and removed from OpenSSH 10",
			})
			fs = append(fs, model.Finding{
				RuleID:    "ssh-hostkey-dss",
				Severity:  model.Medium,
				Category:  "ssh",
				Algorithm: "DSA",
				Threat:    model.ThreatNow,
				File:      loc,
				Title:     "SSH server advertises deprecated ssh-dss host key",
				Detail:    "DSA is withdrawn (FIPS 186-5) and removed from OpenSSH 10.",
				Fix:       "Remove ssh-dss from HostKeyAlgorithms and delete DSA host keys.",
				FixKey:    "code-dsa",
			})
		}

		hkStatus, hkNote := "info", "quantum-vulnerable signatures; no standardized PQ SSH host keys yet"
		if hasPQHostKey {
			hkStatus, hkNote = "pass", "post-quantum host key algorithm advertised"
		}
		checks = append(checks, model.Check{
			Name:   "Host key algorithms",
			Status: hkStatus,
			Value:  summarizeHostKeys(r.HostKeyAlgorithms),
			Note:   hkNote,
		})
		if !hasPQHostKey {
			fs = append(fs, model.Finding{
				RuleID:    "ssh-classical-hostkey",
				Severity:  model.Low,
				Category:  "ssh",
				Algorithm: hostKeyFamily(r.HostKeyAlgorithms),
				Threat:    model.ThreatForgery,
				File:      loc,
				Title:     "SSH host keys use quantum-vulnerable signatures (" + summarizeHostKeys(r.HostKeyAlgorithms) + ")",
				Detail:    "Expected today: standardized ML-DSA SSH host key algorithms are not yet widely deployed. Host key forgery requires a quantum computer at attack time, so key exchange is the priority.",
				Fix:       "No urgent action today. Prefer ssh-ed25519 host keys now and plan migration once OpenSSH and IETF finalize PQ host key algorithms.",
				FixKey:    "ssh-host-keys",
			})
		}
	}

	return checks, fs
}

func firstClassicalKex(algos []string) string {
	for _, a := range algos {
		if !IsPQKex(a) && !isPseudoKex(a) {
			return a
		}
	}
	return ""
}

func summarizeHostKeys(algos []string) string {
	seen := map[string]bool{}
	var labels []string
	add := func(label string) {
		if !seen[label] {
			seen[label] = true
			labels = append(labels, label)
		}
	}
	for _, a := range algos {
		low := strings.ToLower(a)
		switch {
		case strings.Contains(low, "ed25519"):
			add("Ed25519")
		case strings.Contains(low, "ecdsa"):
			add("ECDSA")
		case strings.Contains(low, "rsa"):
			add("RSA")
		case strings.Contains(low, "dss"):
			add("DSA")
		default:
			add(a)
		}
	}
	return strings.Join(labels, ", ")
}

func hostKeyFamily(algos []string) string {
	seen := map[string]bool{}
	var fams []string
	add := func(f string) {
		if !seen[f] {
			seen[f] = true
			fams = append(fams, f)
		}
	}
	for _, a := range algos {
		low := strings.ToLower(a)
		switch {
		case strings.Contains(low, "ed25519"):
			add("EdDSA")
		case strings.Contains(low, "ecdsa"):
			add("ECDSA")
		case strings.Contains(low, "rsa"):
			add("RSA")
		case strings.Contains(low, "dss"):
			add("DSA")
		}
	}
	if len(fams) == 0 {
		return "RSA/ECDSA"
	}
	return strings.Join(fams, "/")
}
