// Package model holds the data types shared by every scanner and reporter.
package model

import (
	"fmt"
	"sort"
)

// Severity ranks how urgently a finding should be fixed.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Critical:
		return "critical"
	case High:
		return "high"
	case Medium:
		return "medium"
	case Low:
		return "low"
	default:
		return "info"
	}
}

// ParseSeverity converts a name to a Severity. Unknown names map to Info.
func ParseSeverity(s string) (Severity, bool) {
	switch s {
	case "critical":
		return Critical, true
	case "high":
		return High, true
	case "medium":
		return Medium, true
	case "low":
		return Low, true
	case "info":
		return Info, true
	}
	return Info, false
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText lets reports be read back (e.g. as a --baseline).
func (s *Severity) UnmarshalText(b []byte) error {
	v, ok := ParseSeverity(string(b))
	if !ok {
		return fmt.Errorf("unknown severity %q", b)
	}
	*s = v
	return nil
}

// Threat says which quantum attack a finding is exposed to.
type Threat string

const (
	// ThreatHNDL is "harvest now, decrypt later": recorded traffic or
	// ciphertext can be decrypted once a cryptographically relevant quantum
	// computer exists. This is the most urgent class.
	ThreatHNDL Threat = "harvest-now-decrypt-later"
	// ThreatForgery affects signatures and certificates: a future quantum
	// computer could forge them, but past data is not exposed.
	ThreatForgery Threat = "future-forgery"
	// ThreatNow covers problems that are exploitable today, quantum or not.
	ThreatNow Threat = "exploitable-today"
	// ThreatBlocker is something that prevents a PQ upgrade (old runtime,
	// library without PQ support, config that pins classical groups).
	ThreatBlocker Threat = "migration-blocker"
	ThreatNone    Threat = "none"
)

// Finding is one thing pqc-scan wants you to know about.
type Finding struct {
	RuleID    string   `json:"rule_id"`
	Severity  Severity `json:"severity"`
	Category  string   `json:"category"` // tls, ssh, code, config, dependency, key-material, certificate
	Algorithm string   `json:"algorithm,omitempty"`
	Threat    Threat   `json:"threat"`
	Title     string   `json:"title"`
	Detail    string   `json:"detail,omitempty"`
	File      string   `json:"file,omitempty"`
	Line      int      `json:"line,omitempty"`
	Evidence  string   `json:"evidence,omitempty"`
	Fix       string   `json:"fix"`
	FixKey    string   `json:"-"` // findings with the same FixKey collapse into one plan step
	Test      bool     `json:"in_test_code,omitempty"`
	Good      bool     `json:"positive,omitempty"` // a good sign (PQ library present, etc.)
	Baseline  bool     `json:"in_baseline,omitempty"`
}

// Check is a pass/fail line shown in the domain report.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass, warn, fail, info
	Value  string `json:"value"`
	Note   string `json:"note,omitempty"`
}

// CertInfo summarises one certificate.
type CertInfo struct {
	Subject      string `json:"subject"`
	Issuer       string `json:"issuer"`
	KeyType      string `json:"key_type"`
	KeyBits      int    `json:"key_bits,omitempty"`
	SignatureAlg string `json:"signature_algorithm"`
	NotAfter     string `json:"not_after"`
	DaysLeft     int    `json:"days_left"`
}

// TLSResult is what the domain probe learned.
type TLSResult struct {
	Host            string          `json:"host"`
	Port            string          `json:"port"`
	Address         string          `json:"address,omitempty"`
	Reachable       bool            `json:"reachable"`
	Error           string          `json:"error,omitempty"`
	ErrorKind       string          `json:"error_kind,omitempty"` // dns, dns-timeout, timeout, refused, tls, ipv6, network, port
	TLSVersion      string          `json:"tls_version,omitempty"`
	CipherSuite     string          `json:"cipher_suite,omitempty"`
	NegotiatedGroup string          `json:"negotiated_group,omitempty"`
	HybridPQ        bool            `json:"hybrid_pq_negotiated"`
	GroupSupport    map[string]bool `json:"group_support,omitempty"`
	LegacyTLS       []string        `json:"legacy_versions_enabled,omitempty"`
	ALPN            string          `json:"alpn,omitempty"`
	Chain           []CertInfo      `json:"certificate_chain,omitempty"`
	P256CAs         []string        `json:"p256_ca_subjects,omitempty"` // CA certs (not the leaf) with an ECDSA P-256 key
	HandshakeMillis int64           `json:"handshake_ms,omitempty"`
}

// SSHResult is what the SSH probe learned from the banner and SSH_MSG_KEXINIT.
type SSHResult struct {
	Host              string          `json:"host"`
	Port              string          `json:"port"`
	Address           string          `json:"address,omitempty"`
	Reachable         bool            `json:"reachable"`
	Error             string          `json:"error,omitempty"`
	ErrorKind         string          `json:"error_kind,omitempty"` // dns, dns-timeout, timeout, refused, ssh, ipv6, network, port
	Banner            string          `json:"banner,omitempty"`
	HybridPQ          bool            `json:"hybrid_pq_supported"`
	PQKex             []string        `json:"pq_kex_algorithms,omitempty"`
	KexAlgorithms     []string        `json:"kex_algorithms,omitempty"`
	KexSupport        map[string]bool `json:"kex_support,omitempty"`
	WeakKex           []string        `json:"weak_kex_algorithms,omitempty"`
	HostKeyAlgorithms []string        `json:"host_key_algorithms,omitempty"`
	HandshakeMillis   int64           `json:"handshake_ms,omitempty"`
}

// Target is one scanned thing: a domain (TLS), an SSH endpoint, or a directory.
type Target struct {
	Kind      string     `json:"kind"` // domain | ssh | repo
	Name      string     `json:"name"`
	ErrorKind string     `json:"error_kind,omitempty"` // why a target could not be scanned
	Score     int        `json:"score"`
	Grade     string     `json:"grade"`
	Verdict   string     `json:"verdict"`
	Checks    []Check    `json:"checks,omitempty"`
	TLS       *TLSResult `json:"tls,omitempty"`
	SSH       *SSHResult `json:"ssh,omitempty"`
	Stats     *RepoStats `json:"repo_stats,omitempty"`
	Findings  []Finding  `json:"findings"`
}

// RepoStats summarises a repository scan.
type RepoStats struct {
	FilesScanned int            `json:"files_scanned"`
	FilesSkipped int            `json:"files_skipped"`
	ByAlgorithm  map[string]int `json:"by_algorithm"`
	ByCategory   map[string]int `json:"by_category"`
	Ecosystems   []string       `json:"ecosystems,omitempty"`
}

// PlanStep is one line of the "fix this first" plan.
type PlanStep struct {
	Rank     int      `json:"rank"`
	Severity Severity `json:"severity"`
	Threat   Threat   `json:"threat"`
	Title    string   `json:"title"`
	Why      string   `json:"why"`
	Action   string   `json:"action"`
	Effort   string   `json:"effort"`
	Count    int      `json:"occurrences"`
	Where    []string `json:"where,omitempty"`
}

// Report is the whole run.
type Report struct {
	Tool      string     `json:"tool"`
	Version   string     `json:"version"`
	Generated string     `json:"generated_at"`
	Targets   []Target   `json:"targets"`
	Plan      []PlanStep `json:"fix_plan"`
	Summary   Summary    `json:"summary"`
}

// Summary counts findings across targets.
type Summary struct {
	Score      int            `json:"score"`
	Grade      string         `json:"grade"`
	BySeverity map[string]int `json:"by_severity"`
	Total      int            `json:"total_findings"`
	InTests    int            `json:"findings_in_tests"`
}

// SortFindings orders findings most severe first, then by location.
func SortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Severity != f[j].Severity {
			return f[i].Severity > f[j].Severity
		}
		if f[i].Test != f[j].Test {
			return !f[i].Test
		}
		if f[i].File != f[j].File {
			return f[i].File < f[j].File
		}
		return f[i].Line < f[j].Line
	})
}

// Score turns findings into a 0-100 readiness score. Each severity costs a
// fixed amount the first time and less for repeats, so one bad thing hurts a
// lot but a thousand copies of a low-severity thing do not floor the score.
func Score(findings []Finding) int {
	first := map[Severity]int{Critical: 40, High: 22, Medium: 9, Low: 3, Info: 0}
	repeat := map[Severity]int{Critical: 10, High: 5, Medium: 2, Low: 0, Info: 0}
	capPer := map[Severity]int{Critical: 70, High: 55, Medium: 30, Low: 10, Info: 0}
	seen := map[Severity]int{}
	cost := map[Severity]int{}
	testCost := 0
	ceiling := 100
	for _, f := range findings {
		if f.Good {
			continue
		}
		sev := f.Severity
		switch {
		case sev == Critical && !f.Test:
			ceiling = min(ceiling, 39) // exploitable today: never better than F
		case f.RuleID == "key-private-committed":
			ceiling = min(ceiling, 89) // even a fixture key rules out "ready"
		}
		if f.Test {
			// Test fixtures matter, but they should never sink a project:
			// together they cost at most 10 points.
			testCost += first[sev] / 4
			continue
		}
		if seen[sev] == 0 {
			cost[sev] += first[sev]
		} else {
			cost[sev] += repeat[sev]
		}
		seen[sev]++
	}
	if testCost > 10 {
		testCost = 10
	}
	total := testCost
	for s, c := range cost {
		if c > capPer[s] {
			c = capPer[s]
		}
		total += c
	}
	score := min(100-total, ceiling)
	if score < 0 {
		score = 0
	}
	return score
}

// Grade maps a score to a letter.
func Grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

// Verdict is a one-word label for a score.
func Verdict(score int) string {
	switch {
	case score >= 90:
		return "QUANTUM-READY"
	case score >= 60:
		return "PARTIAL"
	default:
		return "NOT READY"
	}
}
