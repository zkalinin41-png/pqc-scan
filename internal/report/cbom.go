package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

// CycloneDX 1.6 CBOM (cryptography bill of materials), the format migration
// programs and tools like IBM's cbomkit import.

type cdxOccurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

type cdxAlgProps struct {
	Primitive                string   `json:"primitive,omitempty"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	ExecutionEnvironment     string   `json:"executionEnvironment,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	NistQuantumSecurityLevel int      `json:"nistQuantumSecurityLevel"`
}

type cdxCipherSuite struct {
	Name string `json:"name"`
}

type cdxProtocolProps struct {
	Type         string           `json:"type"`
	Version      string           `json:"version,omitempty"`
	CipherSuites []cdxCipherSuite `json:"cipherSuites,omitempty"`
}

type cdxCryptoProps struct {
	AssetType           string            `json:"assetType"`
	AlgorithmProperties *cdxAlgProps      `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *cdxProtocolProps `json:"protocolProperties,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	Type         string          `json:"type"`
	BOMRef       string          `json:"bom-ref"`
	Name         string          `json:"name"`
	CryptoProps  cdxCryptoProps  `json:"cryptoProperties"`
	Evidence     *cdxEvidence    `json:"evidence,omitempty"`
	Properties   []cdxProperty   `json:"properties,omitempty"`
	occurrences  []cdxOccurrence // collected before sorting
	functionsSet map[string]bool
}

type cdxEvidence struct {
	Occurrences []cdxOccurrence `json:"occurrences"`
}

// algorithm metadata for CBOM output: primitive and NIST PQ security level
// (0 = broken by a cryptographically relevant quantum computer).
var cbomAlgs = map[string]struct {
	primitive string
	level     int
}{
	"RSA":                                {"pke", 0},
	"ECDSA":                              {"signature", 0},
	"EdDSA":                              {"signature", 0},
	"DSA":                                {"signature", 0},
	"ECDH":                               {"key-agree", 0},
	"DH":                                 {"key-agree", 0},
	"X25519MLKEM768":                     {"kem", 3},
	"mlkem768x25519-sha256":              {"kem", 3},
	"mlkem768nistp256-sha256":            {"kem", 3},
	"mlkem1024nistp384-sha384":           {"kem", 5},
	"sntrup761x25519-sha512":             {"kem", 3},
	"sntrup761x25519-sha512@openssh.com": {"kem", 3},
	"sntrup761-sha512":                   {"kem", 3},
}

func cbomFunction(f model.Finding, alg string) string {
	switch {
	case f.Category == "certificate":
		return "sign"
	case strings.Contains(f.RuleID, "keygen") || strings.HasSuffix(f.Title, "key generation"):
		return "keygen"
	case f.Threat == model.ThreatForgery:
		return "sign"
	case alg == "ECDH" || alg == "DH":
		return "keyderive"
	case alg == "RSA" && f.Threat == model.ThreatHNDL:
		return "encrypt"
	}
	return ""
}

// CBOM writes a CycloneDX 1.6 JSON document.
func CBOM(w io.Writer, r *model.Report) error {
	comps := map[string]*cdxComponent{}
	add := func(name string, props cdxCryptoProps) *cdxComponent {
		ref := "crypto/" + strings.ToLower(props.AssetType) + "/" + strings.ToLower(strings.ReplaceAll(name, " ", "-"))
		c, ok := comps[ref]
		if !ok {
			c = &cdxComponent{Type: "cryptographic-asset", BOMRef: ref, Name: name, CryptoProps: props, functionsSet: map[string]bool{}}
			comps[ref] = c
		}
		return c
	}

	for _, t := range r.Targets {
		for _, f := range t.Findings {
			if f.Good || f.Algorithm == "" {
				continue
			}
			for _, alg := range strings.Split(f.Algorithm, "/") {
				meta, ok := cbomAlgs[alg]
				if !ok {
					continue
				}
				c := add(alg, cdxCryptoProps{AssetType: "algorithm", AlgorithmProperties: &cdxAlgProps{
					Primitive: meta.primitive, ExecutionEnvironment: "software-plain-ram", NistQuantumSecurityLevel: meta.level,
				}})
				if fn := cbomFunction(f, alg); fn != "" {
					c.functionsSet[fn] = true
				}
				loc := f.File
				if t.Kind == "repo" && t.Name != "" && t.Name != "." {
					loc = strings.TrimSuffix(t.Name, "/") + "/" + f.File
				}
				if len(c.occurrences) < 500 {
					c.occurrences = append(c.occurrences, cdxOccurrence{Location: loc, Line: f.Line})
				}
			}
		}
		// TLS endpoints become protocol assets plus the negotiated group.
		if t.TLS != nil && t.TLS.Reachable {
			p := add("TLS "+t.Name, cdxCryptoProps{AssetType: "protocol", ProtocolProperties: &cdxProtocolProps{
				Type: "tls", Version: strings.TrimPrefix(t.TLS.TLSVersion, "TLS "),
				CipherSuites: []cdxCipherSuite{{Name: t.TLS.CipherSuite}},
			}})
			p.Properties = append(p.Properties,
				cdxProperty{"pqc-scan:negotiated_group", t.TLS.NegotiatedGroup},
				cdxProperty{"pqc-scan:hybrid_pq", map[bool]string{true: "true", false: "false"}[t.TLS.HybridPQ]})
			grp := strings.Fields(t.TLS.NegotiatedGroup)
			if len(grp) > 0 {
				name := grp[0]
				meta, ok := cbomAlgs[name]
				if !ok {
					meta.primitive, meta.level = "key-agree", 0
					if strings.Contains(name, "MLKEM") {
						meta.primitive, meta.level = "kem", 3
					}
				}
				g := add(name, cdxCryptoProps{AssetType: "algorithm", AlgorithmProperties: &cdxAlgProps{
					Primitive: meta.primitive, ExecutionEnvironment: "software-plain-ram", NistQuantumSecurityLevel: meta.level,
				}})
				g.functionsSet["keyderive"] = true
				g.occurrences = append(g.occurrences, cdxOccurrence{Location: t.Name})
			}
		}
		// SSH endpoints become protocol assets plus any advertised PQ KEX algorithms.
		if t.SSH != nil && t.SSH.Reachable {
			p := add("SSH "+t.Name, cdxCryptoProps{AssetType: "protocol", ProtocolProperties: &cdxProtocolProps{
				Type: "ssh", Version: "2.0",
			}})
			if t.SSH.Banner != "" {
				p.Properties = append(p.Properties, cdxProperty{"pqc-scan:banner", t.SSH.Banner})
			}
			p.Properties = append(p.Properties,
				cdxProperty{"pqc-scan:hybrid_pq", map[bool]string{true: "true", false: "false"}[t.SSH.HybridPQ]})
			if len(t.SSH.PQKex) > 0 {
				p.Properties = append(p.Properties, cdxProperty{"pqc-scan:pq_kex", strings.Join(t.SSH.PQKex, ",")})
			}
			for _, name := range t.SSH.PQKex {
				meta, ok := cbomAlgs[name]
				if !ok {
					meta = struct {
						primitive string
						level     int
					}{"kem", 3}
				}
				g := add(name, cdxCryptoProps{AssetType: "algorithm", AlgorithmProperties: &cdxAlgProps{
					Primitive: meta.primitive, ExecutionEnvironment: "software-plain-ram", NistQuantumSecurityLevel: meta.level,
				}})
				g.functionsSet["keyderive"] = true
				g.occurrences = append(g.occurrences, cdxOccurrence{Location: t.Name})
			}
		}
	}

	var list []cdxComponent
	for _, c := range comps {
		for fn := range c.functionsSet {
			if c.CryptoProps.AlgorithmProperties != nil {
				c.CryptoProps.AlgorithmProperties.CryptoFunctions = append(c.CryptoProps.AlgorithmProperties.CryptoFunctions, fn)
			}
		}
		if c.CryptoProps.AlgorithmProperties != nil {
			sort.Strings(c.CryptoProps.AlgorithmProperties.CryptoFunctions)
		}
		if len(c.occurrences) > 0 {
			c.Evidence = &cdxEvidence{Occurrences: c.occurrences}
		}
		list = append(list, *c)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].BOMRef < list[j].BOMRef })
	if list == nil {
		list = []cdxComponent{}
	}

	h := sha256.Sum256([]byte(r.Generated + r.Version))
	id := hex.EncodeToString(h[:16])
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + id[0:8] + "-" + id[8:12] + "-4" + id[13:16] + "-a" + id[17:20] + "-" + id[20:32],
		"version":      1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools": map[string]any{"components": []map[string]string{{
				"type": "application", "name": "pqc-scan", "version": r.Version,
			}}},
		},
		"components": list,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}
