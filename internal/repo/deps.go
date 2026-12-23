package repo

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

func isManifest(name string) bool {
	l := strings.ToLower(name)
	switch l {
	case "go.mod", "package.json", "pyproject.toml", "pipfile", "setup.py", "setup.cfg", "pom.xml",
		"build.gradle", "build.gradle.kts", "cargo.toml", ".nvmrc", ".node-version", ".tool-versions",
		"composer.json", "gemfile":
		return true
	}
	if strings.HasPrefix(l, "requirements") && strings.HasSuffix(l, ".txt") {
		return true
	}
	if strings.HasPrefix(l, "dockerfile") || strings.HasSuffix(l, ".dockerfile") || l == "containerfile" {
		return true
	}
	return false
}

type depCtx struct {
	root string
	out  []model.Finding
	ecos map[string]bool
	seen map[string]bool // per-scan dedup (was a racy package global)
}

func (c *depCtx) add(f model.Finding) {
	f.Category = "dependency"
	if f.Threat == "" {
		f.Threat = model.ThreatBlocker
	}
	f.Test = testPath.MatchString(f.File)
	c.out = append(c.out, f)
}

func (c *depCtx) good(file, title, detail string) {
	c.out = append(c.out, model.Finding{RuleID: "pq-library-present", Severity: model.Info, Category: "dependency",
		Threat: model.ThreatNone, Title: title, Detail: detail, File: file, Good: true, Fix: "Nothing to do. Nice."})
}

func scanManifests(root string, paths []string, maxBytes int64) ([]model.Finding, []string) {
	c := &depCtx{root: root, ecos: map[string]bool{}, seen: map[string]bool{}}
	for _, p := range paths {
		rel := relPath(root, p)
		if testPath.MatchString(rel) {
			continue
		}
		data, err := readFileLimited(p, maxBytes)
		if err != nil || data == nil {
			continue
		}
		name := strings.ToLower(filepath.Base(p))
		switch {
		case name == "go.mod":
			c.ecos["Go"] = true
			c.goMod(rel, string(data))
		case name == "package.json":
			c.ecos["Node.js"] = true
			c.packageJSON(rel, data)
		case name == ".nvmrc" || name == ".node-version":
			c.nodeVersion(rel, 1, strings.TrimSpace(string(data)))
		case name == ".tool-versions":
			c.toolVersions(rel, string(data))
		case strings.HasPrefix(name, "requirements"), name == "pyproject.toml", name == "pipfile", name == "setup.py", name == "setup.cfg":
			c.ecos["Python"] = true
			c.python(rel, string(data))
		case name == "pom.xml", strings.HasPrefix(name, "build.gradle"):
			c.ecos["Java/JVM"] = true
			c.jvm(rel, string(data))
		case name == "cargo.toml":
			c.ecos["Rust"] = true
			c.cargo(rel, string(data))
		case name == "composer.json":
			c.ecos["PHP"] = true
		case name == "gemfile":
			c.ecos["Ruby"] = true
		default:
			c.ecos["Docker"] = true
			c.dockerfile(rel, string(data))
		}
	}
	var ecos []string
	for e := range c.ecos {
		ecos = append(ecos, e)
	}
	sort.Strings(ecos)
	return c.out, ecos
}

// ---------- helpers ----------

var verRe = regexp.MustCompile(`(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

// parseVer extracts major.minor.patch from the first version-looking token.
func parseVer(s string) (int, int, int, bool) {
	m := verRe.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, 0, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	c, _ := strconv.Atoi(m[3])
	return a, b, c, true
}

func less(a1, b1, c1, a2, b2, c2 int) bool {
	if a1 != a2 {
		return a1 < a2
	}
	if b1 != b2 {
		return b1 < b2
	}
	return c1 < c2
}

func eachLine(s string, fn func(n int, line string)) {
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		fn(n, sc.Text())
	}
}

// ---------- Go ----------

var goDirective = regexp.MustCompile(`^\s*(go|toolchain)\s+(go)?(\d+\.\d+(\.\d+)?)`)

func (c *depCtx) goMod(rel, s string) {
	var goVer, toolVer string
	var goLine int
	eachLine(s, func(n int, line string) {
		if m := goDirective.FindStringSubmatch(line); m != nil {
			if m[1] == "go" && goVer == "" {
				goVer, goLine = m[3], n
			} else if m[1] == "toolchain" {
				toolVer = m[3]
			}
		}
		if strings.Contains(line, "github.com/cloudflare/circl") || strings.Contains(line, "github.com/open-quantum-safe/liboqs-go") {
			c.good(rel, "Post-quantum library present ("+strings.Fields(line)[0]+")", "")
		}
		if strings.Contains(line, "tlsmlkem=0") {
			c.add(model.Finding{RuleID: "dep-go-godebug-mlkem", Severity: model.High, Algorithm: "ECDH", File: rel, Line: n,
				Title: "go.mod godebug disables hybrid ML-KEM TLS", Evidence: strings.TrimSpace(line),
				Fix: "Remove the tlsmlkem=0 godebug setting.", FixKey: "config-tls-groups"})
		}
	})
	if goVer == "" {
		return
	}
	a, b, _, _ := parseVer(goVer)
	if !less(a, b, 0, 1, 24, 0) {
		c.good(rel, "go "+goVer+": X25519MLKEM768 on by default", "crypto/tls in Go 1.24+ negotiates hybrid ML-KEM unless CurvePreferences overrides it.")
		return
	}
	dir := filepath.Dir(filepath.Join(c.root, filepath.FromSlash(rel)))
	if hasMain, usesNet := goModuleInfo(dir); hasMain && usesNet {
		// The main module's go line sets default GODEBUGs, whatever toolchain builds it:
		// tlsmlkem changed in Go 1.24 with old value 0, so go < 1.24 keeps PQ off.
		detail := "This module builds binaries (package main) that use TLS/HTTP. Go picks default GODEBUG settings from the main module's go line, " +
			"and tlsmlkem defaults to 0 below go 1.24, so these binaries do not offer X25519MLKEM768 even when built with a newer toolchain."
		if toolVer != "" {
			detail += " The toolchain line (go" + toolVer + ") does not change that."
		}
		c.add(model.Finding{RuleID: "dep-go-version", Severity: model.High, Algorithm: "ECDH", Threat: model.ThreatHNDL,
			File: rel, Line: goLine, Evidence: "go " + goVer,
			Title:  "go " + goVer + " in go.mod keeps hybrid PQ TLS off in your binaries",
			Detail: detail,
			Fix:    "Raise the go directive to 1.24 or later (1.25+ recommended), or set `godebug tlsmlkem=1` in go.mod, and rebuild.",
			FixKey: "dep-go-version"})
		return
	}
	c.add(model.Finding{RuleID: "dep-go-version-lib", Severity: model.Low, Algorithm: "ECDH", Threat: model.ThreatBlocker,
		File: rel, Line: goLine, Evidence: "go " + goVer,
		Title:  "Library declares go " + goVer + " (language minimum only)",
		Detail: "For a library this is just the minimum Go version; the consuming binary's go.mod decides whether hybrid PQ TLS is on.",
		Fix:    "Optional: raise the go directive when you next drop old Go versions. Consumers need go 1.24+ in their own go.mod.",
		FixKey: "dep-go-version-lib"})
}

var (
	mainRe   = regexp.MustCompile(`(?m)^package main\b`)
	ignoreRe = regexp.MustCompile(`(?m)^//\s*(go:build|\+build)\s+ignore\b`)
	netRe    = regexp.MustCompile(`"(crypto/tls|net/http|google\.golang\.org/grpc|golang\.org/x/net/http2)"`)
)

// goModuleInfo reports whether the module rooted at dir builds a real binary
// (package main, not a //go:build ignore generator or an example) and whether
// its non-test code touches TLS/HTTP at all. Nested modules are skipped.
func goModuleInfo(dir string) (hasMain, usesNet bool) {
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p == dir {
				return nil
			}
			n := d.Name()
			if skipDirs[n] || strings.HasPrefix(n, ".") || testPath.MatchString(n+"/") {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil {
				return filepath.SkipDir // another module
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		head, err := io.ReadAll(io.LimitReader(f, 8192))
		f.Close()
		if err != nil {
			return nil
		}
		if ignoreRe.Match(head) {
			return nil
		}
		if mainRe.Match(head) {
			hasMain = true
		}
		if netRe.Match(head) {
			usesNet = true
		}
		if hasMain && usesNet {
			return filepath.SkipAll
		}
		return nil
	})
	return
}

// ---------- Node ----------

var classicalNPM = map[string]string{
	"node-rsa":   "RSA",
	"jsencrypt":  "RSA",
	"jsrsasign":  "RSA/ECDSA",
	"elliptic":   "ECDSA/ECDH",
	"node-forge": "RSA",
	"eccrypto":   "ECDH",
	"secp256k1":  "ECDSA",
	"tweetnacl":  "ECDH/EdDSA",
	"ursa":       "RSA",
}

var pqNPM = []string{"@noble/post-quantum", "mlkem", "crystals-kyber", "@openpgp/web-stream-tools", "liboqs-node", "pqc-kyber"}

func (c *depCtx) packageJSON(rel string, data []byte) {
	var pj struct {
		Engines         map[string]string `json:"engines"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
		Volta           map[string]string `json:"volta"`
	}
	if json.Unmarshal(data, &pj) != nil {
		return
	}
	lineFor := func(key string) int {
		idx := strings.Index(string(data), `"`+key+`"`)
		if idx < 0 {
			return 0
		}
		return strings.Count(string(data[:idx]), "\n") + 1
	}
	if v, ok := pj.Engines["node"]; ok {
		c.nodeVersion(rel, lineFor("node"), v)
	} else if v, ok := pj.Volta["node"]; ok {
		c.nodeVersion(rel, lineFor("node"), v)
	}
	for _, deps := range []map[string]string{pj.Dependencies, pj.DevDependencies} {
		for name, ver := range deps {
			if alg, bad := classicalNPM[name]; bad {
				c.add(model.Finding{RuleID: "dep-npm-classical", Severity: model.Low, Algorithm: alg, File: rel, Line: lineFor(name),
					Evidence: fmt.Sprintf("%q: %q", name, ver),
					Title:    "Classical-only crypto package: " + name,
					Detail:   name + " implements only quantum-vulnerable public-key algorithms and has no migration path.",
					Fix:      "Use node:crypto (Node 24.7+ adds ML-KEM via crypto.encapsulate and ML-DSA signing) or @noble/post-quantum.",
					FixKey:   "lib-classical-only"})
			}
			for _, pq := range pqNPM {
				if name == pq {
					c.good(rel, "Post-quantum package present ("+name+")", "")
				}
			}
		}
	}
}

func (c *depCtx) nodeVersion(rel string, line int, v string) {
	a, b, _, ok := parseVer(v)
	if !ok || a < 4 {
		return
	}
	if less(a, b, 0, 24, 5, 0) {
		c.add(model.Finding{RuleID: "dep-node-version", Severity: model.Medium, Algorithm: "ECDH", Threat: model.ThreatHNDL,
			File: rel, Line: line, Evidence: "node " + v,
			Title:  "Node.js " + v + " predates OpenSSL 3.5",
			Detail: "Node.js 24.5.0 is the first release distributed with OpenSSL 3.5 (hybrid X25519MLKEM768 in TLS); 24.7.0 adds ML-KEM and ML-DSA to node:crypto.",
			Fix:    "Move to Node.js 24 LTS (24.7+) or newer.",
			FixKey: "dep-node-version"})
	}
}

func (c *depCtx) toolVersions(rel, s string) {
	eachLine(s, func(n int, line string) {
		f := strings.Fields(line)
		if len(f) < 2 {
			return
		}
		switch f[0] {
		case "nodejs", "node":
			c.ecos["Node.js"] = true
			c.nodeVersion(rel, n, f[1])
		case "golang", "go":
			c.ecos["Go"] = true
			c.goMod(rel, "go "+f[1])
		}
	})
}

// ---------- Python ----------

var (
	pyReq      = regexp.MustCompile(`(?i)^\s*["']?([A-Za-z0-9_.\-\[\]]+)\s*(\[[^\]]*\])?\s*((?:==|>=|<=|~=|<|>|!=|===)\s*[0-9][^;,"'\s]*)?`)
	pyQuotedRe = regexp.MustCompile(`["']([^"']+)["']`)
	pyAssignRe = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)\s*=\s*["']?([\^~><=]*\s*[0-9][^"']*)`)
)

func (c *depCtx) python(rel, s string) {
	eachLine(s, func(n int, line string) {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "-") {
			return
		}
		// pyproject: dependencies = ["x>=1"], poetry: name = "^1.2"
		candidates := []string{t}
		if strings.Contains(t, `"`) || strings.Contains(t, `'`) {
			for _, q := range pyQuotedRe.FindAllStringSubmatch(t, -1) {
				candidates = append(candidates, q[1])
			}
		}
		if m := pyAssignRe.FindStringSubmatch(t); m != nil {
			candidates = append(candidates, m[1]+">="+strings.TrimLeft(m[2], "^~><= "))
		}
		for _, cand := range candidates {
			m := pyReq.FindStringSubmatch(cand)
			if m == nil {
				continue
			}
			name := strings.ToLower(strings.Split(m[1], "[")[0])
			spec := strings.TrimSpace(m[3])
			c.pyDep(rel, n, name, spec, t)
		}
	})
}

func (c *depCtx) pyDep(rel string, n int, name, spec, line string) {
	key := rel + ":" + strconv.Itoa(n) + ":" + name
	if c.seen[key] {
		return
	}
	switch name {
	case "pycrypto":
		c.seen[key] = true
		c.add(model.Finding{RuleID: "dep-py-pycrypto", Severity: model.High, Threat: model.ThreatNow,
			File: rel, Line: n, Evidence: line,
			Title:  "PyCrypto is abandoned (last release 2013)",
			Detail: "Unmaintained, has known unpatched vulnerabilities (e.g. CVE-2013-7459), and will never get post-quantum algorithms.",
			Fix:    "Replace with pyca/cryptography 48+ (ML-KEM/ML-DSA with OpenSSL 3.5) or PyCryptodome as a stop-gap.",
			FixKey: "dep-py-pycrypto"})
	case "cryptography":
		c.seen[key] = true
		if spec == "" {
			return
		}
		a, b, cc, ok := parseVer(spec)
		pinnedLow := strings.HasPrefix(spec, "==") || strings.HasPrefix(spec, "<") || strings.HasPrefix(spec, "~=")
		if ok && pinnedLow && less(a, b, cc, 48, 0, 0) {
			c.add(model.Finding{RuleID: "dep-py-cryptography", Severity: model.Medium, Algorithm: "ECDH",
				File: rel, Line: n, Evidence: line,
				Title:  "pyca/cryptography pinned below 48.0",
				Detail: "cryptography 48.0.0 (May 2026) added ML-KEM and ML-DSA when built against OpenSSL 3.5+.",
				Fix:    "Upgrade to cryptography>=48.",
				FixKey: "dep-py-cryptography"})
		} else if ok && !less(a, b, cc, 48, 0, 0) {
			c.good(rel, "pyca/cryptography "+strings.TrimLeft(spec, "=<>~! ")+" has ML-KEM / ML-DSA", "")
		}
	case "rsa", "ecdsa", "pycryptodome", "pycryptodomex", "python-jose", "pyelliptic", "ed25519":
		c.seen[key] = true
		c.add(model.Finding{RuleID: "dep-py-classical", Severity: model.Low, Algorithm: map[string]string{"rsa": "RSA", "ecdsa": "ECDSA"}[name],
			File: rel, Line: n, Evidence: line,
			Title:  "Classical-only crypto package: " + name,
			Detail: name + " offers no post-quantum algorithms.",
			Fix:    "Plan a move to pyca/cryptography 48+ or liboqs-python for PQ primitives.",
			FixKey: "lib-classical-only"})
	case "liboqs-python", "oqs", "pqcrypto", "kyber-py", "dilithium-py", "pyoqs":
		c.seen[key] = true
		c.good(rel, "Post-quantum package present ("+name+")", "")
	}
}

// ---------- JVM ----------

var (
	bcRe      = regexp.MustCompile(`(bcprov|bcpkix|bctls|bcpg)[-\w]*['":]+\s*(?:<\/artifactId>\s*<version>)?\s*['"]?(\d+\.\d+(\.\d+)?)`)
	bcXMLArt  = regexp.MustCompile(`<artifactId>\s*(bcprov|bcpkix|bctls)[-\w]*\s*</artifactId>`)
	xmlVer    = regexp.MustCompile(`<version>\s*(\d+\.\d+(?:\.\d+)?)\s*</version>`)
	javaVerRe = regexp.MustCompile(`(?i)(<maven\.compiler\.(release|source|target)>|<java\.version>|<release>|sourceCompatibility\s*=\s*(JavaVersion\.VERSION_)?['"]?|languageVersion\.set\(\s*JavaLanguageVersion\.of\(|jvmTarget\s*=\s*['"]?|JavaLanguageVersion\.of\()\s*(1\.)?(\d+)`)
)

func (c *depCtx) jvm(rel, s string) {
	lines := strings.Split(s, "\n")
	reportedJava := false
	for i, line := range lines {
		n := i + 1
		if m := bcRe.FindStringSubmatch(line); m != nil {
			c.bc(rel, n, m[2], strings.TrimSpace(line))
		} else if bcXMLArt.MatchString(line) {
			for j := i + 1; j < len(lines) && j < i+4; j++ {
				if vm := xmlVer.FindStringSubmatch(lines[j]); vm != nil {
					c.bc(rel, j+1, vm[1], strings.TrimSpace(line)+" "+strings.TrimSpace(lines[j]))
					break
				}
			}
		}
		if m := javaVerRe.FindStringSubmatch(line); m != nil && !reportedJava {
			v, _ := strconv.Atoi(m[len(m)-1])
			if v > 0 && v < 24 {
				reportedJava = true
				c.add(model.Finding{RuleID: "dep-java-version", Severity: model.Low, Algorithm: "ECDH",
					File: rel, Line: n, Evidence: strings.TrimSpace(line),
					Title:  fmt.Sprintf("Java %d target: no built-in ML-KEM / ML-DSA", v),
					Detail: "JDK 24 added ML-KEM (JEP 496) and ML-DSA (JEP 497) to the standard providers.",
					Fix:    "Plan a move to the next LTS with PQ support (JDK 25), or use Bouncy Castle 1.79+ meanwhile.",
					FixKey: "dep-java-version"})
			}
		}
	}
}

func (c *depCtx) bc(rel string, n int, ver, line string) {
	a, b, cc, ok := parseVer(ver)
	if !ok {
		return
	}
	if less(a, b, cc, 1, 79, 0) {
		c.add(model.Finding{RuleID: "dep-bouncycastle", Severity: model.Medium, Algorithm: "ECDH",
			File: rel, Line: n, Evidence: line,
			Title:  "Bouncy Castle " + ver + " predates final ML-KEM / ML-DSA",
			Detail: "Bouncy Castle 1.79+ implements the final FIPS 203/204/205 algorithms (ML-KEM, ML-DSA, SLH-DSA).",
			Fix:    "Upgrade Bouncy Castle to the latest 1.8x release.",
			FixKey: "dep-bouncycastle"})
	} else {
		c.good(rel, "Bouncy Castle "+ver+" includes ML-KEM / ML-DSA", "")
	}
}

// ---------- Rust ----------

func (c *depCtx) cargo(rel, s string) {
	eachLine(s, func(n int, line string) {
		t := strings.TrimSpace(line)
		name := strings.TrimSpace(strings.SplitN(t, "=", 2)[0])
		switch name {
		case "rsa":
			c.add(model.Finding{RuleID: "dep-rust-rsa", Severity: model.Medium, Algorithm: "RSA", Threat: model.ThreatNow,
				File: rel, Line: n, Evidence: t,
				Title:  "rsa crate: quantum-vulnerable and has an unfixed timing side channel",
				Detail: "RUSTSEC-2023-0071 (Marvin attack) has no fixed release.",
				Fix:    "Avoid RSA decryption in network-facing code; move to ML-KEM (ml-kem or aws-lc-rs crates).",
				FixKey: "dep-rust-rsa"})
		case "rustls":
			if strings.Contains(t, "ring") && !strings.Contains(t, "aws") {
				c.add(model.Finding{RuleID: "dep-rustls-ring", Severity: model.Medium, Algorithm: "ECDH",
					File: rel, Line: n, Evidence: t,
					Title:  "rustls built with the ring provider only",
					Detail: "rustls offers X25519MLKEM768 with the aws-lc-rs provider; the ring provider has no ML-KEM.",
					Fix:    "Enable the default aws-lc-rs provider (or add rustls-post-quantum).",
					FixKey: "dep-rustls-ring"})
			}
		case "ml-kem", "pqcrypto", "oqs", "rustls-post-quantum", "ml-dsa", "pqcrypto-mlkem", "libcrux-ml-kem":
			c.good(rel, "Post-quantum crate present ("+name+")", "")
		}
	})
}

// ---------- Docker ----------

var fromRe = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?([^\s:@]+)(?::([^\s@]+))?`)

func (c *depCtx) dockerfile(rel, s string) {
	eachLine(s, func(n int, line string) {
		m := fromRe.FindStringSubmatch(line)
		if m == nil {
			return
		}
		img := strings.ToLower(m[1])
		img = strings.TrimPrefix(img, "docker.io/")
		img = strings.TrimPrefix(img, "library/")
		tag := strings.ToLower(m[2])
		ev := strings.TrimSpace(line)
		base := img[strings.LastIndex(img, "/")+1:]

		switch base {
		case "golang":
			if a, b, _, ok := parseVer(tag); ok && less(a, b, 0, 1, 24, 0) {
				c.add(model.Finding{RuleID: "dep-docker-go", Severity: model.High, Algorithm: "ECDH", Threat: model.ThreatHNDL,
					File: rel, Line: n, Evidence: ev,
					Title: "Builds with Go " + tag + " (no default hybrid PQ TLS)", Detail: "Go 1.24+ enables X25519MLKEM768 by default.",
					Fix: "Use golang:1.25 or newer as the build image.", FixKey: "dep-go-version"})
			}
		case "node":
			if a, b, _, ok := parseVer(tag); ok && a >= 4 && less(a, b, 0, 24, 5, 0) {
				c.nodeVersion(rel, n, tag)
			}
		case "debian", "python", "ruby", "php", "openjdk", "eclipse-temurin", "nginx", "httpd", "haproxy":
			for _, old := range []string{"buster", "bullseye", "bookworm"} {
				if strings.Contains(tag, old) {
					ossl := map[string]string{"buster": "1.1.1", "bullseye": "1.1.1", "bookworm": "3.0"}[old]
					c.oldOS(rel, n, ev, "Debian "+old, ossl, "debian:trixie (OpenSSL 3.5)")
				}
			}
		case "ubuntu":
			if a, b, _, ok := parseVer(tag); ok && less(a, b, 0, 25, 10, 0) {
				c.oldOS(rel, n, ev, "Ubuntu "+tag, "3.0 or older", "ubuntu:26.04")
			}
			for _, old := range []string{"focal", "jammy", "noble"} {
				if strings.Contains(tag, old) {
					c.oldOS(rel, n, ev, "Ubuntu "+old, "3.0 or older", "ubuntu:26.04")
				}
			}
		case "alpine":
			if a, b, _, ok := parseVer(tag); ok && a == 3 && b < 22 {
				c.oldOS(rel, n, ev, "Alpine "+tag, "3.3 or older", "alpine:3.22+ (OpenSSL 3.5)")
			}
		case "centos", "ubi", "ubi8", "ubi7", "ubi-minimal", "rockylinux", "almalinux":
			if strings.HasPrefix(tag, "7") || strings.HasPrefix(tag, "8") || base == "ubi8" || base == "ubi7" {
				c.oldOS(rel, n, ev, base+" "+tag, "1.1.1", "a RHEL 10-family image")
			}
		}
	})
}

func (c *depCtx) oldOS(rel string, n int, ev, osName, ossl, better string) {
	c.add(model.Finding{RuleID: "dep-docker-openssl", Severity: model.Medium, Algorithm: "ECDH", Threat: model.ThreatHNDL,
		File: rel, Line: n, Evidence: ev,
		Title:  osName + " base image ships OpenSSL " + ossl,
		Detail: "Anything linking the system OpenSSL (nginx, curl, Python ssl, Ruby, PHP) cannot do hybrid ML-KEM TLS before OpenSSL 3.5.",
		Fix:    "Rebase on " + better + ".",
		FixKey: "dep-docker-openssl"})
}
