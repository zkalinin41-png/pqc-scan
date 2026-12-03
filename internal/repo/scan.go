// Package repo scans a source tree for quantum-vulnerable cryptography in
// code, configs, key material and dependency manifests.
package repo

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
)

// Options control a repo scan.
type Options struct {
	MaxFileBytes int64
	IncludeTests bool // when false, test findings are kept but marked and down-weighted
	ExcludeGlobs []string
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "env": true,
	"__pycache__": true, "dist": true, "build": true, "target": true, ".next": true, ".nuxt": true,
	".tox": true, ".mypy_cache": true, ".pytest_cache": true, ".gradle": true, ".idea": true,
	"bower_components": true, ".terraform": true, "site-packages": true, ".cache": true, "coverage": true,
	"third_party": true, "Pods": true, ".svn": true, ".hg": true,
}

var testPath = regexp.MustCompile(`(?i)(^|/)(tests?|testdata|testing|spec|specs|__tests__|fixtures?|examples?|samples?|mocks?|benchmarks?)(/|$)|_test\.go$|\.test\.[jt]sx?$|\.spec\.[jt]sx?$|(^|/)test_[^/]+\.py$|_test\.py$|Test\.java$|Tests?\.cs$`)

// langOf maps a path to the short language key used by rules.
func langOf(path string) string {
	base := strings.ToLower(filepath.Base(path))
	switch base {
	case "sshd_config", "ssh_config":
		return "sshconf"
	case "caddyfile":
		return "caddy"
	case "openssl.cnf", "openssl.conf":
		return "cnf"
	case "haproxy.cfg":
		return "cfg"
	}
	if strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config") {
		return "sshconf"
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go":
		return "go"
	case ".py", ".pyi":
		return "py"
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts":
		return "js"
	case ".java", ".scala", ".groovy":
		return "java"
	case ".kt", ".kts":
		return "kt"
	case ".cs":
		return "cs"
	case ".rs":
		return "rs"
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm":
		return "c"
	case ".rb":
		return "rb"
	case ".php":
		return "php"
	case ".swift":
		return "swift"
	case ".conf":
		return "conf"
	case ".cfg":
		return "cfg"
	case ".cnf":
		return "cnf"
	case ".yaml", ".yml":
		return "yaml"
	case ".json":
		return "json"
	case ".tf", ".hcl":
		return "tf"
	case ".toml", ".ini", ".env", ".properties", ".xml", ".gradle", ".sh", ".bash", ".zsh", ".dockerfile":
		return "text"
	case ".pem", ".crt", ".cer", ".key", ".pub":
		return "key"
	}
	if strings.HasPrefix(base, "dockerfile") || base == "makefile" || base == "go.mod" {
		return "text"
	}
	return ""
}

func (o Options) excluded(rel string) bool {
	for _, g := range o.ExcludeGlobs {
		if ok, _ := filepath.Match(g, rel); ok {
			return true
		}
		if ok, _ := filepath.Match(g, filepath.Base(rel)); ok {
			return true
		}
		if strings.HasPrefix(rel, strings.TrimSuffix(g, "/**")+"/") {
			return true
		}
	}
	return false
}

// Scan walks root and returns findings plus stats.
func Scan(root string, o Options) ([]model.Finding, *model.RepoStats, error) {
	if o.MaxFileBytes == 0 {
		o.MaxFileBytes = 2 << 20
	}
	stats := &model.RepoStats{ByAlgorithm: map[string]int{}, ByCategory: map[string]int{}}
	var files []string
	var manifests []string

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || o.excluded(rel)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || o.excluded(rel) {
			return nil
		}
		if isManifest(d.Name()) {
			manifests = append(manifests, p)
		}
		if langOf(p) == "" {
			stats.FilesSkipped++
			return nil
		}
		if info, err := d.Info(); err == nil && info.Size() > o.MaxFileBytes {
			stats.FilesSkipped++
			return nil
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	var mu sync.Mutex
	var all []model.Finding
	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < runtime.NumCPU(); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				fs := scanFile(root, p)
				mu.Lock()
				all = append(all, fs...)
				stats.FilesScanned++
				mu.Unlock()
			}
		}()
	}
	for _, f := range files {
		jobs <- f
	}
	close(jobs)
	wg.Wait()

	depFindings, ecos := scanManifests(root, manifests)
	all = append(all, depFindings...)
	stats.Ecosystems = ecos

	for _, f := range all {
		if f.Algorithm != "" {
			for _, a := range strings.Split(f.Algorithm, "/") {
				stats.ByAlgorithm[a]++
			}
		}
		stats.ByCategory[f.Category]++
	}
	model.SortFindings(all)
	return all, stats, nil
}

func relPath(root, p string) string {
	r, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}

var commentOnly = regexp.MustCompile(`^\s*(//|#|\*|/\*|--|;)`)

// pqUse spots post-quantum primitives in code. A file that uses them next
// to classical ECDH is often implementing a hybrid, so we soften those hits.
var pqUse = regexp.MustCompile(`(?i)crypto/mlkem|mlkem\.(GenerateKey|NewEncapsulationKey|NewDecapsulationKey)|\bml_kem|ml-kem-?(512|768|1024)|\bMLKem\b|x-?wing|liboqs|\boqs\.|EVP_PKEY_ML_KEM|crypto\.(encapsulate|decapsulate)\(|kyber(512|768|1024)|@noble/post-quantum`)

func scanFile(root, p string) []model.Finding {
	data, err := os.ReadFile(p)
	if err != nil || bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		return nil // unreadable or binary
	}
	rel := relPath(root, p)
	lang := langOf(p)
	isTest := testPath.MatchString(rel)
	var out []model.Finding

	// Key material can appear in any text file.
	out = append(out, scanPEM(rel, data, isTest)...)
	if lang == "key" {
		return out
	}

	// Rules that apply to this file.
	var rules []*Rule
	for i := range Rules {
		r := &Rules[i]
		if len(r.Langs) == 0 {
			if lang != "" {
				rules = append(rules, r)
			}
			continue
		}
		for _, l := range r.Langs {
			if l == lang {
				rules = append(rules, r)
				break
			}
		}
	}
	if len(rules) == 0 {
		return out
	}

	hasPQ := lang != "conf" && lang != "yaml" && pqUse.Match(data)
	if hasPQ && lang != "" && lang != "text" && lang != "json" {
		out = append(out, model.Finding{RuleID: "pq-usage-in-code", Severity: model.Info, Category: "code", Threat: model.ThreatNone,
			Title: "Post-quantum primitives used in code", File: rel, Good: true, Test: isTest, Fix: "Nothing to do. Nice."})
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	ln := 0
	perRule := map[string]int{}
	for sc.Scan() {
		ln++
		line := sc.Text()
		if len(line) > 2000 {
			continue // minified bundles
		}
		isConf := lang == "conf" || lang == "cfg" || lang == "sshconf" || lang == "cnf" || lang == "caddy"
		if isConf && commentOnly.MatchString(line) {
			continue
		}
		for _, r := range rules {
			if !r.Pattern.MatchString(line) {
				continue
			}
			if r.Unless != nil && r.Unless.MatchString(line) {
				continue
			}
			perRule[r.ID]++
			if perRule[r.ID] > 50 {
				continue // cap noise per file
			}
			cat := "code"
			if r.Usage == "config" || isConf || lang == "yaml" || lang == "tf" || lang == "json" {
				cat = "config"
			}
			f := model.Finding{
				RuleID: r.ID, Severity: r.Severity, Category: cat, Algorithm: r.Algorithm,
				Threat: threatFor(r.Usage), Title: r.Title, File: rel, Line: ln,
				Evidence: strings.TrimSpace(trunc(line, 160)), Fix: r.Fix, FixKey: r.FixKey, Test: isTest,
			}
			if hasPQ && r.Usage == "kex" && r.Algorithm == "ECDH" && f.Severity > model.Medium {
				f.Severity = model.Medium
				f.Title += " (file also uses PQ: may be a hybrid)"
			}
			out = append(out, f)
		}
	}
	return out
}

func threatFor(usage string) model.Threat {
	switch usage {
	case "kex":
		return model.ThreatHNDL
	case "sig":
		return model.ThreatForgery
	case "config", "lib":
		return model.ThreatBlocker
	case "keygen":
		return model.ThreatForgery
	}
	return model.ThreatNone
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// sortedKeys is a small helper used by reporters.
func sortedKeys(m map[string]int) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

var _ = sortedKeys
