// Package repo scans a source tree for quantum-vulnerable cryptography in
// code, configs, key material and dependency manifests.
package repo

import (
	"bufio"
	"bytes"
	"io"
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
		if globMatch(g, rel) {
			return true
		}
		// A pattern without a slash also matches a base name anywhere ("*.pem").
		if !strings.Contains(g, "/") && globMatch(g, filepath.Base(rel)) {
			return true
		}
	}
	return false
}

var globCache sync.Map

// globMatch matches gitignore-style globs: * and ? stay within a path segment,
// ** crosses segments, and "dir/**" matches everything under dir.
func globMatch(glob, path string) bool {
	glob = strings.TrimPrefix(filepath.ToSlash(glob), "./")
	if v, ok := globCache.Load(glob); ok {
		return v.(*regexp.Regexp).MatchString(path)
	}
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch {
		case c == '*' && i+1 < len(glob) && glob[i+1] == '*':
			i++
			if i+1 < len(glob) && glob[i+1] == '/' {
				i++
				b.WriteString("(?:.*/)?") // "**/" = zero or more directories
			} else {
				b.WriteString(".*")
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("(?:/.*)?$") // a matched directory excludes its contents
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	globCache.Store(glob, re)
	return re.MatchString(path)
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
			// A root we cannot read is a failed scan. A single unreadable
			// subdirectory is skipped so one locked folder does not hide the rest.
			if p == root {
				return err
			}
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
		if info, err := d.Info(); err == nil && info.Size() > o.MaxFileBytes {
			stats.FilesSkipped++
			return nil
		}
		if isManifest(d.Name()) {
			manifests = append(manifests, p)
		}
		if langOf(p) == "" {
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
				fs := scanFile(root, p, o.MaxFileBytes)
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

	softenHybridDirs(all)

	depFindings, ecos := scanManifests(root, manifests, o.MaxFileBytes)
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

// readFileLimited reads at most maxBytes from p; if the file exceeds maxBytes
// it returns nil without allocating unbounded memory.
func readFileLimited(p string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, nil
	}
	return data, nil
}

func scanFile(root, p string, maxBytes int64) []model.Finding {
	data, err := readFileLimited(p, maxBytes)
	if err != nil || data == nil || bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		return nil // unreadable, oversized, or binary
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
	inBlock := false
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
		if skip, nowIn := codeComment(lang, line, inBlock); skip {
			inBlock = nowIn
			continue
		} else {
			inBlock = nowIn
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
			if hasPQ && r.Usage == "kex" && r.Algorithm == "ECDH" && f.Severity > model.Low {
				f.Severity = model.Low
				f.Title += " (file also uses ML-KEM: likely the classical half of a hybrid)"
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

var (
	slashComment = map[string]bool{"go": true, "js": true, "java": true, "kt": true, "cs": true, "rs": true, "c": true, "php": true, "swift": true}
	hashComment  = map[string]bool{"py": true, "rb": true, "php": true}
)

// codeComment reports whether a line of source is only a comment, tracking
// /* ... */ blocks. It does not try to parse strings; a crypto call that
// shares a line with code is still scanned.
func codeComment(lang, line string, inBlock bool) (skip bool, stillIn bool) {
	t := strings.TrimSpace(line)
	if slashComment[lang] {
		if inBlock {
			if i := strings.Index(t, "*/"); i >= 0 {
				return strings.TrimSpace(t[i+2:]) == "", false
			}
			return true, true
		}
		if strings.HasPrefix(t, "//") {
			return true, false
		}
		if strings.HasPrefix(t, "/*") {
			if i := strings.Index(t[2:], "*/"); i >= 0 {
				return strings.TrimSpace(t[i+4:]) == "", false
			}
			return true, true
		}
		if strings.HasPrefix(t, "* ") || t == "*" {
			return true, false // javadoc-style continuation
		}
	}
	if hashComment[lang] && strings.HasPrefix(t, "#") && !strings.HasPrefix(t, "#[") {
		return true, false
	}
	return false, inBlock
}

// softenHybridDirs downgrades classical ECDH hits in directories (packages)
// that also use ML-KEM/X-Wing: there the ECDH is usually the classical half
// of a hybrid KEM, which is exactly what you want.
func softenHybridDirs(all []model.Finding) {
	pqDirs := map[string]bool{}
	for _, f := range all {
		if f.RuleID == "pq-usage-in-code" {
			pqDirs[pathDir(f.File)] = true
		}
	}
	for i := range all {
		f := &all[i]
		if f.Threat == model.ThreatHNDL && f.Algorithm == "ECDH" && f.Category == "code" &&
			f.Severity > model.Low && pqDirs[pathDir(f.File)] {
			f.Severity = model.Low
			f.Title += " (package also uses ML-KEM: likely the classical half of a hybrid)"
		}
	}
}

func pathDir(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i]
	}
	return "."
}
