// Command pqc-scan is a one-command post-quantum readiness check for
// domains (TLS) and source repositories.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
	"github.com/zkalinin41-png/pqc-scan/internal/plan"
	"github.com/zkalinin41-png/pqc-scan/internal/repo"
	"github.com/zkalinin41-png/pqc-scan/internal/report"
	"github.com/zkalinin41-png/pqc-scan/internal/sshprobe"
	"github.com/zkalinin41-png/pqc-scan/internal/tlsprobe"
	"github.com/zkalinin41-png/pqc-scan/internal/ui"
)

// Set by goreleaser via -ldflags.
var version = "dev"

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

type config struct {
	format, output, failOn string
	timeout                time.Duration
	noColor, color, ascii  bool
	verbose, quiet         bool
	insecure               bool
	sshMode                bool
	includeTests           bool
	baseline               string
	concurrency            int
	maxSteps               int
	excludes               multiFlag
	showVersion            bool
}

const usage = `pqc-scan - post-quantum readiness check for domains and code

Usage:
  pqc-scan [flags] <target> [target...]

Targets:
  example.com            probe TLS on :443 for hybrid ML-KEM key exchange
  example.com:8443       any port; https:// URLs work too
  ssh://example.com      probe SSH on :22 (or ssh://host:2222) for PQ KEX
  ./path/to/repo         scan code, configs, keys and dependencies
  github.com/org/repo    shallow-clone a public repo and scan it
  -                      read targets from stdin, one per line

Flags:
  -f, --format string    text | json | sarif | md | cbom   (default "text")
      --json             shorthand for --format json
  -o, --output file      write the report to a file instead of stdout
      --fail-on level    exit 2 if any non-test finding is at least this
                         severe: critical | high | medium | low
      --timeout dur      per-handshake timeout              (default 8s)
      --exclude glob     skip paths matching glob (repeatable)
      --max-steps n      steps in the fix plan             (default 8)
      --baseline file    a previous --json report; findings already in it
                         are marked and don't trip --fail-on
      --include-tests    let findings in tests/fixtures trip --fail-on
  -j, --concurrency n    targets scanned at once            (default 8)
      --ssh              probe bare host[:port] targets as SSH (default :22)
      --insecure         don't fail on untrusted certificate chains
  -v, --verbose          list every location
  -q, --quiet            only show the plan and score
      --no-color         disable colour (NO_COLOR is honoured too)
      --ascii            ASCII-only output
      --version          print version

Examples:
  pqc-scan cloudflare.com google.com
  pqc-scan ssh://github.com
  pqc-scan . --fail-on high
  pqc-scan ./service --format sarif -o pqc.sarif
`

func parseArgs(args []string) (*config, []string, error) {
	c := &config{}
	fs := flag.NewFlagSet("pqc-scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonFlag := false
	for _, n := range []string{"f", "format"} {
		fs.StringVar(&c.format, n, "text", "")
	}
	for _, n := range []string{"o", "output"} {
		fs.StringVar(&c.output, n, "", "")
	}
	fs.BoolVar(&jsonFlag, "json", false, "")
	fs.StringVar(&c.failOn, "fail-on", "", "")
	fs.DurationVar(&c.timeout, "timeout", 8*time.Second, "")
	fs.Var(&c.excludes, "exclude", "")
	fs.IntVar(&c.maxSteps, "max-steps", 8, "")
	fs.BoolVar(&c.insecure, "insecure", false, "")
	fs.BoolVar(&c.sshMode, "ssh", false, "")
	fs.BoolVar(&c.includeTests, "include-tests", false, "")
	fs.StringVar(&c.baseline, "baseline", "", "")
	for _, n := range []string{"j", "concurrency"} {
		fs.IntVar(&c.concurrency, n, 8, "")
	}
	for _, n := range []string{"v", "verbose"} {
		fs.BoolVar(&c.verbose, n, false, "")
	}
	for _, n := range []string{"q", "quiet"} {
		fs.BoolVar(&c.quiet, n, false, "")
	}
	fs.BoolVar(&c.noColor, "no-color", false, "")
	fs.BoolVar(&c.color, "color", false, "")
	fs.BoolVar(&c.ascii, "ascii", false, "")
	fs.BoolVar(&c.showVersion, "version", false, "")
	help := false
	fs.BoolVar(&help, "h", false, "")
	fs.BoolVar(&help, "help", false, "")

	// Allow flags before and after targets.
	var targets []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		targets = append(targets, rest[0])
		args = rest[1:]
	}
	if help {
		return nil, nil, flag.ErrHelp
	}
	if jsonFlag {
		c.format = "json"
	}
	c.format = strings.ToLower(c.format)
	switch c.format {
	case "text", "json", "sarif", "md", "markdown", "cbom":
	default:
		return nil, nil, fmt.Errorf("unknown format %q (want text, json, sarif, md or cbom)", c.format)
	}
	if c.failOn != "" {
		if _, ok := model.ParseSeverity(strings.ToLower(c.failOn)); !ok {
			return nil, nil, fmt.Errorf("unknown --fail-on level %q", c.failOn)
		}
	}
	return c, targets, nil
}

func main() {
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			version = strings.TrimPrefix(bi.Main.Version, "v")
		}
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cfg, targets, err := parseArgs(args)
	if err == flag.ErrHelp {
		fmt.Print(usage)
		return 0
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "pqc-scan: %v\n\n%s", err, usage)
		return 1
	}
	if cfg.showVersion {
		fmt.Println("pqc-scan", version)
		return 0
	}
	targets = expandStdin(targets)
	if len(targets) == 0 {
		fmt.Print(usage)
		return 1
	}

	toTerminal := cfg.output == "" && cfg.format == "text"
	ui.Enabled = toTerminal && ui.DetectColor(cfg.color, cfg.noColor) || (cfg.color && cfg.format == "text")
	ui.Unicode = !cfg.ascii && os.Getenv("TERM") != "dumb"

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	sp := newSpinner(cfg.format == "text" && ui.DetectColor(cfg.color, cfg.noColor))
	results := make([]model.Target, len(targets))
	var wg sync.WaitGroup
	var cleanups []string
	var mu sync.Mutex
	if cfg.concurrency < 1 {
		cfg.concurrency = 1
	}
	sem := make(chan struct{}, cfg.concurrency)
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sp.add(t)
			defer sp.done(t)
			res, tmp := scanTarget(ctx, t, cfg)
			if tmp != "" {
				mu.Lock()
				cleanups = append(cleanups, tmp)
				mu.Unlock()
			}
			results[i] = res
		}()
	}
	wg.Wait()
	sp.stop()
	for _, d := range cleanups {
		os.RemoveAll(d)
	}

	if cfg.baseline != "" {
		n, err := applyBaseline(results, cfg.baseline)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pqc-scan: baseline: %v\n", err)
			return 1
		}
		if cfg.format == "text" || cfg.output != "" {
			fmt.Fprintf(os.Stderr, "pqc-scan: %d finding(s) already in baseline %s\n", n, cfg.baseline)
		}
	}
	rep := buildReport(results, cfg.maxSteps)

	var out io.Writer = os.Stdout
	if cfg.output != "" {
		f, err := os.Create(cfg.output)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pqc-scan: cannot write the report to %s: %v\nHint: the output must be a writable file. A directory, a missing parent folder, or a permissions error all fail this way.\n", cfg.output, err)
			return 1
		}
		defer f.Close()
		out = f
	}
	switch cfg.format {
	case "json":
		err = report.JSON(out, rep)
	case "sarif":
		err = report.SARIF(out, rep)
	case "md", "markdown":
		report.Markdown(out, rep)
	case "cbom":
		err = report.CBOM(out, rep)
	default:
		report.Text(out, rep, report.TextOptions{Verbose: cfg.verbose, Quiet: cfg.quiet})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "pqc-scan: writing the report failed: %v\nHint: check that the output file is still writable.\n", err)
		return 1
	}
	if cfg.output != "" && cfg.format != "text" {
		fmt.Fprintf(os.Stderr, "pqc-scan: wrote %s report to %s (score %d/100)\n", cfg.format, cfg.output, rep.Summary.Score)
	}

	if cfg.failOn != "" {
		min, _ := model.ParseSeverity(strings.ToLower(cfg.failOn))
		for _, t := range results {
			for _, f := range t.Findings {
				if f.Good || f.Baseline || f.Severity <= model.Info || f.Severity < min {
					continue
				}
				if f.Test && !cfg.includeTests {
					continue
				}
				return 2
			}
		}
	}
	// A target we could not scan is an error, not a clean result.
	for _, t := range results {
		if t.Verdict == "ERROR" || t.Verdict == "UNREACHABLE" {
			return 1
		}
	}
	return 0
}

func expandStdin(targets []string) []string {
	var out []string
	for _, t := range targets {
		if t != "-" {
			out = append(out, t)
			continue
		}
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			if l != "" && !strings.HasPrefix(l, "#") {
				out = append(out, l)
			}
		}
	}
	return out
}

var gitURL = regexp.MustCompile(`^(https?://)?(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[A-Za-z0-9_][\w.-]*/[A-Za-z0-9_][\w.-]*(\.git)?/?$|^git@[A-Za-z0-9][\w.-]*:[A-Za-z0-9_./][\w./-]*$|^https?://[A-Za-z0-9][^\s/]*(/\S+\.git)$`)

func scanTarget(ctx context.Context, t string, cfg *config) (model.Target, string) {
	if cfg.sshMode || strings.HasPrefix(strings.ToLower(t), "ssh://") {
		return scanSSH(ctx, t, cfg), ""
	}
	if st, err := os.Stat(t); err == nil {
		if st.IsDir() {
			return scanRepo(t, t, cfg), ""
		}
		return scanRepo(t, t, cfg), "" // a single file works too
	}
	if looksLikePath(t) {
		return errTarget("repo", t, "no such file or directory: "+t+". Check the path, or pass a domain or a git URL.", "path"), ""
	}
	if gitURL.MatchString(t) {
		tmp, err := os.MkdirTemp("", "pqc-scan-*")
		if err != nil {
			return errTarget("repo", t, "could not create a temporary directory for the clone: "+err.Error()+". Check that the temp directory is writable.", "clone-temp"), ""
		}
		url := t
		if !strings.Contains(url, "://") && !strings.HasPrefix(url, "git@") {
			url = "https://" + url
		}
		cmd := exec.CommandContext(ctx, "git", "clone",
			"-c", "core.symlinks=false",
			"-c", "core.fsmonitor=false",
			"-c", "protocol.file.allow=never",
			"-c", "protocol.ext.allow=never",
			"--depth", "1", "--quiet", "--", url, filepath.Join(tmp, "src"))
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			msg, kind := explainClone(string(out), err)
			return errTarget("repo", t, msg, kind), tmp
		}
		return scanRepo(filepath.Join(tmp, "src"), t, cfg), tmp
	}
	return scanDomain(ctx, t, cfg), ""
}

// explainClone distinguishes a bad URL, a private repo, DNS, and other
// network failures. GitHub and GitLab answer an unauthenticated request for
// a private repository with "not found", so that case says so instead of
// blaming the URL alone.
func explainClone(out string, err error) (string, string) {
	text := strings.TrimSpace(out)
	low := strings.ToLower(text + "\n" + err.Error())
	var ee *exec.Error
	if errors.As(err, &ee) && errors.Is(ee.Err, exec.ErrNotFound) {
		return "git is not installed, so the repository could not be cloned. Install git, or pass a local checkout instead.", "clone-git"
	}
	if errors.Is(err, context.Canceled) {
		return "git clone was interrupted. Re-run the scan when you want it to finish.", "clone-interrupted"
	}
	hint := func(msg, kind string) (string, string) {
		if line := firstLine(text); line != "" {
			msg += " Git said: " + line
		}
		return msg, kind
	}
	switch {
	case strings.Contains(low, "could not resolve host") || strings.Contains(low, "could not resolve hostname") || strings.Contains(low, "no such host") || strings.Contains(low, "name or service not known") || strings.Contains(low, "temporary failure in name resolution") || strings.Contains(low, "nodename nor servname"):
		return hint("DNS lookup failed for the git host. Check the hostname for a typo and that this machine can resolve it, then retry.", "clone-dns")
	case strings.Contains(low, "could not read username") || strings.Contains(low, "terminal prompts disabled") || strings.Contains(low, "authentication failed") || strings.Contains(low, "permission denied (publickey)") || strings.Contains(low, "access denied") || strings.Contains(low, "invalid username or password") || strings.Contains(low, "error: 401") || strings.Contains(low, "error: 403"):
		return hint("the repository requires credentials (it is private, or the URL needs an account). pqc-scan does not prompt or read secrets. Clone it yourself with SSH or a credential helper and scan the local path.", "clone-auth")
	case strings.Contains(low, "not found") || strings.Contains(low, "does not exist") || strings.Contains(low, "error: 404"):
		return hint("the repository was not found. Check the URL for a typo. GitHub and GitLab also say \"not found\" for a private repository when you are not authenticated, so it may be private: clone it locally and scan that path.", "clone-not-found")
	case strings.Contains(low, "connection timed out") || strings.Contains(low, "operation timed out") || strings.Contains(low, "failed to connect") || strings.Contains(low, "connection refused") || strings.Contains(low, "network is unreachable") || strings.Contains(low, "no route to host") || strings.Contains(low, "connection reset") || strings.Contains(low, "connection closed"):
		return hint("the git host could not be reached (network error). Check your connection, firewall, and that the host accepts git on this URL, then retry.", "clone-network")
	}
	if text == "" {
		return "git clone failed and git printed no reason (" + err.Error() + "). Check the URL and that git can reach the host.", "clone-failed"
	}
	return "git clone failed: " + firstLine(text) + ". Check the URL, credentials, and network.", "clone-failed"
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

func errTarget(kind, name, msg, errorKind string) model.Target {
	return model.Target{Kind: kind, Name: name, Score: 0, Grade: "?", Verdict: "ERROR", ErrorKind: errorKind,
		Checks: []model.Check{{Name: "Error", Status: "fail", Value: msg}}, Findings: []model.Finding{}}
}

func scanRepo(path, name string, cfg *config) model.Target {
	fs, stats, err := repo.Scan(path, repo.Options{ExcludeGlobs: cfg.excludes})
	if err != nil {
		return errTarget("repo", name, "could not read "+name+": "+err.Error()+". Check that the path is readable.", "repo")
	}
	if fs == nil {
		fs = []model.Finding{}
	}
	score := model.Score(fs)
	return model.Target{Kind: "repo", Name: name, Score: score, Grade: model.Grade(score), Verdict: model.Verdict(score), Stats: stats, Findings: fs}
}

func scanSSH(ctx context.Context, t string, cfg *config) model.Target {
	host, port, err := sshprobe.ParseTarget(t)
	if err != nil {
		kind := "target"
		if strings.Contains(err.Error(), "invalid port") {
			kind = "port"
		}
		return errTarget("ssh", t, err.Error(), kind)
	}
	res := sshprobe.Probe(ctx, host, port, sshprobe.Options{Timeout: cfg.timeout})
	checks, fs := sshprobe.Analyze(res)
	if fs == nil {
		fs = []model.Finding{}
	}
	model.SortFindings(fs)
	tg := model.Target{Kind: "ssh", Name: "ssh://" + host + ":" + port, Checks: checks, SSH: res, Findings: fs}
	if !res.Reachable {
		tg.Score, tg.Grade, tg.Verdict = 0, "?", "UNREACHABLE"
		tg.ErrorKind = res.ErrorKind
		return tg
	}
	tg.Score = model.Score(fs)
	if !res.HybridPQ && tg.Score > 59 {
		tg.Score = 59 // no PQ key exchange can never be "ready"
	}
	tg.Grade, tg.Verdict = model.Grade(tg.Score), model.Verdict(tg.Score)
	return tg
}

func scanDomain(ctx context.Context, t string, cfg *config) model.Target {
	host, port, err := tlsprobe.ParseTarget(t)
	if err != nil {
		kind := "target"
		if strings.Contains(err.Error(), "invalid port") {
			kind = "port"
		}
		return errTarget("domain", t, err.Error(), kind)
	}
	res := tlsprobe.Probe(ctx, host, port, tlsprobe.Options{Timeout: cfg.timeout, Insecure: cfg.insecure})
	checks, fs := tlsprobe.Analyze(res)
	if fs == nil {
		fs = []model.Finding{}
	}
	model.SortFindings(fs)
	tg := model.Target{Kind: "domain", Name: host + ":" + port, Checks: checks, TLS: res, Findings: fs}
	if !res.Reachable {
		tg.Score, tg.Grade, tg.Verdict = 0, "?", "UNREACHABLE"
		tg.ErrorKind = res.ErrorKind
		return tg
	}
	tg.Score = model.Score(fs)
	if !res.HybridPQ && tg.Score > 59 {
		tg.Score = 59 // no PQ key exchange can never be "ready"
	}
	tg.Grade, tg.Verdict = model.Grade(tg.Score), model.Verdict(tg.Score)
	return tg
}

func buildReport(targets []model.Target, maxSteps int) *model.Report {
	r := &model.Report{Tool: "pqc-scan", Version: version, Generated: time.Now().UTC().Format(time.RFC3339), Targets: targets}
	r.Plan = plan.Build(targets, maxSteps)
	r.Summary.BySeverity = map[string]int{}
	total, n := 0, 0
	for _, t := range targets {
		if t.Grade != "?" {
			total += t.Score
			n++
		}
		for _, f := range t.Findings {
			if f.Good {
				continue
			}
			if f.Test {
				r.Summary.InTests++
				continue
			}
			r.Summary.BySeverity[f.Severity.String()]++
			r.Summary.Total++
		}
	}
	if n > 0 {
		r.Summary.Score = total / n
	}
	// The overall score is the worst target's score if any is far worse
	// than the average, so one bad endpoint isn't hidden.
	for _, t := range targets {
		if t.Grade != "?" && t.Score < r.Summary.Score-20 {
			r.Summary.Score = (r.Summary.Score + t.Score) / 2
		}
	}
	r.Summary.Grade = model.Grade(r.Summary.Score)
	if n == 0 {
		r.Summary.Grade = "?"
	}
	return r
}

// looksLikePath catches typos in local paths so they aren't probed as hosts.
func looksLikePath(t string) bool {
	if strings.Contains(t, "://") || strings.HasPrefix(t, "git@") {
		return false
	}
	return strings.HasPrefix(t, "/") || strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") ||
		strings.HasPrefix(t, "~") || strings.HasPrefix(t, ".\\") || (len(t) > 2 && t[1] == ':' && (t[2] == '\\' || t[2] == '/'))
}

const maxBaselineBytes = 64 << 20

// applyBaseline marks findings that already appear in a previous JSON report.
// Matching ignores line numbers so unrelated edits don't resurface old findings.
func applyBaseline(results []model.Target, path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("cannot read %s: %v. Pass a JSON report previously written with --json.", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBaselineBytes+1))
	if err != nil {
		return 0, fmt.Errorf("cannot read %s: %v. Pass a JSON report previously written with --json.", path, err)
	}
	if int64(len(data)) > maxBaselineBytes {
		return 0, fmt.Errorf("%s exceeds the %d MiB baseline size limit.", path, maxBaselineBytes>>20)
	}
	var old model.Report
	if err := json.Unmarshal(data, &old); err != nil {
		return 0, fmt.Errorf("%s is not a pqc-scan JSON report: %v. Pass a file previously written with --json.", path, err)
	}
	known := map[string]int{}
	for _, t := range old.Targets {
		for _, f := range t.Findings {
			known[fingerprint(t.Name, f)]++
		}
	}
	n := 0
	for ti := range results {
		for fi := range results[ti].Findings {
			f := &results[ti].Findings[fi]
			k := fingerprint(results[ti].Name, *f)
			if known[k] > 0 {
				known[k]--
				f.Baseline = true
				n++
			}
		}
	}
	return n, nil
}

func fingerprint(target string, f model.Finding) string {
	return strings.Join([]string{target, f.RuleID, f.File, strings.Join(strings.Fields(f.Evidence), " ")}, "\x00")
}
