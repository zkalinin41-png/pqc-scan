// Command pqc-scan is a one-command post-quantum readiness check for
// domains (TLS) and source repositories.
package main

import (
	"bufio"
	"context"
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
  ./path/to/repo         scan code, configs, keys and dependencies
  github.com/org/repo    shallow-clone a public repo and scan it
  -                      read targets from stdin, one per line

Flags:
  -f, --format string    text | json | sarif | md          (default "text")
      --json             shorthand for --format json
  -o, --output file      write the report to a file instead of stdout
      --fail-on level    exit 2 if any non-test finding is at least this
                         severe: critical | high | medium | low
      --timeout dur      per-handshake timeout              (default 8s)
      --exclude glob     skip paths matching glob (repeatable)
      --max-steps n      steps in the fix plan             (default 8)
      --insecure         don't fail on untrusted certificate chains
  -v, --verbose          list every location
  -q, --quiet            only show the plan and score
      --no-color         disable colour (NO_COLOR is honoured too)
      --ascii            ASCII-only output
      --version          print version

Examples:
  pqc-scan cloudflare.com google.com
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
	case "text", "json", "sarif", "md", "markdown":
	default:
		return nil, nil, fmt.Errorf("unknown format %q (want text, json, sarif or md)", c.format)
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
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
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

	rep := buildReport(results, cfg.maxSteps)

	var out io.Writer = os.Stdout
	if cfg.output != "" {
		f, err := os.Create(cfg.output)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pqc-scan: %v\n", err)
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
	default:
		report.Text(out, rep, report.TextOptions{Verbose: cfg.verbose, Quiet: cfg.quiet})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "pqc-scan: %v\n", err)
		return 1
	}
	if cfg.output != "" && cfg.format != "text" {
		fmt.Fprintf(os.Stderr, "pqc-scan: wrote %s report to %s (score %d/100)\n", cfg.format, cfg.output, rep.Summary.Score)
	}

	for _, t := range results {
		if t.Kind == "domain" && t.TLS != nil && !t.TLS.Reachable && len(results) == 1 {
			return 1
		}
	}
	if cfg.failOn != "" {
		min, _ := model.ParseSeverity(strings.ToLower(cfg.failOn))
		for _, t := range results {
			for _, f := range t.Findings {
				if !f.Good && !f.Test && f.Severity >= min && f.Severity > model.Info {
					return 2
				}
			}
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

var gitURL = regexp.MustCompile(`^(https?://)?(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[\w.-]+/[\w.-]+(\.git)?/?$|^git@[\w.-]+:[\w./-]+$|\.git$`)

func scanTarget(ctx context.Context, t string, cfg *config) (model.Target, string) {
	if st, err := os.Stat(t); err == nil {
		if st.IsDir() {
			return scanRepo(t, t, cfg), ""
		}
		return scanRepo(t, t, cfg), "" // a single file works too
	}
	if gitURL.MatchString(t) {
		tmp, err := os.MkdirTemp("", "pqc-scan-*")
		if err != nil {
			return errTarget("repo", t, err.Error()), ""
		}
		url := t
		if !strings.Contains(url, "://") && !strings.HasPrefix(url, "git@") {
			url = "https://" + url
		}
		cmd := exec.CommandContext(ctx, "git", "clone", "--depth", "1", "--quiet", url, filepath.Join(tmp, "src"))
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			return errTarget("repo", t, "git clone failed: "+strings.TrimSpace(string(out))), tmp
		}
		return scanRepo(filepath.Join(tmp, "src"), t, cfg), tmp
	}
	return scanDomain(ctx, t, cfg), ""
}

func errTarget(kind, name, msg string) model.Target {
	return model.Target{Kind: kind, Name: name, Score: 0, Grade: "?", Verdict: "ERROR",
		Checks: []model.Check{{Name: "Error", Status: "fail", Value: msg}}, Findings: []model.Finding{}}
}

func scanRepo(path, name string, cfg *config) model.Target {
	fs, stats, err := repo.Scan(path, repo.Options{ExcludeGlobs: cfg.excludes})
	if err != nil {
		return errTarget("repo", name, err.Error())
	}
	if fs == nil {
		fs = []model.Finding{}
	}
	score := model.Score(fs)
	return model.Target{Kind: "repo", Name: name, Score: score, Grade: model.Grade(score), Verdict: model.Verdict(score), Stats: stats, Findings: fs}
}

func scanDomain(ctx context.Context, t string, cfg *config) model.Target {
	host, port, err := tlsprobe.ParseTarget(t)
	if err != nil {
		return errTarget("domain", t, err.Error())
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
