// Package report renders a model.Report as text, JSON, SARIF or Markdown.
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
	"github.com/zkalinin41-png/pqc-scan/internal/ui"
)

// TextOptions tune the terminal output.
type TextOptions struct {
	Verbose  bool // list every location
	MaxGroup int  // finding groups per target (0 = default)
	Quiet    bool // only the plan and score
}

// Text writes the human report.
func Text(w io.Writer, r *model.Report, o TextOptions) {
	width := ui.Width()
	if width > 110 {
		width = 110
	}
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }

	p("\n  %s  %s\n\n", ui.Magenta(ui.Bold("pqc-scan")), ui.Gray("post-quantum readiness check · v"+r.Version))

	if !o.Quiet {
		for _, t := range r.Targets {
			if t.Kind == "domain" || t.Kind == "ssh" {
				domainBlock(w, &t, width)
			} else {
				repoBlock(w, &t, width, o)
			}
		}
	}

	planBlock(w, r, width)
	summaryLine(w, r)
}

func header(w io.Writer, title, sub string, width int) {
	title = ui.SanitizeLine(title)
	sub = ui.SanitizeLine(sub)
	rule := ui.Glyph("rule")
	t := " " + title + " "
	n := width - 4 - ui.VisibleLen(t) - ui.VisibleLen(sub) - 2
	if n < 3 {
		n = 3
	}
	fmt.Fprintf(w, "  %s%s%s %s\n", ui.Magenta(strings.Repeat(rule, 2)), ui.Bold(t), ui.Magenta(strings.Repeat(rule, n)), ui.Gray(sub))
}

func statusGlyph(s string) string {
	switch s {
	case "pass":
		return ui.Green(ui.Glyph("pass"))
	case "fail":
		return ui.Red(ui.Glyph("fail"))
	case "warn":
		return ui.Yellow(ui.Glyph("warn"))
	}
	return ui.Gray(ui.Glyph("info"))
}

func domainBlock(w io.Writer, t *model.Target, width int) {
	sub := ""
	switch {
	case t.TLS != nil && t.TLS.Address != "":
		sub = t.TLS.Address
		if t.TLS.HandshakeMillis > 0 {
			sub += fmt.Sprintf(" · %dms", t.TLS.HandshakeMillis)
		}
	case t.SSH != nil && t.SSH.Address != "":
		sub = t.SSH.Address
		if t.SSH.HandshakeMillis > 0 {
			sub += fmt.Sprintf(" · %dms", t.SSH.HandshakeMillis)
		}
	}
	header(w, t.Name, sub, width)
	fmt.Fprintln(w)
	if t.Verdict == "UNREACHABLE" || t.Verdict == "ERROR" {
		for _, c := range t.Checks {
			fmt.Fprintf(w, "   %s  %s\n", statusGlyph("fail"), ui.Bold(ui.SanitizeLine(c.Name)))
			for _, line := range ui.WrapText(ui.SanitizeLine(c.Value), width-6) {
				fmt.Fprintf(w, "      %s\n", line)
			}
			fmt.Fprintln(w)
		}
		scoreLine(w, t)
		return
	}
	for _, c := range t.Checks {
		name := ui.SanitizeLine(c.Name)
		val := ui.SanitizeLine(c.Value)
		note := ui.SanitizeLine(c.Note)
		switch c.Status {
		case "pass":
			val = ui.Green(val)
		case "fail":
			val = ui.Red(val)
		case "warn":
			val = ui.Yellow(val)
		default:
			val = ui.Gray(val)
		}
		nameStyled := ui.Bold(name)
		if strings.HasPrefix(name, "  ") {
			nameStyled = ui.Gray(name)
		}
		line := fmt.Sprintf("   %s  %s %s", statusGlyph(c.Status), ui.PadRight(nameStyled, 30), ui.PadRight(val, 30))
		if note != "" {
			room := width - ui.VisibleLen(line) - 2
			if room > 12 {
				line += " " + ui.Gray(ui.Truncate(note, room))
			}
		}
		fmt.Fprintln(w, line)
	}
	fmt.Fprintln(w)
	scoreLine(w, t)
}

func scoreLine(w io.Writer, t *model.Target) {
	verdict := t.Verdict
	switch {
	case t.Score >= 90:
		verdict = ui.Green(ui.Bold(verdict))
	case t.Score >= 60:
		verdict = ui.Yellow(ui.Bold(verdict))
	default:
		verdict = ui.Red(ui.Bold(verdict))
	}
	fmt.Fprintf(w, "   %s  %s  %s  %s  %s\n\n", ui.Bold("Readiness"), ui.Bar(t.Score, 24),
		ui.Bold(fmt.Sprintf("%3d/100", t.Score)), gradeColor(t.Grade), verdict)
}

func gradeColor(g string) string {
	s := ui.Bold(" " + g + " ")
	switch g {
	case "A":
		return ui.Green(s)
	case "B":
		return ui.Green(s)
	case "C":
		return ui.Yellow(s)
	case "D":
		return ui.Orange(s)
	}
	return ui.Red(s)
}

type fgroup struct {
	f        model.Finding
	locs     []string
	tests    int
	baseline int
}

func repoBlock(w io.Writer, t *model.Target, width int, o TextOptions) {
	sub := ""
	if t.Stats != nil {
		sub = fmt.Sprintf("%d files", t.Stats.FilesScanned)
		if len(t.Stats.Ecosystems) > 0 {
			sub += " · " + strings.Join(t.Stats.Ecosystems, ", ")
		}
	}
	header(w, t.Name, sub, width)
	if t.Verdict == "ERROR" {
		fmt.Fprintln(w)
		for _, c := range t.Checks {
			fmt.Fprintf(w, "   %s  %s\n\n", ui.Red(ui.Glyph("fail")), ui.Red("Could not scan: "+c.Value))
		}
		return
	}
	fmt.Fprintln(w)

	if t.Stats != nil && len(t.Stats.ByAlgorithm) > 0 {
		var algs []string
		for a := range t.Stats.ByAlgorithm {
			if a != "" {
				algs = append(algs, a)
			}
		}
		sort.Slice(algs, func(i, j int) bool { return t.Stats.ByAlgorithm[algs[i]] > t.Stats.ByAlgorithm[algs[j]] })
		var parts []string
		for _, a := range algs {
			parts = append(parts, fmt.Sprintf("%s %s", ui.Bold(a), ui.Gray(fmt.Sprint(t.Stats.ByAlgorithm[a]))))
		}
		fmt.Fprintf(w, "   %s  %s\n\n", ui.Gray("quantum-vulnerable crypto:"), strings.Join(parts, ui.Gray("  ·  ")))
	}

	// Group findings by rule+title so 200 hits read as one line.
	var groups []*fgroup
	idx := map[string]*fgroup{}
	var good []model.Finding
	for _, f := range t.Findings {
		if f.Good {
			good = append(good, f)
			continue
		}
		key := f.RuleID + "|" + f.Title
		g, ok := idx[key]
		if !ok {
			g = &fgroup{f: f}
			idx[key] = g
			groups = append(groups, g)
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		g.locs = append(g.locs, loc)
		if f.Test {
			g.tests++
		}
		if f.Baseline {
			g.baseline++
		}
	}

	if len(groups) == 0 {
		fmt.Fprintf(w, "   %s  %s\n", ui.Green(ui.Glyph("pass")), ui.Green("No quantum-vulnerable cryptography found."))
	}
	max := o.MaxGroup
	if max == 0 {
		max = 25
	}
	if o.Verbose {
		max = 1 << 30
	}
	for i, g := range groups {
		if i >= max {
			fmt.Fprintf(w, "   %s\n", ui.Gray(fmt.Sprintf("… %d more finding types (use -v or --format json)", len(groups)-max)))
			break
		}
		f := g.f
		count := ""
		if len(g.locs) > 1 {
			count = ui.Gray(fmt.Sprintf(" ×%d", len(g.locs)))
		}
		tag := ""
		if g.tests == len(g.locs) {
			tag = ui.Gray(" [test]")
		}
		if g.baseline == len(g.locs) {
			tag += ui.Gray(" [baseline]")
		}
		title := ui.SanitizeLine(f.Title)
		left := fmt.Sprintf("   %s %s%s%s", ui.Badge(f.Severity.String()), ui.Bold(title), count, tag)
		loc := ui.SanitizeLine(g.locs[0])
		if len(g.locs) > 1 && !o.Verbose {
			loc += fmt.Sprintf(" +%d", len(g.locs)-1)
		}
		room := width - ui.VisibleLen(left) - 3
		if room >= 16 {
			fmt.Fprintf(w, "%s  %s\n", left, ui.Cyan(ui.Truncate(loc, room)))
		} else {
			fmt.Fprintf(w, "%s\n              %s\n", left, ui.Cyan(loc))
		}
		if f.Evidence != "" && !strings.HasPrefix(f.Evidence, "-----BEGIN") {
			fmt.Fprintf(w, "              %s\n", ui.Gray(ui.Truncate(ui.SanitizeLine(f.Evidence), width-16)))
		}
		if o.Verbose {
			for _, l := range g.locs[1:] {
				fmt.Fprintf(w, "              %s\n", ui.Cyan(ui.SanitizeLine(l)))
			}
		}
	}
	if len(good) > 0 {
		fmt.Fprintln(w)
		seen := map[string]bool{}
		for _, f := range good {
			if seen[f.Title] {
				continue
			}
			seen[f.Title] = true
			fmt.Fprintf(w, "   %s  %s %s\n", ui.Green(ui.Glyph("pass")), ui.Green(f.Title), ui.Gray(f.File))
		}
	}
	fmt.Fprintln(w)
	scoreLine(w, t)
}

func planBlock(w io.Writer, r *model.Report, width int) {
	if len(r.Plan) == 0 {
		ok := 0
		for _, t := range r.Targets {
			if t.Verdict != "ERROR" && t.Verdict != "UNREACHABLE" {
				ok++
			}
		}
		if ok == 0 {
			return // nothing was scanned, so there's nothing to plan
		}
		header(w, "Fix this first", "", width)
		fmt.Fprintf(w, "\n   %s  %s\n\n", ui.Green(ui.Glyph("pass")), ui.Green("Nothing urgent. You're ahead of the curve."))
		return
	}
	header(w, "Fix this first", fmt.Sprintf("%d steps, most urgent first", len(r.Plan)), width)
	fmt.Fprintln(w)
	textW := width - 9
	for _, s := range r.Plan {
		num := ui.Bold(fmt.Sprintf("%2d", s.Rank))
		occ := ""
		if s.Count > 1 {
			occ = ui.Gray(fmt.Sprintf("  %d places", s.Count))
		}
		fmt.Fprintf(w, "  %s  %s %s%s  %s\n", num, ui.Badge(s.Severity.String()), ui.Bold(s.Title), occ, ui.Gray("effort: "+s.Effort))
		for _, l := range ui.WrapText(s.Why, textW) {
			fmt.Fprintf(w, "      %s\n", l)
		}
		for i, l := range ui.WrapText(s.Action, textW-2) {
			if i == 0 {
				fmt.Fprintf(w, "      %s %s\n", ui.Green(ui.Glyph("arrow")), ui.Green(l))
			} else {
				fmt.Fprintf(w, "        %s\n", ui.Green(l))
			}
		}
		if len(s.Where) > 0 {
			where := ui.SanitizeLine(strings.Join(s.Where, ", "))
			if s.Count > len(s.Where) {
				where += fmt.Sprintf(" +%d more", s.Count-len(s.Where))
			}
			fmt.Fprintf(w, "      %s %s\n", ui.Gray("at"), ui.Cyan(ui.Truncate(where, textW-3)))
		}
		fmt.Fprintln(w)
	}
}

func summaryLine(w io.Writer, r *model.Report) {
	var parts []string
	for _, s := range []string{"critical", "high", "medium", "low"} {
		if n := r.Summary.BySeverity[s]; n > 0 {
			parts = append(parts, ui.SevColor(s, fmt.Sprintf("%d %s", n, s)))
		}
	}
	errs := 0
	for _, t := range r.Targets {
		if t.Verdict == "ERROR" || t.Verdict == "UNREACHABLE" {
			errs++
		}
	}
	if errs > 0 {
		parts = append(parts, ui.Red(fmt.Sprintf("%d target(s) could not be scanned", errs)))
	}
	if len(parts) == 0 {
		if r.Summary.InTests > 0 {
			parts = append(parts, ui.Green("no issues outside tests"))
		} else {
			parts = append(parts, ui.Green("no issues"))
		}
	}
	if r.Summary.InTests > 0 {
		parts = append(parts, ui.Gray(fmt.Sprintf("%d in tests", r.Summary.InTests)))
	}
	fmt.Fprintf(w, "  %s %s   %s %s\n", ui.Bold("Overall"), gradeColor(r.Summary.Grade)+ui.Bold(fmt.Sprintf(" %d/100", r.Summary.Score)),
		strings.Join(parts, ui.Gray(" · ")), ui.Gray("· --format json|sarif|md for machines"))
	fmt.Fprintf(w, "  %s\n\n", ui.Gray("Guidance: ONCD/NSA/CISA joint statement (Dec 2026), NIST IR 8547, CNSA 2.0, BSI TR-02102. Hybrid TLS groups per RFC 10024."))
}
