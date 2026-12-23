package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/zkalinin41-png/pqc-scan/internal/model"
	"github.com/zkalinin41-png/pqc-scan/internal/ui"
)

// JSON writes the full report.
func JSON(w io.Writer, r *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// SARIF 2.1.0 output, for GitHub code scanning and other tools.
func SARIF(w io.Writer, r *model.Report) error {
	type msg struct {
		Text string `json:"text"`
	}
	type region struct {
		StartLine int `json:"startLine,omitempty"`
	}
	type artLoc struct {
		URI string `json:"uri"`
	}
	type physLoc struct {
		ArtifactLocation artLoc  `json:"artifactLocation"`
		Region           *region `json:"region,omitempty"`
	}
	type location struct {
		PhysicalLocation physLoc `json:"physicalLocation"`
	}
	type result struct {
		RuleID    string         `json:"ruleId"`
		Level     string         `json:"level"`
		Baseline  string         `json:"baselineState,omitempty"`
		Message   msg            `json:"message"`
		Locations []location     `json:"locations,omitempty"`
		Props     map[string]any `json:"properties,omitempty"`
	}
	type rule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription msg            `json:"shortDescription"`
		Help             msg            `json:"help"`
		Props            map[string]any `json:"properties"`
	}

	rules := map[string]rule{}
	var ruleOrder []string
	results := []result{} // SARIF requires an array, never null
	for _, t := range r.Targets {
		for _, f := range t.Findings {
			if f.Good {
				continue
			}
			if _, ok := rules[f.RuleID]; !ok {
				rules[f.RuleID] = rule{
					ID: f.RuleID, Name: f.RuleID, ShortDescription: msg{f.Title}, Help: msg{f.Fix},
					Props: map[string]any{"security-severity": secSeverity(f.Severity), "tags": []string{"security", "cryptography", "post-quantum"}},
				}
				ruleOrder = append(ruleOrder, f.RuleID)
			}
			res := result{RuleID: f.RuleID, Level: sarifLevel(f.Severity), Message: msg{strings.TrimSpace(f.Title + ". " + f.Detail)},
				Props: map[string]any{"threat": f.Threat, "algorithm": f.Algorithm, "target": t.Name}}
			if f.Test {
				res.Level = "note" // fixtures and negative tests shouldn't raise code-scanning errors
				res.Props["in_test_code"] = true
			}
			if f.Baseline {
				res.Baseline = "unchanged"
			}
			if t.Kind == "repo" && f.File != "" {
				l := location{PhysicalLocation: physLoc{ArtifactLocation: artLoc{URI: f.File}}}
				if f.Line > 0 {
					l.PhysicalLocation.Region = &region{StartLine: f.Line}
				}
				res.Locations = []location{l}
			} else {
				res.Message.Text = "[" + t.Name + "] " + res.Message.Text
			}
			results = append(results, res)
		}
	}
	rs := []rule{}
	for _, id := range ruleOrder {
		rs = append(rs, rules[id])
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "pqc-scan", "version": r.Version, "informationUri": "https://github.com/zkalinin41-png/pqc-scan", "rules": rs,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.Critical, model.High:
		return "error"
	case model.Medium:
		return "warning"
	}
	return "note"
}

func secSeverity(s model.Severity) string {
	return map[model.Severity]string{model.Critical: "9.5", model.High: "7.5", model.Medium: "5.0", model.Low: "3.0", model.Info: "0.0"}[s]
}

// mdCell sanitizes untrusted text for safe inclusion inside Markdown tables
// and headings (stripping control/ANSI escapes and escaping table/HTML delimiters).
func mdCell(s string) string {
	s = ui.SanitizeLine(s)
	r := strings.NewReplacer(
		"|", "\\|",
		"`", "\\`",
		"<", "&lt;",
		">", "&gt;",
	)
	return r.Replace(s)
}

// Markdown is handy for PR comments and $GITHUB_STEP_SUMMARY.
func Markdown(w io.Writer, r *model.Report) {
	p := func(format string, a ...any) { fmt.Fprintf(w, format, a...) }
	p("## pqc-scan: post-quantum readiness\n\n")
	p("**Overall: %s (%d/100)**", r.Summary.Grade, r.Summary.Score)
	for _, s := range []string{"critical", "high", "medium", "low"} {
		if n := r.Summary.BySeverity[s]; n > 0 {
			p(" · %d %s", n, s)
		}
	}
	p("\n\n| Target | Score | Verdict |\n|---|---|---|\n")
	for _, t := range r.Targets {
		p("| `%s` | %d/100 (%s) | %s |\n", mdCell(t.Name), t.Score, t.Grade, t.Verdict)
	}
	for _, t := range r.Targets {
		if (t.Kind == "domain" || t.Kind == "ssh") && len(t.Checks) > 0 {
			p("\n### %s\n\n| Check | Result |\n|---|---|\n", mdCell(t.Name))
			for _, c := range t.Checks {
				label := map[string]string{"pass": "PASS", "fail": "FAIL", "warn": "WARN"}[c.Status]
				if label == "" {
					label = "INFO"
				}
				p("| %s %s | %s |\n", label, mdCell(strings.TrimSpace(c.Name)), mdCell(c.Value))
			}
		}
	}
	if len(r.Plan) > 0 {
		p("\n### Fix this first\n\n")
		for _, s := range r.Plan {
			p("%d. **%s** `%s` (%d place(s), effort: %s)  \n   %s  \n   → %s\n", s.Rank, mdCell(s.Title), s.Severity, s.Count, s.Effort, mdCell(s.Why), mdCell(s.Action))
			if len(s.Where) > 0 {
				p("   <sub>%s</sub>\n", mdCell(strings.Join(s.Where, ", ")))
			}
		}
	}
	p("\n<sub>Generated by [pqc-scan](https://github.com/zkalinin41-png/pqc-scan) v%s</sub>\n", r.Version)
}
