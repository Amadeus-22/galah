// Package report turns a run into output: a JSON summary (for the Python
// presenter and for history) and a short text table (for the terminal and the
// CI log). Output is deliberately separate from probing and the gate: a new
// format is a new function here, nothing upstream changes.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/Amadeus-22/galah/internal/finding"
	"github.com/Amadeus-22/galah/internal/probe"
)

// Summary is the JSON galah emits. Counts are by severity name so a reader (the
// Python presenter, a dashboard) needs no knowledge of the severity ordering.
type Summary struct {
	Target   string            `json:"target"`
	Total    int               `json:"total"`
	Counts   map[string]int    `json:"counts"`
	Failed   bool              `json:"failed"`
	Errors   map[string]string `json:"errors,omitempty"`
	Findings []finding.Finding `json:"findings"`
}

// Build assembles a Summary from a run and the gate outcome.
func Build(target string, res probe.Result, failed bool) Summary {
	counts := map[string]int{}
	for _, f := range res.Findings {
		counts[f.Severity.String()]++
	}
	errs := map[string]string{}
	for name, err := range res.Errors {
		errs[name] = err.Error()
	}
	if len(errs) == 0 {
		errs = nil
	}
	return Summary{
		Target:   target,
		Total:    len(res.Findings),
		Counts:   counts,
		Failed:   failed,
		Errors:   errs,
		Findings: res.Findings,
	}
}

// JSON writes the summary as indented JSON.
func JSON(w io.Writer, s Summary) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s)
}

// Text writes a short human summary: the severity tally, then one line per
// finding, most severe first.
func Text(w io.Writer, s Summary) {
	fmt.Fprintf(w, "galah: %d exposure(s) for %s\n", s.Total, s.Target)
	for _, sev := range severityOrder(s.Counts) {
		fmt.Fprintf(w, "  %-9s %d\n", sev, s.Counts[sev])
	}
	for _, f := range s.Findings {
		detail := f.Detail
		if detail != "" {
			detail = " — " + detail
		}
		fmt.Fprintf(w, "  [%-8s] %-8s %s%s\n", f.Severity, f.Probe, f.Title, detail)
	}
	for name, msg := range s.Errors {
		fmt.Fprintf(w, "  probe %s could not run: %s\n", name, msg)
	}
	if s.Failed {
		fmt.Fprintln(w, "RESULT: FAIL (gate breached)")
	} else {
		fmt.Fprintln(w, "RESULT: PASS")
	}
}

func severityOrder(counts map[string]int) []string {
	order := []string{"critical", "high", "medium", "low", "unknown"}
	var out []string
	for _, s := range order {
		if _, ok := counts[s]; ok {
			out = append(out, s)
		}
	}
	var extra []string
	for name := range counts {
		if _, ok := indexOf(order, name); !ok {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

func indexOf(ss []string, want string) (int, bool) {
	for i, s := range ss {
		if s == want {
			return i, true
		}
	}
	return 0, false
}
