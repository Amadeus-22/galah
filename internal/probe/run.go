package probe

import (
	"context"
	"sort"

	"github.com/Amadeus-22/galah/internal/finding"
)

// Result is everything a run produced: the findings (most severe first) and,
// per probe, any error that stopped it from running. A probe that errors does
// not sink the run — the others still report.
type Result struct {
	Findings []finding.Finding
	Errors   map[string]error
}

// Run executes every probe against target and aggregates the results. Probes
// run one after another: there are only a handful and each is a single network
// round-trip, so the ordering cost of concurrency is not worth its complexity.
func Run(ctx context.Context, probes []Probe, target string) Result {
	res := Result{Errors: map[string]error{}}
	for _, p := range probes {
		found, err := p.Probe(ctx, target)
		if err != nil {
			res.Errors[p.Name()] = err
			continue
		}
		res.Findings = append(res.Findings, found...)
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		return res.Findings[i].Severity > res.Findings[j].Severity
	})
	if len(res.Errors) == 0 {
		res.Errors = nil
	}
	return res
}
