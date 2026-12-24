// Package probe defines what a probe is and keeps the registry of them. A probe
// looks at a target from the outside and reports Findings; it knows nothing
// about the gate or the report. Adding a probe is one file that implements
// Probe and calls Register in its init — nothing else changes (open/closed).
package probe

import (
	"context"
	"sort"

	"github.com/Amadeus-22/galah/internal/finding"
)

// Probe inspects one aspect of a target's externally visible posture. A probe
// returns an error only when it could not run at all (an unreachable host); a
// target that is simply well-configured returns no findings and no error.
type Probe interface {
	Name() string
	Probe(ctx context.Context, target string) ([]finding.Finding, error)
}

var registry = map[string]Probe{}

// Register adds a probe to the set run by All. It is called from probe inits, so
// the command never names the probes and a new one wires itself in.
func Register(p Probe) { registry[p.Name()] = p }

// All returns the registered probes, ordered by name for a stable run.
func All() []Probe {
	out := make([]Probe, 0, len(registry))
	for _, p := range registry {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}
