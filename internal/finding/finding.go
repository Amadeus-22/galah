// Package finding is the one shape every probe reports in. The TLS probe, the
// headers probe and any probe added later translate what they observe into a
// Finding, so the report and the gate never learn which probe produced what.
// It is the seam that keeps the probes orthogonal to everything downstream.
//
// galah (Hebrew: to uncover, to reveal) reveals a target's externally visible
// security posture; a Finding is one thing it uncovered.
package finding

import "strings"

// Severity orders findings from least to most urgent. Unknown sorts lowest so a
// probe that cannot classify a result never trips the gate by accident.
type Severity int

const (
	Unknown Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = map[Severity]string{
	Unknown:  "unknown",
	Low:      "low",
	Medium:   "medium",
	High:     "high",
	Critical: "critical",
}

// String gives the lowercase name used in output and on the command line.
func (s Severity) String() string {
	if name, ok := severityNames[s]; ok {
		return name
	}
	return "unknown"
}

// AtLeast reports whether s is as urgent as floor. A gate of "fail on high" is
// s.AtLeast(High), which is also true for Critical.
func (s Severity) AtLeast(floor Severity) bool { return s >= floor }

// MarshalJSON writes the severity as its name ("high"), not its ordinal, so the
// JSON reads the same as the counts map and the Python presenter shows words.
func (s Severity) MarshalJSON() ([]byte, error) {
	return []byte(`"` + s.String() + `"`), nil
}

// UnmarshalJSON accepts a severity name, keeping the JSON round-trippable.
func (s *Severity) UnmarshalJSON(b []byte) error {
	*s = ParseSeverity(strings.Trim(string(b), `"`))
	return nil
}

// ParseSeverity reads a severity name, case-insensitively. An empty or
// unrecognized value is Unknown, so callers treat "unset" and "unknown" alike.
func ParseSeverity(s string) Severity {
	for sev, name := range severityNames {
		if strings.EqualFold(s, name) {
			return sev
		}
	}
	return Unknown
}

// Finding is one thing a probe uncovered about the target: which probe saw it,
// the check it maps to, how urgent it is, and a human detail. Target is the
// host or URL the finding is about; Detail is free text (an observed header, a
// TLS version, a date) because probes do not share one coordinate system.
type Finding struct {
	Probe    string   `json:"probe"`
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Target   string   `json:"target"`
	Detail   string   `json:"detail,omitempty"`
}
