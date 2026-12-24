// Command galah reveals a target's externally visible security posture: it runs
// the registered probes (TLS, security headers, …) against a host or URL,
// prints what it uncovers, and exits non-zero when a finding breaches the gate
// so CI can fail. It wires the packages together and owns no probing logic.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Amadeus-22/galah/internal/finding"
	"github.com/Amadeus-22/galah/internal/probe"
	"github.com/Amadeus-22/galah/internal/report"
)

func main() {
	target := flag.String("target", "", "host or URL to inspect (e.g. example.com or https://example.com)")
	failOn := flag.String("fail-on", "high", "lowest severity that fails: low|medium|high|critical, or none")
	format := flag.String("format", "text", "output format: text|json")
	flag.Parse()

	if *target == "" {
		fmt.Fprintln(os.Stderr, "galah: -target is required")
		os.Exit(2)
	}
	url := normalizeTarget(*target)

	floor := finding.ParseSeverity(*failOn)
	if *failOn == "none" {
		floor = finding.Unknown + 100 // nothing reaches it
	}

	res := probe.Run(context.Background(), probe.All(), url)
	failed := false
	for _, f := range res.Findings {
		if f.Severity.AtLeast(floor) {
			failed = true
			break
		}
	}
	summary := report.Build(url, res, failed)

	switch *format {
	case "json":
		if err := report.JSON(os.Stdout, summary); err != nil {
			fmt.Fprintln(os.Stderr, "galah:", err)
			os.Exit(2)
		}
	default:
		report.Text(os.Stdout, summary)
	}

	if failed {
		os.Exit(1)
	}
}

// normalizeTarget gives the probes a URL to work from: a bare host becomes
// https, since galah inspects the secure surface by default.
func normalizeTarget(t string) string {
	if strings.Contains(t, "://") {
		return t
	}
	return "https://" + t
}
