package probe

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/Amadeus-22/galah/internal/finding"
)

func init() { Register(headersProbe{}) }

// securityHeader is one response header galah expects and the severity of it
// being absent. The severities follow the usual DevSecOps weighting: transport
// and content-injection defenses matter more than the hardening niceties.
type securityHeader struct {
	name     string
	severity finding.Severity
	title    string
}

var expectedHeaders = []securityHeader{
	{"Strict-Transport-Security", finding.Medium, "HSTS not set (allows protocol downgrade)"},
	{"Content-Security-Policy", finding.Medium, "no Content-Security-Policy (XSS mitigation missing)"},
	{"X-Content-Type-Options", finding.Low, "missing X-Content-Type-Options: nosniff"},
	{"X-Frame-Options", finding.Low, "missing X-Frame-Options (clickjacking)"},
	{"Referrer-Policy", finding.Low, "no Referrer-Policy"},
	{"Permissions-Policy", finding.Low, "no Permissions-Policy"},
}

// checkHeaders is the whole judgement, kept pure so it is tested without a
// network: a header absent from h yields a finding; a Server header that leaks
// a version yields a low one. A well-configured target yields nothing.
func checkHeaders(target string, h http.Header) []finding.Finding {
	var out []finding.Finding
	for _, sh := range expectedHeaders {
		if h.Get(sh.name) == "" {
			out = append(out, finding.Finding{
				Probe: "headers", Check: sh.name, Severity: sh.severity,
				Title: sh.title, Target: target,
			})
		}
	}
	if server := h.Get("Server"); server != "" && strings.ContainsAny(server, "0123456789") {
		out = append(out, finding.Finding{
			Probe: "headers", Check: "Server", Severity: finding.Low,
			Title: "server software/version disclosed", Target: target, Detail: server,
		})
	}
	return out
}

type headersProbe struct{}

func (headersProbe) Name() string { return "headers" }

func (headersProbe) Probe(ctx context.Context, target string) ([]finding.Finding, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return checkHeaders(target, resp.Header), nil
}
