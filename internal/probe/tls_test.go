package probe

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/Amadeus-22/galah/internal/finding"
)

func TestCheckTLS(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fresh := now.Add(365 * 24 * time.Hour)

	cases := []struct {
		name     string
		version  uint16
		notAfter time.Time
		wantN    int
		wantSev  finding.Severity
	}{
		{"modern and fresh", tls.VersionTLS13, fresh, 0, finding.Unknown},
		{"tls 1.2 is fine", tls.VersionTLS12, fresh, 0, finding.Unknown},
		{"weak version", tls.VersionTLS10, fresh, 1, finding.High},
		{"cert expiring soon", tls.VersionTLS13, now.Add(10 * 24 * time.Hour), 1, finding.High},
		{"cert expired", tls.VersionTLS13, now.Add(-time.Hour), 1, finding.Critical},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := checkTLS("example.com:443", c.version, c.notAfter, now)
			if len(got) != c.wantN {
				t.Fatalf("got %d findings, want %d: %+v", len(got), c.wantN, got)
			}
			if c.wantN == 1 && got[0].Severity != c.wantSev {
				t.Errorf("severity = %v, want %v", got[0].Severity, c.wantSev)
			}
		})
	}
}

func TestCheckTLSWeakAndExpiredBoth(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got := checkTLS("x:443", tls.VersionTLS11, now.Add(-time.Hour), now)
	if len(got) != 2 {
		t.Fatalf("weak version + expired cert should give 2 findings, got %+v", got)
	}
}

func TestHostPort(t *testing.T) {
	cases := map[string]string{
		"https://example.com":      "example.com:443",
		"example.com":              "example.com:443",
		"https://example.com:8443": "example.com:8443",
		"host:9000":                "host:9000",
	}
	for in, want := range cases {
		if got := hostPort(in); got != want {
			t.Errorf("hostPort(%q) = %q, want %q", in, got, want)
		}
	}
}
