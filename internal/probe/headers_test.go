package probe

import (
	"net/http"
	"testing"

	"github.com/Amadeus-22/galah/internal/finding"
)

func TestCheckHeadersFlagsMissing(t *testing.T) {
	// A bare response: every expected header is absent.
	got := checkHeaders("https://x", http.Header{})
	if len(got) != len(expectedHeaders) {
		t.Fatalf("got %d findings, want %d (one per missing header)", len(got), len(expectedHeaders))
	}
	for _, f := range got {
		if f.Probe != "headers" || f.Target != "https://x" {
			t.Errorf("unexpected finding shape: %+v", f)
		}
	}
}

func TestCheckHeadersCleanWhenAllPresent(t *testing.T) {
	h := http.Header{}
	for _, sh := range expectedHeaders {
		h.Set(sh.name, "set")
	}
	if got := checkHeaders("https://x", h); len(got) != 0 {
		t.Errorf("fully configured target should yield no findings, got %+v", got)
	}
}

func TestCheckHeadersServerVersionDisclosure(t *testing.T) {
	h := http.Header{}
	for _, sh := range expectedHeaders {
		h.Set(sh.name, "set")
	}
	h.Set("Server", "nginx/1.25.3")
	got := checkHeaders("https://x", h)
	if len(got) != 1 || got[0].Check != "Server" || got[0].Severity != finding.Low {
		t.Fatalf("expected one low Server finding, got %+v", got)
	}
	// A Server header with no version is not flagged.
	h.Set("Server", "cloudflare")
	if got := checkHeaders("https://x", h); len(got) != 0 {
		t.Errorf("versionless Server should not be flagged, got %+v", got)
	}
}
