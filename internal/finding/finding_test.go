package finding

import (
	"encoding/json"
	"testing"
)

func TestSeverityJSONRoundTrip(t *testing.T) {
	b, err := json.Marshal(High)
	if err != nil || string(b) != `"high"` {
		t.Fatalf("Marshal(High) = %s, %v; want \"high\"", b, err)
	}
	var s Severity
	if err := json.Unmarshal([]byte(`"critical"`), &s); err != nil || s != Critical {
		t.Fatalf("Unmarshal = %v, %v; want Critical", s, err)
	}
}

func TestParseSeverity(t *testing.T) {
	cases := map[string]Severity{
		"critical": Critical, "CRITICAL": Critical, "High": High,
		"medium": Medium, "low": Low, "": Unknown, "bogus": Unknown,
	}
	for in, want := range cases {
		if got := ParseSeverity(in); got != want {
			t.Errorf("ParseSeverity(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestAtLeast(t *testing.T) {
	if !Critical.AtLeast(High) {
		t.Error("Critical should satisfy AtLeast(High)")
	}
	if Low.AtLeast(High) {
		t.Error("Low should not satisfy AtLeast(High)")
	}
}
