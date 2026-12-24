package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/Amadeus-22/galah/internal/finding"
)

func init() { Register(tlsProbe{}) }

// certExpiryWarn is how close to expiry a certificate is flagged. Three weeks
// is enough lead time to renew before a gate starts failing in production.
const certExpiryWarn = 21 * 24 * time.Hour

// checkTLS is the judgement, pure so it is tested without dialing: a negotiated
// version below TLS 1.2 is high, an expired leaf is critical, one expiring
// within certExpiryWarn is high. A modern, fresh certificate yields nothing.
func checkTLS(target string, version uint16, leafNotAfter time.Time, now time.Time) []finding.Finding {
	var out []finding.Finding
	if version != 0 && version < tls.VersionTLS12 {
		out = append(out, finding.Finding{
			Probe: "tls", Check: "protocol", Severity: finding.High,
			Title: "weak TLS version negotiated", Target: target, Detail: tlsName(version),
		})
	}
	if !leafNotAfter.IsZero() {
		switch left := leafNotAfter.Sub(now); {
		case left < 0:
			out = append(out, finding.Finding{
				Probe: "tls", Check: "certificate", Severity: finding.Critical,
				Title: "certificate expired", Target: target,
				Detail: "expired " + leafNotAfter.Format("2006-01-02"),
			})
		case left < certExpiryWarn:
			out = append(out, finding.Finding{
				Probe: "tls", Check: "certificate", Severity: finding.High,
				Title: "certificate expiring soon", Target: target,
				Detail: fmt.Sprintf("expires %s (%d days)", leafNotAfter.Format("2006-01-02"), int(left.Hours()/24)),
			})
		}
	}
	return out
}

func tlsName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

type tlsProbe struct{}

func (tlsProbe) Name() string { return "tls" }

func (tlsProbe) Probe(ctx context.Context, target string) ([]finding.Finding, error) {
	host := hostPort(target)
	d := tls.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	cs := conn.(*tls.Conn).ConnectionState()
	var notAfter time.Time
	if len(cs.PeerCertificates) > 0 {
		notAfter = cs.PeerCertificates[0].NotAfter
	}
	return checkTLS(target, cs.Version, notAfter, time.Now()), nil
}

// hostPort turns a URL or bare host into host:port, defaulting to 443.
func hostPort(target string) string {
	host := target
	if u, err := url.Parse(target); err == nil && u.Host != "" {
		host = u.Host
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "443")
	}
	return host
}
