<h1 align="center">galah</h1>

<p align="center">Reveal a target's externally visible security posture — the way an attacker first sees it.</p>

<p align="center"><code>galah</code> (Hebrew: <em>to uncover, to reveal</em>) points a set of probes at a host or URL — TLS, security headers, and more to come — normalizes what it finds to one shape, and exits non-zero when a finding breaches your gate. It is the sibling of <a href="https://github.com/Amadeus-22/shomer">shomer</a>: shomer is the watchman inside CI; galah reveals the surface a service exposes to the outside.</p>

## Why

Every service should be checked from the outside before it ships — is TLS
modern, is the certificate about to expire, are the security response headers in
place. The questions are always the same; galah asks them in one command so the
answer is in the pipeline, not in someone's memory.

## How it is built

The parts are **orthogonal** — each knows only its own job:

| Part | Knows | Does not know |
|---|---|---|
| **probe** | how to inspect one aspect | the gate, the report |
| **gate** | severities | which probe saw what |
| **report** | findings | how they were found |

Adding a probe is **one file** implementing the `Probe` interface and calling
`Register` — nothing else changes (open/closed). The judgement in each probe is
a **pure function** (`checkHeaders`, `checkTLS`), so it is tested without a
network.

```
cmd/galah          the CLI — wiring only
internal/finding   the one normalized Finding shape (DRY)
internal/probe     the Probe interface + tls, headers probes
internal/report    text table + JSON summary (output is a separate concern)
report/            galah_report.py — presents the JSON as a Markdown PR report
docs/case-studies  real, reproducible exercises against authorized targets
```

## Run

```bash
go build ./cmd/galah
./galah -target example.com                 # fails if any high/critical exposure
./galah -target https://example.com -fail-on none -format json \
  | python3 report/galah_report.py          # Markdown report for a PR comment
```

Exit code is `1` when the gate is breached, `0` otherwise — ready for CI.

## Probes

| Probe | Checks |
|---|---|
| `tls` | protocol version (flags < TLS 1.2), certificate expiry (soon / expired) |
| `headers` | HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, server-version disclosure |

## Case studies

Real exercises against **authorized, deliberately vulnerable** targets — the
posture galah checks for, shown being broken and fixed:

- [OWASP Juice Shop — four classic web attacks](docs/case-studies/juice-shop-owasp.md)

## Roadmap (built up incrementally)

- [x] Core: Probe interface, TLS + headers probes, gate, text/JSON report, Python presenter
- [ ] More probes: DNS, open redirect, cookie flags
- [ ] SARIF output for GitHub code scanning
- [ ] Container image signed with cosign

## Tests

```bash
go test ./...                       # Go core
python3 -m unittest discover -s report   # Python presenter
```

No network is needed: each probe's judgement is a pure function driven by a
fixture.

## Ethics

galah makes one ordinary request and one TLS handshake — what a browser does.
Point it only at hosts you own or are authorized to test.
