<h1 align="center">galah</h1>

<p align="center"><em>Reveal a target's externally visible security posture — the way an attacker first sees it.</em></p>

<p align="center">
  <a href="https://github.com/Amadeus-22/galah/actions/workflows/ci.yml"><img src="https://github.com/Amadeus-22/galah/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://goreportcard.com/report/github.com/Amadeus-22/galah"><img src="https://goreportcard.com/badge/github.com/Amadeus-22/galah" alt="Go Report Card"></a>
  <img src="https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white" alt="Go 1.27">
  <img src="https://img.shields.io/badge/deps-0-success" alt="Zero dependencies">
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT">
</p>

<p align="center"><code>galah</code> (Hebrew: <em>to uncover, to reveal</em>) points a set of probes at a host or URL — TLS, security headers, and more to come — normalizes what it finds to one shape, and exits non-zero when a finding breaches your gate. It is the sibling of <a href="https://github.com/Amadeus-22/shomer">shomer</a>: shomer is the watchman inside CI; galah reveals the surface a service exposes to the outside.</p>

---

## The problem

Every service should be checked from the outside before it ships — is TLS
modern, is the certificate about to expire, are the security response headers in
place. The questions are always the same; galah asks them in one command so the
answer lives in the pipeline, not in someone's memory.

## Architecture

Each probe inspects one aspect and maps what it sees to a `Finding`. Nothing
downstream learns how the finding was gathered.

```mermaid
flowchart LR
  target([host / URL]) --> runner[runner]
  subgraph probes ["probes · one file each, self-registered"]
    direction TB
    tls[tls]
    headers[headers]
  end
  runner --> probes
  probes -->|Finding| runner
  runner -->|"[]Finding"| gate[gate · fail-on N]
  runner -->|"[]Finding"| report[report]
  gate --> code([exit 0 / 1])
  report --> out([text · JSON])
  out -. JSON .-> py([galah_report.py → PR comment])
```

| Package | Knows | Does **not** know |
|---|---|---|
| `probe` | how to inspect one aspect | the gate, the report |
| `gate` | severities | which probe saw what |
| `report` | findings | how they were found |

```
cmd/galah          the CLI — wiring only
internal/finding   the one normalized Finding (DRY)
internal/probe     the Probe interface + tls, headers
internal/report    text · JSON (output is a separate concern)
report/            galah_report.py — presents the JSON as a PR report
docs/case-studies  real exercises against authorized targets
```

## Design principles

- **Orthogonal** — the table above; probes, gate and report stay decoupled.
- **Open/closed** — a new probe is *one file* implementing `Probe` + `Register`.
- **Pure judgement** — `checkTLS` and `checkHeaders` are pure functions; the network dial is thin and separate, so the logic is tested without a network.
- **One source of truth for severity** — Go decides pass/fail; Python only presents.
- **Zero dependencies** — standard library only.

## Run

```bash
go build ./cmd/galah
./galah -target example.com                 # fails on any high/critical exposure
./galah -target https://example.com -fail-on none -format json \
  | python3 report/galah_report.py          # Markdown report for a PR comment
```

Exit code is `1` when the gate is breached, `0` otherwise.

## Probes

| Probe | Checks |
|---|---|
| `tls` | protocol version (flags &lt; TLS 1.2), certificate expiry (soon / expired) |
| `headers` | HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, server-version disclosure |

## Part of a suite

galah is one layer. [shomer](https://github.com/Amadeus-22/shomer) is the CI
gate for code, deps and secrets; [mishmar](https://github.com/Amadeus-22/mishmar)
orchestrates the whole suite under one gate.

## Case studies

Real exercises against **authorized, deliberately vulnerable** targets — the
posture galah checks for, shown being broken and fixed:

- [OWASP Juice Shop — four classic web attacks](docs/case-studies/juice-shop-owasp.md)

## Roadmap

- [x] Core — Probe interface, TLS + headers probes, gate, text/JSON, Python presenter
- [ ] More probes — DNS, open redirect, cookie flags
- [ ] SARIF output for GitHub code scanning
- [ ] Container image signed with cosign

## Tests

```bash
go test ./...                              # Go core
python3 -m unittest discover -s report     # presenter
```

## Ethics

galah makes one ordinary request and one TLS handshake — what a browser does.
Point it only at hosts you own or are authorized to test.
