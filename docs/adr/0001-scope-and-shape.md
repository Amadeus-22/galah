# 0001 — Scope and shape

## Context
Before shipping, a service should be looked at the way an attacker first sees
it: from the outside. The same questions recur for every host — is TLS modern,
does the certificate expire soon, are the security response headers in place —
but checking them by hand, per host, does not scale and is easy to forget.

## Decision
galah (Hebrew: *to uncover, to reveal*) is one binary that points a set of
**probes** at a target and reports what it uncovers, normalized to a single
`Finding`, with one gate ("fail on severity N"). The parts are orthogonal:

- a **probe** inspects one aspect from the outside (TLS, headers, …) and maps
  what it sees to `Finding`; it knows nothing about the gate or the report;
- the **gate** sees only severities; it knows nothing about which probe saw what;
- the **report** sees only findings; it knows nothing about how they were found.

Adding a probe is one file implementing `Probe` and calling `Register`. The
judgement in each probe is a pure function (`checkHeaders`, `checkTLS`) so it is
tested without a network.

## Consequences
- The Go side probes and decides pass/fail; the Python presenter only renders
  (DRY). It is the sibling of shomer: shomer is the watchman inside CI, galah
  reveals the surface the service exposes.
- The case studies under `docs/case-studies/` are real, reproducible exercises
  against authorized targets — the posture galah checks for, shown being broken.
- More probes (DNS, open redirect, cookie flags) and a signed container image
  are later increments; the shape above does not change to accommodate them.
