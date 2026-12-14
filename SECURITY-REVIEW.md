# Security review summary

Review date: 2026-12-13.

Audited revision: [`89195777a0c9267608dd7e615bbab864bcc2ab51`](https://github.com/mayberryjp/veth-manager/tree/89195777a0c9267608dd7e615bbab864bcc2ab51).

## Scope and outcome

The audit reviewed 84 source, test, build and deployment files individually,
one primary file at a time. It produced 60 GitHub issues: 26 test-quality,
14 reliability, 10 correctness, five security, three performance and two feature
recommendations. Findings were not required for every file.

This document covers the five confirmed security findings. All are conditional
and rated medium severity with confidence 9/10. No critical or high-severity
vulnerability was confirmed. No fixes are included in this summary commit.
Other recommendations are tracked in the
[repository issues](https://github.com/mayberryjp/veth-manager/issues).

Line references below describe the audited revision.

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | [firewall.go](internal/flow/firewall.go#L150) | 150-153 | Drop-log overflow can block permission removal | 9/10 |
| 2 | 🟡 MEDIUM | [meter_linux.go](internal/flow/meter_linux.go#L195) | 195-197 | Earlier TCX programs can skip enforcement | 9/10 |
| 3 | 🟡 MEDIUM | [links.go](links.go#L131) | 131-133 | Peer matching does not bind network namespaces | 9/10 |
| 4 | 🟡 MEDIUM | [main.go](main.go#L98) | 98-100, 331-332 | vnStat failures can detach healthy firewall hooks | 9/10 |
| 5 | 🟡 MEDIUM | [release.yml](.github/workflows/release.yml#L66) | 66-69 | Old release compiler permits conditional TLS impersonation | 9/10 |

## 1. Drop-log failures can block rule removal

Tracking: [#22](https://github.com/mayberryjp/veth-manager/issues/22).

The live updater skips policy replacement when draining old drop logs reports
an error:

```go
if err := s.logDrops(o); err != nil {
    errs = append(errs, fmt.Errorf("drain firewall %s before reload: %w", o.iface.Name, err))
    continue
}
```

With an enforcing firewall, live Sando polling and an existing allowance being
removed, a workload generating enough logged denials on the same active veth
can cause fresh ring losses on successive reload attempts. The old allowance
remains usable. One burst does not permanently block updates: loss errors are
consumed, and quiet retries can succeed. Existing denials remain enforced.

Report telemetry failures separately while still attempting validated policy
replacement and generation advancement. Preserve generation-aware log decoding.
A focused temporary Go overlay exercised the actual updater with valid drops
plus an overflow error; no replacement occurred and generation remained one.
The regression should require replacement while still reporting the error.

## 2. TCX attachment order can bypass enforcement

Tracking: [#28](https://github.com/mayberryjp/veth-manager/issues/28).

The attachment has no explicit anchor:

```go
hook, err := link.AttachTCX(link.TCXOptions{
    Interface: iface.Index, Program: m.collection.Programs[program], Attach: direction,
})
```

The pinned dependency and supported Linux implementation append it after
existing TCX programs. If a previously attached program returns `TCX_PASS`
instead of `TCX_NEXT`, traversal ends before this firewall evaluates or captures
that packet.

Enforcement must be enabled for the affected direction, and a suitable TCX
program must already exist on that veth. Installing it requires host privilege;
sending matching traffic afterward does not. No evidence established that the
default deployment has such a program. Legacy TC alone is not this condition,
and independent firewalls may still block traffic.

Use `Anchor: link.Head()` for both hooks. Allowed packets return `TCX_NEXT`,
preserving later classifiers. This does not protect against a privileged actor
subsequently changing the chain. Validate with a preattached PASS classifier
and real packet traversal in an isolated namespace, not only program test-run.
Verification here was source-based.

## 3. Veth matching can select another container's interface

Tracking: [#33](https://github.com/mayberryjp/veth-manager/issues/33).

The peer matcher relies on reciprocal numeric indexes and the bridge:

```go
if h.Index == in.Peer && h.Peer == in.Index && h.Info.Kind == "veth" && h.Master == bridge {
    matches = append(matches, h)
}
```

Indexes are namespace-local. A compromised container with its own
`CAP_NET_ADMIN`, a previously assigned valid naming label and enabled renaming
can construct a local pair matching another host pair's indexes and the
Docker-recorded endpoint MAC. Matching victim indexes must be known or guessed.
No host or Docker access is required for the local link operations.

The daemon can then rename the unrelated host interface; primary-repair can
briefly bounce it. This does not establish access to victim packets, an
authentication bypass or remote code execution.

Resolve the expected container namespace using its namespace FD and host-side
`RTM_GETNSID`, and require the host peer to belong to it before selection and
mutation. Do not compare namespace-relative NSID values from different views.
A temporary Go overlay of the actual matcher selected an unrelated host
`veth_victim` from a container-local reciprocal pair. Chosen-index feasibility
was checked statically; no live attack was performed.

## 4. vnStat errors can remove firewall protection

Tracking: [#37](https://github.com/mayberryjp/veth-manager/issues/37).

Monitoring eligibility excludes every status outside the verified set:

```go
if m.Namespace != "host" || m.IfIndex <= 0 ||
    (m.Status != "applied" && m.Status != "unchanged" && m.Status != "monitored") {
    continue
}
```

[vnstat.go](vnstat.go#L55) changes a verified `monitored` mapping to `error` on
statistics failure. Synchronizing the filtered snapshot then detaches its TCX
links. The independent firewall is therefore removed while vnStat remains
unavailable.

This requires active vnStat integration and enforcing firewall attachments on
an affected monitored endpoint, typically with renaming disabled. No
unprivileged way to cause the vnStat fault was established. During an
independently occurring fault, otherwise forbidden traffic can bypass this
firewall.

Keep identity-verification status separate from `VNStatStatus` and
`VNStatError`. Do not broadly admit `error` mappings, which can represent
genuinely unverified endpoints. An actual vnStat/filter overlay reproduced zero
selected interfaces after a statistics-only failure; its network-error control
remained excluded. TCX detachment was verified by source tracing.

## 5. Release compiler contains a TLS verification vulnerability

Tracking: [#60](https://github.com/mayberryjp/veth-manager/issues/60).

Both compiler setup steps derive the compiler from the language-floor file:

```yaml
- uses: actions/setup-go@v5
  with:
    go-version-file: go.mod
    cache: false
```

The checksum-verified v0.1.15 Linux binary's BuildInfo records Go 1.23.12 and
the exact audited revision. That compiler contains
[GO-2025-4175 / CVE-2025-61727](https://vuln.go.dev/ID/GO-2025-4175.json):
wildcard certificate SANs can bypass excluded-subdomain constraints.

An attacker must intercept an HTTPS drop collector's traffic and possess a
valid wildcard certificate issued through an already-trusted constrained CA
that excludes the collector hostname. The incorrect acceptance permits
collector impersonation and disclosure of the configured bearer token.
An arbitrary self-signed certificate is not sufficient. Redirect rejection
does not protect the initial TLS handshake.

Select a maintained patched compiler explicitly for test and release builds,
such as Go 1.27.5 at review time, while retaining the Go 1.23 language floor if
minimum-version compatibility is required. Rebuild release assets and verify
their BuildInfo. Compiler selection, the normal HTTPS certificate-verification
path and bearer-header use were verified; no live TLS attack was performed.

## Validation and limitations

- Local Go unit tests and vet passed with Go 1.27.5.
- Linux-specific vet, Linux amd64 test compilation and Linux arm64 compilation
  passed.
- All eight shell scripts passed syntax checks; mocked installer tests passed.
- Existing [Linux CI for the audited revision](https://github.com/mayberryjp/veth-manager/actions/runs/49045475224)
  passed race tests, isolated kernel/network integration and packaging checks.
  Those existing checks do not disprove the reported gaps.
- Focused temporary Go overlays reproduced several findings without modifying
  tracked source. Their expected regression failures were kept distinct from
  passing baseline tests.
- Published binary metadata and official Go vulnerability data were checked.
  Scanner call graphs are conservative: not every reported advisory is an
  exploitable project vulnerability. Trusted embedded BTF input and synthetic
  interface call paths were not treated as proof of attacks.
- No production networking, package installation, service restart, host-clock
  manipulation, packet flood or live exploitation was performed. Conditional
  risks and recommended isolated regression checks remain explicit above.
