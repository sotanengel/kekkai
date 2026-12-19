# kekkai — agent instructions

kekkai is a vendor-neutral Rust CLI that generates a safe-by-default
harnessed AI-agent environment from desired-state declarations
(harness.yaml / boundary.yaml). Misconfigured permissions must fail at
plan time.

Test counts only go up. Do not reduce the number of tests, and do
not weaken or delete existing tests to make a change pass; if a test
itself is wrong, say so and why. Report the current counts from the
verification commands below instead of trusting a number written
here. Add tests as behavior grows.

If a work instruction is given for the session, follow it. If none is
given, follow only the invariants in this file. Session instructions
are not a file in the repository.

## Proxy

The egress proxy is the split design, and it is decided:

- General HTTPS is CONNECT passthrough. The proxy allows a host only
  when `:authority` is an exact declared `host:port` match. Anything
  else is 403, which must stay distinguishable from a connection
  failure.
- APIs that need a credential are redirected to an internal reverse
  proxy. The proxy overwrites the declared header and connects with TLS
  to a fixed upstream. Claude Code uses a raw `x-api-key`. Codex uses
  `authorization: Bearer`. A custom preset has no default header.
- TLS termination and CA distribution are not part of the design.
- FIX-101 (HTTPS to an allowed host did not connect) is fixed.

## DNS filter

CONNECT and inject resolution goes through a pinned Unbound.
`private-address` removes special-purpose answers before connect.
IPv6 is unused (`V4_ONLY`). The package version is a fixed default,
not `latest`, and changes only when the declaration changes. If
Unbound is down, allowed hosts fail closed.

The agent gets no general resolver: no Compose `dns` setting on the
agent or egress-proxy services, and Unbound's `access-control`
allows only the egress-proxy fixed address (`/32`). A query from
the agent for an arbitrary name must not reach upstream; encoded
DNS labels are an exfiltration channel even when connections are
blocked. The subnet and the fixed addresses are declared in the
manifest and shown in plan diffs.

## Invariants

- Defaults stay on the safe side. Unknown declaration fields are
  errors, never silently ignored.
- Credential values must never appear in generated artifacts. Every
  report includes a scan of all generated files for the dummy value
  used in the test run.
- Security-critical changes (proxy, credential injection, boundary
  judgement logic, declaration-schema defaults) require human review
  even when tests pass. Flag them explicitly; do not merge on green
  alone.
- Do not silently decide open design questions. State the decision
  and the reasoning separately, or stop and ask.
- A hole that could not be closed must be reported as unsupported,
  with the path and the condition. Do not leave it silent.

## Rust discipline

- Verify every new crate and API exists (`cargo search`, docs.rs, or
  the crate's official docs) before using it, and cite the evidence
  in the report. Invented crates/APIs are grounds for immediate
  rejection. Prefer dependencies already in Cargo.toml.
- No `unsafe` without explicit owner approval. Justify any new
  `clone()` in a hot or security-relevant path.
- External specs that may have changed since your knowledge cutoff
  (Envoy CONNECT config, Compose units, Anthropic `x-api-key` vs
  OpenAI Bearer headers, OTel env vars) must be checked against
  official docs via web search, with URLs cited. Do not write them
  from memory.

## Verification

Never claim completion before these pass; paste their exit codes and
test counts in the report:

```sh
cargo test --all-features --locked
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
```

Distinguish static checks from runtime proof. If an integration test
could not run (no normal Docker environment), report it as not run,
never as passed. Existing tests must not be weakened or deleted to
make a change pass; if a test itself is wrong, say so and why.

Work one item at a time: a failing test, then the fix, then green.
Do not batch several fixes and test only at the end.

## Report format (no omitted fields; write "none" where empty)

- Batch / items done, each with its acceptance test name
- Failing-before evidence for each item (test name + failure output)
- The three commands above: exit code and counts, pasted
- New crates/APIs used and how their existence was verified
- External specs checked, with URLs
- Dummy-credential scan result over all generated files
- Decisions made and their reasoning; questions left for a human
- Items needing human review (proxy / credential / boundary / defaults)
- Holes that remain open, reported as unsupported, with path and condition
- What was not run or not verified, and why
