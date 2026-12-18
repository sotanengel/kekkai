# kekkai — agent instructions

kekkai is a vendor-neutral Rust CLI that generates a safe-by-default
harnessed AI-agent environment from desired-state declarations
(harness.yaml / boundary.yaml). Misconfigured permissions must fail at
plan time. Baseline: commit `b9bff1b`, 294 tests passing.

The detailed work plan is `kekkai-next-implementation.md` (Japanese,
authoritative). Work one batch at a time (§5.1–§5.4) and, within a
batch, close one item at a time: failing test first, then the fix,
then green. Never batch several fixes and test only at the end.

## Hard rules

- The proxy design (§4: CONNECT passthrough vs split vs TLS
  termination) is undecided. Do not choose or implement it, and do
  not touch FIX-101, until the owner decides. Compose unit conversion
  (§2.1) is independent and may proceed.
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

## Report format (no omitted fields; write "none" where empty)

- Batch / items done, each with its acceptance test name
- Failing-before evidence for each item (test name + failure output)
- The three commands above: exit code and counts, pasted
- New crates/APIs used and how their existence was verified
- External specs checked, with URLs
- Dummy-credential scan result over all generated files
- Decisions made and their reasoning; open questions left undecided
- Items needing human review (proxy / credential / boundary / defaults)
- What was not run or not verified, and why
