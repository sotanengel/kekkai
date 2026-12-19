# kekkai

Declare the environment an AI agent runs in. kekkai checks the
declaration before anything runs, then generates the environment
that enforces it.

You write one YAML file: which hosts the agent can connect to, which
tools it can run, which credentials it may use, what needs human
approval. `kekkai plan` compares that declaration against the last
applied state and fails on permission mistakes — over-broad egress,
unpinned tools, missing resource limits, irreversible tools without
approval, credentials with admin-like scopes. The mistake surfaces as
a plan error naming the rule and the line to fix, while nothing has
run yet. Only a declaration that passes plan gets turned into
container and proxy configuration.

The starting point is closed. Nothing is reachable, runnable, or
usable until the declaration opens it, in writing, one hole at a
time. That is the default-deny part, and it is also the name: 結界
(kekkai), a barrier that lets declared traffic through and keeps
everything else out.

The declaration describes an agent environment, not a particular
kind of agent. A coding agent is one case; an agent that reads
documents, calls internal APIs, or runs scheduled jobs declares the
same things — hosts, tools, credentials, approvals — and gets the
same checks. The built-in tool presets today cover Claude Code and
Codex, because those are the tools with base-URL replacement to
preset; the declaration and the generated environment are not
limited to them.

kekkai is vendor-neutral. It generates Docker Compose, Envoy, and
Unbound configuration from your declaration instead of tying you to
one model provider's managed sandbox, so the declaration is not
rewritten when you change tools or model providers.

Because the declaration is the single source the environment is
generated from, the enforcement follows from it:

- **Unapproved destinations do not connect.** General HTTPS goes
  through a CONNECT proxy that allows only an exact declared
  `host:port` match. A missing port defaults to 443. Everything else
  gets a 403, which is distinguishable from a connection failure, so
  you can tell "blocked by policy" apart from "network is down".
- **The agent never sees your API key** when the credential uses a
  Claude Code or Codex preset. The key stays in an internal proxy.
  The agent sends requests with a placeholder; the proxy swaps in
  the real credential and forwards to the fixed upstream. A prompt
  injection that talks the agent into printing its environment gets
  a placeholder, not a key.
- **DNS cannot be used to sneak inside.** Name resolution goes
  through a pinned Unbound that strips private, loopback, link-local,
  and cloud-metadata addresses from answers before connecting. An
  allowed hostname that resolves to `169.254.169.254` does not reach
  the metadata endpoint. The agent itself gets no general resolver,
  so encoded DNS queries cannot be used as an exfiltration channel
  either.
- **Approvals leave a record.** When a tool needs human approval, the
  record binds the approval to the exact effect (arguments hashed,
  never stored raw). A rejected action stays rejected across
  restore; an approved action runs exactly once, and only if it
  starts before its deadline. Completion after that deadline is
  accepted when the start was in time.

## Install

kekkai is distributed with Homebrew on macOS and Linux. This
repository is the tap; it is not named `homebrew-kekkai`, so the tap
command must include the clone URL.

```sh
brew tap sotanengel/kekkai https://github.com/sotanengel/kekkai
brew install sotanengel/kekkai/kekkai
```

The formula builds from source, so the first install needs a Rust
toolchain (Homebrew provides it) and takes a few minutes. Upgrade
with `brew upgrade sotanengel/kekkai/kekkai`.

On current Homebrew, `brew install sotanengel/kekkai/kekkai` trusts
only that formula.

## Quick start

```sh
kekkai init          # scaffold harness.yaml with safe defaults
$EDITOR harness.yaml # declare hosts, tools, credentials, approvals
kekkai plan          # check the declaration; fails on over-broad permissions
kekkai verify        # policy tests, injection mock tests, eval hook
kekkai apply         # write the generated environment
kekkai status        # applied version and drift
```

`plan` is where most mistakes surface. Example: declaring an
irreversible tool without approval fails the plan with the rule ID,
the place in the file, and how to fix it. Nothing has run yet at
that point.

Use-case declarations live in [`examples/`](examples/). Each directory
has the YAML and a short note of what that declaration allows and
what it does not. Copy an example; do not paste it back into this
README.

## What a declaration looks like

Excerpt from a working manifest (full example in
`tests/fixtures/safe.yaml`):

```yaml
apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: doc-summarizer

runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    cpu: "1"
    memory: 2Gi
    timeout: 30m
  network:
    egress:
      - host: api.anthropic.com
        port: 443
        purpose: model-api
    dns: restricted

credentials:
  - name: anthropic-api-key
    source: env
    env: ANTHROPIC_API_KEY
    scope: model-api
    lifetime: session
    inject: egress-proxy   # key stays in the proxy, not the agent
    preset: claude-code

approvals:
  default: required-for-irreversible
  approvers: ["team:platform"]
  timeout: 24h
```

Every egress host needs a purpose. A credential may omit `inject`;
the default is `egress-proxy`. `inject: egress-proxy` requires a
`preset`. Unknown fields are errors, not silently ignored, so a typo
cannot quietly widen what the agent may do.

The field reference is [`docs/manifest.md`](docs/manifest.md).
The rule reference is [`docs/rules.md`](docs/rules.md).
JSON Schema for the two declaration files lives in
[`schemas/harness.schema.json`](schemas/harness.schema.json) and
[`schemas/boundary.schema.json`](schemas/boundary.schema.json).
`kekkai init` writes a `yaml-language-server` modeline at the top of
each generated file so editors can complete and flag unknown keys.
The schema covers structure: keys, types, enums, and conditional
fields. It does not replace `kekkai validate` or `kekkai plan`.
Those commands remain the authority, including unique names,
interpolation, unit formats, and permission rules.

## How enforcement works

Two proxy paths, chosen per destination:

1. **General HTTPS** is CONNECT passthrough. The proxy checks the
   `:authority` against your declared `host:port` pairs and tunnels
   TLS without decrypting it. No CA to distribute, no plaintext in
   the proxy.
2. **Credential-bearing APIs** are redirected to an internal reverse
   proxy via base-URL replacement (Claude Code:
   `ANTHROPIC_BASE_URL`; Codex: agent-home `config.toml`). The proxy
   strips known key headers, injects the declared one, and connects
   with TLS to the fixed upstream. The injection port is not
   published to the host.

Name resolution for both paths goes through a pinned Unbound with
`private-address` filtering. If Unbound is down, allowed hosts fail
closed rather than resolving around the filter.

## What kekkai does not do

Honest limits, so you can judge the fit:

- **It generates and checks; it does not run your agent.** kekkai
  writes Compose/Envoy/Unbound configuration and validates
  declarations. Starting containers is your runtime's job. `status`
  reports applied files (`file_only`), not running containers.
  `--detailed-exitcode` makes file drift exit 1; without the flag,
  drift still exits 0. Exit code 3 remains reserved.
- **A hostname that resolves to a public IP is allowed.** The DNS
  filter removes special-purpose addresses; it cannot tell that a
  public address is the "wrong" one. Literal-IP connections and
  direct TCP outside the proxy paths are declared unsupported in the
  generated artifacts, not silently assumed safe.
- **A 503 is not a policy verdict.** Unbound being down fails closed
  with 503, and that response cannot be told apart from an upstream
  failure. A 403 remains distinguishable from a connection failure.
- **Agent name lookup that never goes through the proxy** depends on
  the agent sitting only on an internal network, and on Docker
  Engine 25.0.5 or newer not forwarding embedded DNS from that
  network ([CVE-2024-29018](https://nvd.nist.gov/vuln/detail/cve-2024-29018)).
  Older engines can still send that query out.
- **Envoy 1.40.2 can skip upstream RBAC on an extra Happy Eyeballs
  address** outside the special-purpose range
  ([envoy#48779](https://github.com/envoyproxy/envoy/issues/48779)).
  That path is unsupported.
- **Gemini CLI is excluded from credential injection in v1.** Its
  base URL must be HTTPS outside localhost, which the internal
  reverse proxy does not provide. A declaration that asks for it
  stops at plan time instead of generating something broken. Use
  `inject: env` or leave it out.
- **The built-in injection suite is a deterministic mock.** It does
  not measure a real model's resistance. That stays with your
  `verification.eval.command` hook. `verify --suite eval` fails when
  that hook is not defined. kekkai does not guarantee that a model
  will resist injection; it guarantees that a fooled agent can only
  reach what the declaration opened.
- **`verify --suite eval` runs a command from the manifest.** Do not
  run verify on untrusted manifests without reviewing that command.
- **Credential scope text is free-form.** kekkai warns about
  credentials in manifests and broad scopes (`admin`, `superuser`,
  `full-access`, and similar words). Boundary scope inclusion is the
  control that holds. kekkai does not check that a credential is
  rotated or that the provider will accept it.
- **Complete static analysis is a backstop, not a sandbox.** Shell
  and interpreter checks (`HARNESS-E011`) reject wrappers (`env`,
  `command`, `exec`, `timeout`, `nice`, `setsid`, `nohup`, `stdbuf`,
  `xargs`, `find -exec`, `busybox`) when the next command is a shell
  or an inline interpreter (`python -c`, `deno eval`, `php -r`,
  `lua -e`, `osascript -e`, `powershell -Command`), and a few known
  escape utilities (`curl`, `wget`, `sed` execute, `vim -c`,
  `git -c core.pager`, `make -f -`, `tar --to-command`, `ssh`,
  `nc -e`, `socat EXEC`). A renamed binary, a new flag, or a script
  that is not in that list still passes. The boundary and the
  container sandbox are the controls that hold. A normal MCP launch
  such as `["doc-search-mcp", "--readonly"]` is allowed.
- **The declaration being operationally correct is not guaranteed.**
  Checks look for internal contradiction and dangerous shape, not
  for whether the business decision is right. Cost-limit enforcement
  is runtime-dependent; kekkai requires the declaration and writes
  it into generated artifacts. Compromise of the host OS or the
  Docker daemon is out of scope. An approver judging the request
  correctly is not guaranteed.

## Commands

### Command Flow

The typical workflow is:

```
kekkai init → kekkai plan → kekkai verify → kekkai apply → kekkai status → (kekkai rollback)
```

1. **init**: Generate a secure-by-default manifest template
2. **plan**: Preview changes and run lint rules
3. **verify**: Run policy/injection tests and eval hooks
4. **apply**: Write the release artifacts
5. **status**: Check the current applied version and drift
6. **rollback**: Revert to a previous version

### `kekkai init`

```sh
kekkai init
kekkai init ./my-agent
kekkai init --name my-agent --backend docker
kekkai init --force  # Overwrite existing harness.yaml
```

Scaffolds a default-deny project layout with a secure manifest template.

### `kekkai plan`

```sh
kekkai plan
kekkai plan --file path/to/harness.yaml
kekkai plan --format json
kekkai plan --out plan.json
kekkai plan --detailed-exitcode
```

Compares the declaration with the last applied state (`.harness/state.json`),
lists capability changes, and runs the same in-manifest rules as `validate`.
On success it writes a plan record under `.harness/logs/` for a later `apply`.
`--detailed-exitcode` exits with `2` when there are changes (check errors still
exit with `1`).

### `kekkai verify`

```sh
kekkai verify
kekkai verify --suite policy     # Policy unit tests only
kekkai verify --suite injection  # Injection mock tests only
kekkai verify --suite eval       # Eval hook only
kekkai verify --suite all        # All suites (default)
kekkai verify --against-plan plan.json
```

Runs verification suites: policy unit tests, injection mock tests, and eval hooks.
When permission increases are detected (via `--against-plan`), injection tests
are required before apply.

**Security note**: `verify --suite eval` runs `verification.eval.command` from
the manifest. Do not run verify on untrusted manifests without reviewing the
eval command first.

### `kekkai apply`

```sh
kekkai apply
kekkai apply --auto-approve  # Skip confirmation prompt (for CI)
kekkai apply --plan plan.json
```

Writes a release from the declaration. Requires passing plan and (when
permissions increase) verify before proceeding.

### `kekkai status`

```sh
kekkai status
```

Shows the last-applied version, manifest hash, and any drift from the applied
state.

### `kekkai rollback`

```sh
kekkai rollback         # Rollback to previous version
kekkai rollback --to 3  # Rollback to specific version
```

Points `current_version` at a previous release.

### `kekkai validate`

```sh
kekkai validate
kekkai validate --file path/to/harness.yaml
kekkai validate --format json
```

Checks the manifest's YAML syntax, schema, and runs lint rules that need only
the manifest itself. This includes checks for unresolved names, missing resource
limits, shell commands in tools, insecure patterns, and other static analysis
rules. It reads no other files and starts nothing.

Note: `validate` runs the same in-manifest rules as `plan`, but does not check
state or compute capability diffs. Use `plan` for a complete pre-apply check.

Without `--file`, kekkai looks for `harness.yaml` in the current directory and
then in each parent directory.

Human output starts with the manifest path and the start of its SHA-256 hash,
then lists every problem with its rule ID, place (with line and column), reason,
and fix. Output goes to stdout when validation succeeds and to stderr when it
fails.

### Common flags

| Flag | Effect |
| --- | --- |
| `--file <PATH>` | Use this manifest instead of searching for `harness.yaml`. |
| `--format human\|json` | `human` (default) or `json`. Once the command line is valid, JSON is exactly one document on stdout, even when the manifest is missing or broken. |
| `--verbose` | Also list the rules that ran and passed, and name the rules `validate` does not run. |
| `--quiet` | Print errors only. A run with only warnings prints nothing. |
| `--no-color` | Disable color. Setting `NO_COLOR` does the same. |

`--verbose` and `--quiet` cannot be used together.

The JSON document has `schema_version` (currently `1`), `command`,
`manifest_hash` (`sha256:<hex>` of the manifest bytes, or `null` when the file
could not be read), `checks` (each with `rule`, `severity`, `path`, `message`,
and `fix`), and `summary` (`errors` and `warnings`).

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No errors. Warnings may still be reported. |
| `1` | One or more rules reported an error, or verify/apply failed. |
| `2` | The manifest could not be checked: it is missing or unreadable, is not valid YAML, or breaks the schema (for example an unknown field or a duplicate tool or credential name). Invalid command-line arguments also exit with `2`. |
| `3` | Reserved for Docker/runtime connection failure (not yet implemented). |

## Development

### Tools

- Rust 1.95.0 via rustup (`rust-toolchain.toml` selects it, with rustfmt and clippy)
- [pre-commit](https://pre-commit.com/) 3.2 or later
- [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) 0.19.4
- [zizmor](https://github.com/zizmorcore/zizmor) 1.25.2
- [pinact](https://github.com/suzuki-shunsuke/pinact) 4.1.1

CI installs the same versions, so local hooks and CI agree.

### Hooks

```sh
pre-commit install
```

This installs both hook types. On commit: whitespace and file checks,
`cargo fmt --check`, clippy, zizmor, and `pinact run --check`. On push:
`cargo test --locked` and `cargo deny --locked check -D index-failure`, the
same command as CI.

### Checks

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo build --release --locked
cargo deny --locked check -D index-failure
zizmor .github/
pinact run --check
pre-commit run --all-files
pre-commit run --all-files --hook-stage pre-push
```

`tests/output.rs` compares whole outputs with the files in `tests/snapshots/`.
After an intended change to the output, regenerate them with
`KEKKAI_UPDATE_SNAPSHOTS=1 cargo test --test output` and review the diff.

`tests/schema.rs` regenerates `schemas/*.schema.json` from the declaration
schema definition. After an intended schema change, run
`KEKKAI_UPDATE_SCHEMA=1 cargo test --test schema committed_schemas_match_generator`
and review the diff.

`tests/docs.rs` regenerates `docs/manifest.md` and `docs/rules.md`. After
an intended schema or rule-text change, run
`KEKKAI_UPDATE_DOCS=1 cargo test --test docs committed_docs_match_generator`
and review the diff.

`tests/examples.rs` pins each `examples/` plan transcript. After an
intended example change, run
`KEKKAI_UPDATE_SNAPSHOTS=1 cargo test --test examples` and review the
diff of `tests/snapshots/examples_*.txt`.

### Takumi Guard

CI fetches crates through [Takumi Guard](https://shisho.dev/docs/ja/t/guard/quickstart/crates.md)
in anonymous mode (`flatt-security/setup-takumi-guard-crates` without
`bot-id`), so known-malicious crates are blocked before they are built.

cargo-deny reads yanked flags from Cargo's index cache. It finds a replaced
crates.io index only through a `[source.*]` table, and only when that table is
in the same file as `[source.crates-io] replace-with`. The
`[registries.takumi-guard]` table from the Takumi Guard setup is not enough,
and a table in this repository's `.cargo/config.toml` is not read for this.
Without it the yanked check cannot run, and `cargo deny --locked check -D
index-failure` fails with `error[index-failure]` (plain `cargo deny check`
would only warn and pass).

If you use Takumi Guard locally, add this table to the Cargo config file that
holds your `[source.crates-io]` table (usually `~/.cargo/config.toml`). CI adds
the same table to `$CARGO_HOME/config.toml`.

```toml
[source.takumi-guard]
registry = "sparse+https://crates.flatt.tech/"
```

Cargo keeps fetching through the same Guard index with this table, and
blocking still works. Without Takumi Guard, nothing extra is needed.
