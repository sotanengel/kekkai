# kekkai
Generate a default-deny sandbox for your AI agent in one command. plan catches over-broad permissions before apply.

## Usage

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

## Security Considerations

### Trust Boundary for verify

The `verify --suite eval` command runs `verification.eval.command` from the
manifest. This is intentional—it allows custom evaluation hooks—but means you
should **not run verify on untrusted manifests** without first reviewing the
eval command.

### What kekkai Does NOT Guarantee

- **Runtime enforcement**: kekkai generates artifacts and validates manifests,
  but does not currently run containers or enforce limits at runtime. The
  generated `policy.json` and other artifacts are inputs to a runtime harness.
  `status` reports whether files were applied (`file_only`). It does not
  inspect running containers. `--detailed-exitcode` makes file drift exit 1;
  without the flag, drift still exits 0. Exit code 3 remains reserved.
- **Injection tests**: the built-in injection suite is a deterministic mock.
  It does not measure a real model's resistance. That evaluation stays with
  `verification.eval.command`. If the hook command is missing, verify fails.
- **Network isolation**: Egress rules are declarations; actual network
  enforcement depends on the runtime environment (Docker network policies,
  Envoy sidecar, etc.).
- **Credential security**: kekkai warns about credentials in manifests and
  broad scopes (`admin`, `superuser`, `full-access`, and similar words),
  but scope text is free-form. Boundary scope inclusion is the control that
  holds. kekkai does not check that a credential is rotated or that the
  provider will accept it.
- **Complete static analysis**: Shell and interpreter checks (`HARNESS-E011`)
  are a backstop, not a sandbox. They reject wrappers (`env`, `command`,
  `exec`, `timeout`, `nice`, `setsid`, `nohup`, `stdbuf`, `xargs`, `find
  -exec`, `busybox`) when the next command is a shell or an inline
  interpreter (`python -c`, `deno eval`, `php -r`, `lua -e`, `osascript -e`,
  `powershell -Command`), and a few known escape utilities (`curl`,
  `wget`, `sed` execute, `vim -c`, `git -c core.pager`, `make -f -`,
  `tar --to-command`, `ssh`, `nc -e`, `socat EXEC`). A renamed binary,
  a new flag, or a script that is not in that list still passes. The
  boundary and the container sandbox are the controls that hold. A normal
  MCP launch such as `["doc-search-mcp", "--readonly"]` is allowed.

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
