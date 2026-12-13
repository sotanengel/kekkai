# kekkai
Generate a default-deny sandbox for your AI agent in one command. plan catches over-broad permissions before apply.

## Usage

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
exit with `1`). Live environment inspection is a stub until Docker apply lands.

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
| `1` | One or more rules reported an error. |
| `2` | The manifest could not be checked: it is missing or unreadable, is not valid YAML, or breaks the schema (for example an unknown field or a duplicate tool or credential name). Invalid command-line arguments also exit with `2`. |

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
