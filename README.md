# kekkai
Generate a default-deny sandbox for your AI agent in one command. plan catches over-broad permissions before apply.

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
