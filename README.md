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
`cargo test --locked` and `cargo deny check`.

### Checks

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo build --release --locked
cargo deny --locked check
zizmor .github/
pinact run --check
pre-commit run --all-files
pre-commit run --all-files --hook-stage pre-push
```

### Takumi Guard

CI fetches crates through [Takumi Guard](https://shisho.dev/docs/ja/t/guard/quickstart/crates.md)
in anonymous mode (`flatt-security/setup-takumi-guard-crates` without
`bot-id`), so known-malicious crates are blocked before they are built.

cargo-deny finds a replaced crates.io index only through a `[source.*]`
table, so CI also adds the following to `$CARGO_HOME/config.toml`. Without it
the yanked-crate check is skipped with an `index-failure` warning, which CI
treats as an error. Add the same table to your own Cargo config if you use
Takumi Guard locally:

```toml
[source.takumi-guard]
registry = "sparse+https://crates.flatt.tech/"
```
