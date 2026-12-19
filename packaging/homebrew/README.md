# homebrew-kekkai

Homebrew tap for [kekkai](https://github.com/sotanengel/kekkai).

kekkai is a CLI that checks a declared AI-agent environment before anything
runs, then generates the environment that enforces it.

## Install

```sh
brew tap sotanengel/kekkai
brew install kekkai
```

Supported on macOS and Linux. This formula builds from source, so the first
install needs a Rust toolchain (Homebrew provides it) and takes a few minutes.

Upgrade with:

```sh
brew upgrade kekkai
```

Unofficial taps may require an explicit trust step on current Homebrew:

```sh
brew trust --formula sotanengel/kekkai/kekkai
```

See [How to Create and Maintain a Tap](https://docs.brew.sh/How-to-Create-and-Maintain-a-Tap).
