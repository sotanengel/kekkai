//! Command-line interface definition.

use clap::{CommandFactory as _, Parser, Subcommand};

use crate::names;

/// Generate and inspect a default-deny sandbox for AI agents from a declarative manifest.
#[derive(Debug, Parser)]
#[command(name = names::COMMAND, version, arg_required_else_help = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands, in the order of the design document (section 2.1).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print the version
    Version,
}

/// The line printed by `kekkai version`, identical to `kekkai --version`.
#[must_use]
pub fn version_line() -> String {
    Cli::command().render_version()
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::{Cli, version_line};

    #[test]
    fn definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn version_line_is_name_and_version() {
        assert_eq!(
            version_line(),
            concat!("kekkai ", env!("CARGO_PKG_VERSION"), "\n")
        );
    }
}
