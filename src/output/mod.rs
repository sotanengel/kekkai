//! Rendering report data as text, separate from producing it.
//!
//! Renderers are pure: they return what goes to each stream, and the caller
//! writes it.

pub mod human;
pub mod json;

/// How much to print. `--quiet` and `--verbose` exclude each other, so one
/// value holds both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Verbosity {
    /// `--quiet`: errors only.
    Quiet,
    /// Neither flag.
    #[default]
    Normal,
    /// `--verbose`: also the rules that passed.
    Verbose,
}

/// Whether each stream may be colored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Color {
    /// stdout.
    pub stdout: bool,
    /// stderr.
    pub stderr: bool,
}

/// How the user asked output to look.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// How much to print.
    pub verbosity: Verbosity,
    /// Where color is allowed.
    pub color: Color,
}

/// Text for each output stream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rendered {
    /// What goes to stdout.
    pub stdout: String,
    /// What goes to stderr.
    pub stderr: String,
    /// Whether rendering itself failed, so that the command must not report
    /// success whatever its outcome was.
    pub failed: bool,
}
