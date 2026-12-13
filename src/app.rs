//! Runs one `kekkai` invocation against injected output streams.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;

use clap::Parser as _;

use crate::cli::{self, Cli, Command};
use crate::exit_code::Exit;
use crate::names;

/// What a run needs from the process environment, passed in so that tests
/// never change the real working directory or environment variables.
#[derive(Debug)]
pub struct Context {
    /// The working directory, or why it is unknown.
    pub cwd: io::Result<PathBuf>,
    /// The value of `NO_COLOR`, if set.
    pub no_color_env: Option<OsString>,
    /// Whether stdout is a terminal.
    pub stdout_is_terminal: bool,
    /// Whether stderr is a terminal.
    pub stderr_is_terminal: bool,
}

/// Parses `args` (including the program name) and runs the command.
///
/// Everything the command prints goes to `stdout` or `stderr`.
pub fn run<I, T>(args: I, context: &Context, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Exit
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let _ = context;
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => return report_parse_outcome(&err, stdout, stderr),
    };

    match cli.command {
        Command::Version => write_stdout(&cli::version_line(), stdout, stderr),
    }
}

/// Prints what clap produced instead of a parsed command line.
///
/// `--help` and `--version` arrive here too: they go to stdout and count as
/// success. Everything else is a usage error on stderr.
fn report_parse_outcome(err: &clap::Error, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Exit {
    let text = err.render().to_string();
    if err.use_stderr() {
        // A usage error stays a usage error even if stderr is unwritable.
        let _ = write_all(stderr, &text);
        Exit::Usage
    } else {
        write_stdout(&text, stdout, stderr)
    }
}

fn write_stdout(text: &str, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Exit {
    match write_all(stdout, text) {
        Ok(()) => Exit::Success,
        Err(err) => report_stdout_failure(&err, stderr),
    }
}

fn write_all(stream: &mut dyn Write, text: &str) -> io::Result<()> {
    stream.write_all(text.as_bytes())?;
    stream.flush()
}

fn report_stdout_failure(err: &io::Error, stderr: &mut dyn Write) -> Exit {
    // If stderr is unwritable as well, the exit code is the only signal left.
    let _ = writeln!(
        stderr,
        "{}: failed to write to stdout: {err}",
        names::COMMAND
    );
    Exit::Failure
}
