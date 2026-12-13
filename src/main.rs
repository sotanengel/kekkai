//! `kekkai` command-line entry point.

mod cli;
mod exit_code;

use std::io::{self, Write as _};
use std::process::ExitCode;

use clap::Parser as _;

use crate::cli::{Cli, Command};
use crate::exit_code::Exit;

fn main() -> ExitCode {
    run().into()
}

fn run() -> Exit {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => return report_parse_outcome(&err),
    };

    match cli.command {
        Command::Version => write_stdout(&cli::version_line()),
    }
}

/// Prints what clap produced instead of a parsed command line.
///
/// `--help` and `--version` arrive here too: clap prints them to stdout and
/// they count as success. Everything else is a usage error on stderr.
fn report_parse_outcome(err: &clap::Error) -> Exit {
    let to_stdout = !err.use_stderr();
    match err.print() {
        Ok(()) if to_stdout => Exit::Success,
        Err(io_err) if to_stdout => report_stdout_failure(&io_err),
        // A usage error stays a usage error even if stderr is unwritable.
        Ok(()) | Err(_) => Exit::Usage,
    }
}

fn write_stdout(text: &str) -> Exit {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Exit::Success,
        Err(err) => report_stdout_failure(&err),
    }
}

fn report_stdout_failure(err: &io::Error) -> Exit {
    // If stderr is unwritable as well, the exit code is the only signal left.
    let _ = writeln!(io::stderr(), "kekkai: failed to write to stdout: {err}");
    Exit::Failure
}
