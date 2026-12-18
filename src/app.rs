//! Runs one `kekkai` invocation against injected output streams.

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;

use clap::Parser as _;

use crate::cli::{self, Cli, Command, Format};
use crate::color;
use crate::commands::{apply, init, plan, rollback, status, validate, verify};
use crate::exit_code::Exit;
use crate::names;
use crate::output::{Color, Options, Rendered, Verbosity, human, json};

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
    /// Whether stdin is a terminal (for confirmation prompts).
    pub stdin_is_terminal: bool,
}

/// Parses `args` (including the program name) and runs the command.
///
/// Everything the command prints goes to `stdout` or `stderr`.
pub fn run<I, T>(args: I, context: &Context, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Exit
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => return report_parse_outcome(&err, stdout, stderr),
    };

    let no_color_env = context.no_color_env.as_deref();
    let options = Options {
        verbosity: cli.global.verbosity(),
        color: Color {
            stdout: color::use_color(
                cli.global.no_color,
                no_color_env,
                context.stdout_is_terminal,
            ),
            stderr: color::use_color(
                cli.global.no_color,
                no_color_env,
                context.stderr_is_terminal,
            ),
        },
    };

    let (rendered, exit) = dispatch(&cli, options, context);
    emit(&rendered, exit, stdout, stderr)
}

#[allow(clippy::too_many_lines)] // Maps each CLI subcommand to its handler; splitting would obscure the mapping.
fn dispatch(cli: &Cli, options: Options, context: &Context) -> (Rendered, Exit) {
    match &cli.command {
        Command::Init {
            dir,
            force,
            name,
            backend,
        } => {
            let report = init::run(
                &init::Options {
                    dir: dir.clone(),
                    force: *force,
                    name: name.clone(),
                    backend: backend.clone(),
                },
                &context.cwd,
            );
            let rendered = match cli.global.format {
                Format::Human => human::init(&report, options),
                Format::Json => json::init(&report, options),
            };
            (rendered, report.exit())
        }
        Command::Plan {
            out,
            detailed_exitcode,
        } => {
            let report = plan::run(
                &plan::Options {
                    file: cli.global.file.clone(),
                    out: out.clone(),
                    detailed_exitcode: *detailed_exitcode,
                },
                &context.cwd,
            );
            let rendered = match cli.global.format {
                Format::Human => human::plan(&report, options),
                Format::Json => json::plan(&report, options),
            };
            (rendered, report.exit())
        }
        Command::Apply {
            auto_approve,
            plan,
            backend,
        } => {
            let report = apply::run(
                &apply::Options {
                    file: cli.global.file.clone(),
                    auto_approve: *auto_approve,
                    plan: plan.clone(),
                    backend: backend.clone(),
                    stdin_is_terminal: context.stdin_is_terminal,
                    stdout_is_terminal: context.stdout_is_terminal,
                },
                &context.cwd,
            );
            let rendered = match cli.global.format {
                Format::Human => human::apply(&report, options),
                Format::Json => json::apply(&report, options),
            };
            (rendered, report.exit())
        }
        Command::Status { detailed_exitcode } => {
            let report = status::run(
                &status::Options {
                    file: cli.global.file.clone(),
                    detailed_exitcode: *detailed_exitcode,
                },
                &context.cwd,
            );
            let rendered = match cli.global.format {
                Format::Human => human::status(&report, options),
                Format::Json => json::status(&report, options),
            };
            (rendered, report.exit())
        }
        Command::Rollback { to } => {
            let report = rollback::run(
                &rollback::Options {
                    file: cli.global.file.clone(),
                    to: *to,
                },
                &context.cwd,
            );
            let rendered = match cli.global.format {
                Format::Human => human::rollback(&report, options),
                Format::Json => json::rollback(&report, options),
            };
            (rendered, report.exit())
        }
        Command::Verify {
            suite,
            against_plan,
        } => {
            // FIX-023: Detect explicit --suite eval request
            let eval_explicit = *suite == cli::VerifySuite::Eval;
            let report = verify::run(
                &verify::Options {
                    file: cli.global.file.clone(),
                    suite: (*suite).into(),
                    skip_eval: false,
                    against_plan: against_plan.clone(),
                    eval_explicit,
                },
                &context.cwd,
            );
            let rendered = match cli.global.format {
                Format::Human => human::verify(&report, options),
                Format::Json => json::verify(&report, options),
            };
            (rendered, report.exit())
        }
        Command::Validate => {
            let report = validate::run(cli.global.file.as_deref(), &context.cwd);
            let rendered = match cli.global.format {
                Format::Human => human::validate(&report, options),
                Format::Json => json::validate(&report, options),
            };
            (rendered, report.exit())
        }
        Command::Version => {
            let rendered = match cli.global.format {
                Format::Human if options.verbosity == Verbosity::Quiet => Rendered::default(),
                Format::Human => Rendered {
                    stdout: cli::version_line(),
                    ..Rendered::default()
                },
                Format::Json => json::version(options),
            };
            (rendered, Exit::Success)
        }
    }
}

/// Writes rendered output and returns the exit code.
///
/// A failed rendering or stdout write turns success into failure but never
/// hides an existing failure, whose code says more.
fn emit(rendered: &Rendered, exit: Exit, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Exit {
    let exit = if rendered.failed && exit == Exit::Success {
        Exit::Failure
    } else {
        exit
    };
    if !rendered.stderr.is_empty() {
        // The exit code still reports the outcome if stderr is unwritable.
        let _ = write_all(stderr, &rendered.stderr);
    }
    if rendered.stdout.is_empty() {
        return exit;
    }
    let written = write_stdout(&rendered.stdout, stdout, stderr);
    if exit == Exit::Success { written } else { exit }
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

#[cfg(test)]
mod tests {
    use super::emit;
    use crate::exit_code::Exit;
    use crate::output::Rendered;

    #[test]
    fn a_failed_rendering_never_reports_success() {
        let rendered = Rendered {
            stdout: String::new(),
            stderr: "kekkai: JSON を生成できませんでした\n".to_owned(),
            failed: true,
        };
        for (outcome, expected) in [
            (Exit::Success, Exit::Failure),
            (Exit::Failure, Exit::Failure),
            (Exit::Usage, Exit::Usage),
        ] {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            assert_eq!(emit(&rendered, outcome, &mut stdout, &mut stderr), expected);
            assert_eq!(String::from_utf8(stderr).unwrap(), rendered.stderr);
        }
    }
}
