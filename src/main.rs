//! `kekkai` command-line entry point.

use std::io::{self, IsTerminal as _};
use std::process::ExitCode;

use kekkai::app::Context;

fn main() -> ExitCode {
    let context = Context {
        cwd: std::env::current_dir(),
        no_color_env: std::env::var_os("NO_COLOR"),
        stdout_is_terminal: io::stdout().is_terminal(),
        stderr_is_terminal: io::stderr().is_terminal(),
        stdin_is_terminal: io::stdin().is_terminal(),
    };
    kekkai::app::run(
        std::env::args_os(),
        &context,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
    .into()
}
