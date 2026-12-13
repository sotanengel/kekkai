//! `kekkai` command-line entry point.

use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    kekkai::app::run(
        std::env::args_os(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
    .into()
}
