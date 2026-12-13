//! Process exit codes defined by the design document (section 2.4).

use std::process::ExitCode;

/// How a `kekkai` invocation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// The command succeeded. Warnings may have been printed.
    Success,
    /// A check, verification, or apply failed, or output could not be written.
    Failure,
    /// The command line was wrong, the manifest was not found, or it broke the schema.
    Usage,
    /// The runtime environment, such as the Docker daemon, could not be reached.
    Environment,
}

impl Exit {
    /// The numeric exit code reported to the parent process.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Failure => 1,
            Self::Usage => 2,
            Self::Environment => 3,
        }
    }
}

impl From<Exit> for ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit.code())
    }
}

#[cfg(test)]
mod tests {
    use super::Exit;

    #[test]
    fn codes_match_the_design_document() {
        assert_eq!(Exit::Success.code(), 0);
        assert_eq!(Exit::Failure.code(), 1);
        assert_eq!(Exit::Usage.code(), 2);
        assert_eq!(Exit::Environment.code(), 3);
    }
}
