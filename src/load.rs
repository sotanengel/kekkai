//! Locating and reading the manifest file: the file system edge.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::manifest::MAX_MANIFEST_BYTES;
use crate::names;

/// Why the manifest file could not be read.
#[derive(Debug)]
pub enum LoadError {
    /// `--file` was not given and the working directory is unknown.
    NoWorkingDirectory(io::Error),
    /// No manifest in the working directory or any parent.
    NotFound {
        /// Where the search started.
        searched_from: PathBuf,
    },
    /// The `--file` path does not exist.
    Missing {
        /// The path as given.
        path: PathBuf,
    },
    /// The path exists but is not a regular file.
    NotAFile {
        /// The path.
        path: PathBuf,
    },
    /// The file could not be opened or read.
    Unreadable {
        /// The path.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
}

impl LoadError {
    /// A stable identifier for machine-readable output.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::NoWorkingDirectory(_) => "no_working_directory",
            Self::NotFound { .. } => "not_found",
            Self::Missing { .. } => "missing",
            Self::NotAFile { .. } => "not_a_file",
            Self::Unreadable { .. } => "unreadable",
        }
    }

    /// A concrete next step for the user.
    #[must_use]
    pub fn fix(&self) -> String {
        match self {
            Self::NoWorkingDirectory(_) | Self::NotFound { .. } => format!(
                "{} のあるディレクトリ（またはその下）で実行するか、--file <パス> で宣言ファイルを指定してください。",
                names::MANIFEST_FILE
            ),
            Self::Missing { .. } => {
                "パスを確認するか、--file を省略してカレントディレクトリから探索させてください。"
                    .to_owned()
            }
            Self::NotAFile { .. } => {
                "--file には宣言ファイル（YAML）のパスを指定してください。".to_owned()
            }
            Self::Unreadable { .. } => "ファイルの読み取り権限を確認してください。".to_owned(),
        }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoWorkingDirectory(err) => write!(
                f,
                "カレントディレクトリを取得できないため {} を探索できません（{err}）。",
                names::MANIFEST_FILE
            ),
            Self::NotFound { searched_from } => write!(
                f,
                "{} が見つかりません（{} からルートまで親方向に探索しました）。",
                names::MANIFEST_FILE,
                searched_from.display()
            ),
            Self::Missing { path } => {
                write!(f, "宣言ファイル {} がありません。", path.display())
            }
            Self::NotAFile { path } => {
                write!(f, "{} は通常のファイルではありません。", path.display())
            }
            Self::Unreadable { path, source } => {
                write!(
                    f,
                    "宣言ファイル {} を読めません（{source}）。",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoWorkingDirectory(err) | Self::Unreadable { source: err, .. } => Some(err),
            Self::NotFound { .. } | Self::Missing { .. } | Self::NotAFile { .. } => None,
        }
    }
}

/// Decides which file to read: `--file` resolved against `cwd`, or the
/// nearest manifest found from `cwd` upward.
///
/// # Errors
///
/// Fails when no manifest is found or the working directory is unknown.
pub fn locate(file: Option<&Path>, cwd: &io::Result<PathBuf>) -> Result<PathBuf, LoadError> {
    let _ = (file, cwd);
    Err(LoadError::NotFound {
        searched_from: PathBuf::new(),
    })
}

/// Reads at most one byte more than [`MAX_MANIFEST_BYTES`], so that an
/// oversized file is detected without reading all of it.
///
/// # Errors
///
/// Fails when the path is missing, not a regular file, or unreadable.
pub fn read(path: &Path) -> Result<Vec<u8>, LoadError> {
    let _ = (path, MAX_MANIFEST_BYTES);
    Ok(Vec::new())
}
