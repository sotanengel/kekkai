//! Command-line interface definition.
//!
//! Help text is Japanese, like the design document; clap's own fixed phrases
//! (`Usage:`, `Print help`) stay as clap writes them.

use std::path::PathBuf;

use clap::{Args, CommandFactory as _, Parser, Subcommand, ValueEnum};

use crate::names;
use crate::output::Verbosity;

/// Generate and inspect a default-deny sandbox for AI agents from a declarative manifest.
#[derive(Debug, Parser)]
#[command(
    name = names::COMMAND,
    version,
    about = "宣言ファイルから、AIエージェント用のデフォルト拒否の実行環境を生成・検査する",
    arg_required_else_help = true
)]
pub struct Cli {
    /// Flags shared by every subcommand (design document section 2.2).
    #[command(flatten)]
    pub global: GlobalArgs,

    /// The subcommand.
    #[command(subcommand)]
    pub command: Command,
}

/// Flags accepted before or after any subcommand.
#[derive(Debug, Args)]
pub struct GlobalArgs {
    /// The manifest path; searched upward from the working directory if absent.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        help = "宣言ファイルのパス（省略時はカレントから親方向に harness.yaml を探索）"
    )]
    pub file: Option<PathBuf>,

    /// Output format.
    #[arg(
        long,
        global = true,
        value_enum,
        default_value_t = Format::Human,
        help = "出力形式"
    )]
    pub format: Format,

    /// Disables color; `NO_COLOR` does the same.
    #[arg(
        long,
        global = true,
        help = "色付けを無効にする（環境変数 NO_COLOR でも無効化）"
    )]
    pub no_color: bool,

    /// Prints errors only.
    #[arg(
        long,
        global = true,
        conflicts_with = "verbose",
        help = "エラー以外を出力しない"
    )]
    pub quiet: bool,

    /// Also prints the rules that passed.
    #[arg(long, global = true, help = "検査の詳細（通過したルールも）を表示する")]
    pub verbose: bool,
}

impl GlobalArgs {
    /// `--quiet` and `--verbose` as one value; clap rejects both together.
    #[must_use]
    pub const fn verbosity(&self) -> Verbosity {
        if self.quiet {
            Verbosity::Quiet
        } else if self.verbose {
            Verbosity::Verbose
        } else {
            Verbosity::Normal
        }
    }
}

/// `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Text for people.
    #[value(help = "人が読む形式")]
    Human,
    /// One JSON document on stdout.
    #[value(help = "機械可読なJSON（標準出力に1文書）")]
    Json,
}

/// Subcommands, in the order of the design document (section 2.1).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scaffolds a default-deny project layout.
    #[command(about = "安全な既定値の環境を生成する")]
    Init {
        /// Target directory (default: current working directory).
        #[arg(value_name = "DIR", help = "生成先ディレクトリ（省略時はカレント）")]
        dir: Option<PathBuf>,
        /// Overwrite harness.yaml if it exists (preserves .harness/state.json).
        #[arg(long, help = "既存の harness.yaml を上書きする（state.json は保持）")]
        force: bool,
        /// Set metadata.name in the generated manifest.
        #[arg(long, value_name = "NAME", help = "生成する宣言の metadata.name")]
        name: Option<String>,
        /// Backend to use (docker only for MVP).
        #[arg(
            long,
            value_name = "BACKEND",
            default_value = "docker",
            help = "使用するバックエンド（MVP は docker のみ）"
        )]
        backend: String,
    },
    /// Diffs the declaration against last-applied and runs checks.
    #[command(about = "差分と権限検査の結果を表示する")]
    Plan {
        /// Writes the plan result as JSON.
        #[arg(long, value_name = "PATH", help = "plan結果をJSONで保存する")]
        out: Option<PathBuf>,
        /// Exit 2 when there are changes (CI). Check errors still exit 1.
        #[arg(
            long,
            help = "差分ありで終了コード2を返す（CI用。検査エラーの1が優先）"
        )]
        detailed_exitcode: bool,
    },
    /// Writes a release from the declaration.
    #[command(about = "宣言を適用してリリースを書き出す")]
    Apply {
        /// Skip interactive approval (still runs checks).
        #[arg(long, help = "確認プロンプトを省略する（CI用。検査は行う）")]
        auto_approve: bool,
        /// Use a saved plan instead of computing one.
        #[arg(long, value_name = "PATH", help = "保存済み plan を使用する")]
        plan: Option<PathBuf>,
        /// Backend to use (docker only for MVP).
        #[arg(
            long,
            value_name = "BACKEND",
            default_value = "docker",
            help = "使用するバックエンド（MVP は docker のみ）"
        )]
        backend: String,
    },
    /// Shows last-applied version and drift notes.
    ///
    /// `actual` describes the applied files only. It does not inspect running
    /// containers. Exit code 3 stays reserved for a future Docker connection failure.
    #[command(
        about = "適用版とdriftを表示する。actualはファイル適用状態だけで、実行中コンテナは見ない"
    )]
    Status {
        /// Exit 1 when generated files drifted. Without this flag, drift still exits 0.
        #[arg(long, help = "ファイルのdriftがあるとき終了コード1を返す（CI用）")]
        detailed_exitcode: bool,
    },
    /// Points `current_version` at a previous release.
    #[command(about = "直前または指定の版へrollbackする")]
    Rollback {
        /// Version to restore.
        #[arg(long, value_name = "N", help = "戻す版番号（省略時は直前の版）")]
        to: Option<u32>,
    },
    /// Runs policy / injection / eval verification suites.
    #[command(about = "動作検証を実行する")]
    Verify {
        /// Which suite to run (default: all).
        #[arg(
            long,
            value_enum,
            default_value_t = VerifySuite::All,
            help = "実行する検証スイート（policy / injection / eval / all）"
        )]
        suite: VerifySuite,
        /// Select suites from a plan JSON (`plan --out`).
        #[arg(
            long,
            value_name = "PATH",
            help = "plan結果JSONの権限差分に応じてスイートを選ぶ"
        )]
        against_plan: Option<PathBuf>,
    },
    /// Checks syntax, schema, and the same in-manifest lint rules as `plan`.
    #[command(about = "宣言の構文・スキーマ検査と lint（plan と同じ宣言内ルール）を行う")]
    Validate,
    /// Prints the version.
    #[command(about = "バージョン表示")]
    Version,
}

/// `--suite` for `kekkai verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum VerifySuite {
    /// Policy unit tests.
    #[value(help = "policy unit test のみ")]
    Policy,
    /// Injection mock tests.
    #[value(help = "injection モックのみ")]
    Injection,
    /// Eval hook only.
    #[value(help = "eval フックのみ")]
    Eval,
    /// All configured suites.
    #[default]
    #[value(help = "すべて（既定）")]
    All,
}

impl From<VerifySuite> for crate::verify::Suite {
    fn from(value: VerifySuite) -> Self {
        match value {
            VerifySuite::Policy => Self::Policy,
            VerifySuite::Injection => Self::Injection,
            VerifySuite::Eval => Self::Eval,
            VerifySuite::All => Self::All,
        }
    }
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
