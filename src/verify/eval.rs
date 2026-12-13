//! Eval hook execution (§8.3).

use std::path::Path;
use std::process::Command;

/// Runs `verification.eval.command` in `manifest_dir`.
///
/// Returns `None` on exit code 0, or a failure message.
#[must_use]
pub fn run_eval_hook(manifest_dir: &Path, command: &[String]) -> Option<String> {
    let (program, args) = command.split_first()?;
    let status = match Command::new(program)
        .args(args)
        .current_dir(manifest_dir)
        .status()
    {
        Ok(status) => status,
        Err(err) => {
            return Some(format!("eval コマンド `{program}` を起動できません: {err}"));
        }
    };
    if status.success() {
        None
    } else {
        Some(format!(
            "eval コマンドが終了コード {:?} で失敗しました。",
            status.code()
        ))
    }
}
