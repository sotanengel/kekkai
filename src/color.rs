//! Whether human output may use color.

use std::ffi::OsStr;

/// Decides whether to color output written to one stream.
///
/// Color is used only on a terminal, and never when `--no-color` is given or
/// `NO_COLOR` is set to a non-empty value (<https://no-color.org/>).
#[must_use]
pub fn use_color(no_color_flag: bool, no_color_env: Option<&OsStr>, is_terminal: bool) -> bool {
    let opted_out = no_color_flag || no_color_env.is_some_and(|value| !value.is_empty());
    is_terminal && !opted_out
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::use_color;

    #[test]
    fn a_terminal_without_opt_out_gets_color() {
        assert!(use_color(false, None, true));
    }

    #[test]
    fn output_that_is_not_a_terminal_gets_no_color() {
        assert!(!use_color(false, None, false));
    }

    #[test]
    fn the_flag_disables_color() {
        assert!(!use_color(true, None, true));
    }

    #[test]
    fn a_non_empty_no_color_variable_disables_color() {
        for value in ["1", "0", "false", "yes"] {
            assert!(!use_color(false, Some(OsStr::new(value)), true), "{value}");
        }
    }

    #[test]
    fn an_empty_no_color_variable_is_ignored() {
        assert!(use_color(false, Some(OsStr::new("")), true));
    }
}
