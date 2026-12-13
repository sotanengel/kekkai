//! Free-text values and `${env:NAME}` interpolation.
//!
//! The manifest may refer to environment variables only as `${env:NAME}`.
//! Any other `${...}` is a schema error. Validation only checks the syntax;
//! values are read by [`Text::resolve`], which takes the environment as an
//! argument so that callers decide when the real environment is touched.

use std::ffi::OsString;
use std::fmt;

/// A valid environment variable name: `[A-Za-z_][A-Za-z0-9_]*`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EnvVarName(String);

impl EnvVarName {
    /// Checks and wraps a variable name.
    ///
    /// # Errors
    ///
    /// Returns the reason when `name` is not a valid variable name.
    pub fn parse(name: &str) -> Result<Self, String> {
        let mut chars = name.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(format!(
                "環境変数名 \"{name}\" が不正です。英字か _ で始まり、英数字と _ だけを使えます。"
            ))
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EnvVarName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One piece of a [`Text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    /// Text written as is.
    Literal(String),
    /// A `${env:NAME}` reference.
    Env(EnvVarName),
}

/// A free-text value whose `${...}` parts are all valid `${env:NAME}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    raw: String,
    pieces: Vec<Piece>,
}

/// Why a string is not a valid [`Text`] or literal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterpolationError {
    /// Byte offset of the `${` that is at fault.
    pub offset: usize,
    /// What is wrong, in Japanese.
    pub reason: String,
}

/// Why [`Text::resolve`] could not produce a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// The variable is not set.
    Unset(EnvVarName),
    /// The variable's value is not valid Unicode.
    NotUnicode(EnvVarName),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unset(name) => write!(
                f,
                "環境変数 {name} が設定されていません（宣言の ${{env:{name}}} で参照しています）。"
            ),
            Self::NotUnicode(name) => write!(
                f,
                "環境変数 {name} の値が UTF-8 の文字列ではありません（宣言の ${{env:{name}}} で参照しています）。"
            ),
        }
    }
}

impl std::error::Error for ResolveError {}

const OPEN: &str = "${";
const ENV_PREFIX: &str = "env:";

impl Text {
    /// Checks the `${...}` parts of `raw`.
    ///
    /// # Errors
    ///
    /// Returns the first `${...}` that is not a valid `${env:NAME}`.
    pub fn parse(raw: &str) -> Result<Self, InterpolationError> {
        let mut pieces = Vec::new();
        let mut rest = raw;
        let mut offset = 0;
        while let Some(start) = rest.find(OPEN) {
            if start > 0 {
                pieces.push(Piece::Literal(rest[..start].to_owned()));
            }
            let at = offset + start;
            let after_open = &rest[start + OPEN.len()..];
            let Some(close) = after_open.find('}') else {
                return Err(InterpolationError {
                    offset: at,
                    reason: format!(
                        "\"{}\" の {}文字目から始まる ${{ が }} で閉じられていません。補間は ${{env:NAME}} の形だけ使えます。",
                        raw,
                        raw[..at].chars().count() + 1
                    ),
                });
            };
            let inner = &after_open[..close];
            let placeholder = &rest[start..=start + OPEN.len() + close];
            let name = inner.strip_prefix(ENV_PREFIX).ok_or_else(|| InterpolationError {
                offset: at,
                reason: format!(
                    "{placeholder} は使えません。補間は環境変数の参照 ${{env:NAME}} だけ使えます。"
                ),
            })?;
            let name = EnvVarName::parse(name).map_err(|reason| InterpolationError {
                offset: at,
                reason: format!("{placeholder} の{reason}"),
            })?;
            pieces.push(Piece::Env(name));
            let consumed = start + placeholder.len();
            offset += consumed;
            rest = &rest[consumed..];
        }
        if !rest.is_empty() || pieces.is_empty() {
            pieces.push(Piece::Literal(rest.to_owned()));
        }
        Ok(Self {
            raw: raw.to_owned(),
            pieces,
        })
    }

    /// The text as written, with `${env:NAME}` left in place.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// The literal parts and references, in order.
    #[must_use]
    pub fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    /// Whether the text refers to any environment variable.
    #[must_use]
    pub fn has_interpolation(&self) -> bool {
        self.pieces
            .iter()
            .any(|piece| matches!(piece, Piece::Env(_)))
    }

    /// Replaces every `${env:NAME}` with the variable's value.
    ///
    /// Values are inserted as is: a `${...}` inside a value is not expanded
    /// again.
    ///
    /// # Errors
    ///
    /// Returns the first variable that `lookup` reports as unset or whose
    /// value is not valid Unicode.
    pub fn resolve<F>(&self, lookup: F) -> Result<String, ResolveError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let mut value = String::with_capacity(self.raw.len());
        for piece in &self.pieces {
            match piece {
                Piece::Literal(text) => value.push_str(text),
                Piece::Env(name) => {
                    let found =
                        lookup(name.as_str()).ok_or_else(|| ResolveError::Unset(name.clone()))?;
                    let found = found
                        .into_string()
                        .map_err(|_| ResolveError::NotUnicode(name.clone()))?;
                    value.push_str(&found);
                }
            }
        }
        Ok(value)
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Checks that a value that must be static contains no `${`.
///
/// # Errors
///
/// Returns the position of the first `${`.
pub fn require_literal(raw: &str) -> Result<(), InterpolationError> {
    match raw.find(OPEN) {
        None => Ok(()),
        Some(offset) => Err(InterpolationError {
            offset,
            reason: format!(
                "\"{raw}\" に ${{...}} が含まれています。この項目は静的に検査するため、環境変数の補間を使えません。"
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;

    use super::{EnvVarName, Piece, ResolveError, Text, require_literal};

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), OsString::from(v)))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn env_var_names_follow_the_shell_grammar() {
        for name in ["ANTHROPIC_API_KEY", "_X", "a1", "Path"] {
            assert_eq!(EnvVarName::parse(name).unwrap().as_str(), name);
        }
        for name in ["", "1A", "A-B", "A B", "Ä", "A.B"] {
            let reason = EnvVarName::parse(name).unwrap_err();
            assert!(!reason.is_empty(), "{name:?}");
        }
    }

    #[test]
    fn text_without_placeholders_is_one_literal() {
        let text = Text::parse("ghcr.io/example/agent:1.4.0").unwrap();
        assert_eq!(text.as_str(), "ghcr.io/example/agent:1.4.0");
        assert_eq!(
            text.pieces(),
            [Piece::Literal("ghcr.io/example/agent:1.4.0".into())]
        );
        assert!(!text.has_interpolation());
    }

    #[test]
    fn text_splits_env_references_from_literals() {
        let text = Text::parse("a${env:HOME}b${env:X_1}").unwrap();
        assert_eq!(
            text.pieces(),
            [
                Piece::Literal("a".into()),
                Piece::Env(EnvVarName::parse("HOME").unwrap()),
                Piece::Literal("b".into()),
                Piece::Env(EnvVarName::parse("X_1").unwrap()),
            ]
        );
        assert!(text.has_interpolation());
    }

    #[test]
    fn dollar_signs_without_braces_are_literal() {
        for raw in ["$HOME", "cost $5", "$", "a$", "", "}{$"] {
            let text = Text::parse(raw).unwrap();
            assert!(!text.has_interpolation(), "{raw:?}");
            assert_eq!(text.as_str(), raw);
        }
    }

    #[test]
    fn other_placeholders_are_rejected_with_their_position() {
        for (raw, offset) in [
            ("${HOME}", 0),
            ("x${env:}", 1),
            ("${env:1A}", 0),
            ("ab${env:A", 2),
            ("${ env:A }", 0),
            ("${file:/x}", 0),
            ("${env:A-B}", 0),
            ("${}", 0),
            ("${env:A}${", 8),
            ("${ENV:A}", 0),
        ] {
            let err = Text::parse(raw).unwrap_err();
            assert_eq!(err.offset, offset, "{raw:?}");
            assert!(!err.reason.is_empty(), "{raw:?}");
        }
    }

    #[test]
    fn error_reason_names_the_placeholder_and_the_allowed_form() {
        let err = Text::parse("x-${HOME}").unwrap_err();
        assert!(err.reason.contains("${HOME}"), "{}", err.reason);
        assert!(err.reason.contains("${env:"), "{}", err.reason);
    }

    #[test]
    fn literal_values_reject_any_placeholder() {
        require_literal("model-api").unwrap();
        require_literal("$x").unwrap();
        let err = require_literal("tool:${env:NAME}").unwrap_err();
        assert_eq!(err.offset, 5);
        assert!(!err.reason.is_empty());
    }

    #[test]
    fn resolve_substitutes_values_from_the_given_environment() {
        let text = Text::parse("x${env:A}y${env:B}").unwrap();
        let value = text.resolve(env(&[("A", "1"), ("B", "two")])).unwrap();
        assert_eq!(value, "x1ytwo");
    }

    #[test]
    fn resolve_reports_the_first_unset_variable() {
        let text = Text::parse("${env:A}${env:B}").unwrap();
        let err = text.resolve(env(&[("A", "1")])).unwrap_err();
        assert_eq!(err, ResolveError::Unset(EnvVarName::parse("B").unwrap()));
        assert!(err.to_string().contains('B'), "{err}");
        assert!(err.to_string().contains("設定されていません"), "{err}");
    }

    #[test]
    fn resolve_does_not_expand_placeholders_inside_values() {
        let text = Text::parse("${env:A}").unwrap();
        let value = text
            .resolve(env(&[("A", "${env:B}"), ("B", "secret")]))
            .unwrap();
        assert_eq!(value, "${env:B}");
    }

    #[test]
    fn resolve_of_plain_text_does_not_consult_the_environment() {
        let text = Text::parse("plain").unwrap();
        let value = text
            .resolve(|name: &str| -> Option<OsString> { panic!("looked up {name}") })
            .unwrap();
        assert_eq!(value, "plain");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_rejects_values_that_are_not_unicode() {
        use std::os::unix::ffi::OsStringExt as _;

        let text = Text::parse("${env:A}").unwrap();
        let err = text
            .resolve(|_: &str| Some(OsString::from_vec(vec![0xff, 0xfe])))
            .unwrap_err();
        assert_eq!(
            err,
            ResolveError::NotUnicode(EnvVarName::parse("A").unwrap())
        );
    }
}
