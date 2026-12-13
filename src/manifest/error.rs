//! Structural schema violations: errors without a rule ID.
//!
//! Any of these stops validation at once (exit code 2). Problems that have a
//! rule ID are [`crate::diagnostic::Diagnostic`]s instead.

use std::fmt;

use serde::Serialize;

use super::path::FieldPath;

/// A position in the manifest text. Both numbers start at 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Location {
    /// Line number, starting at 1.
    pub line: usize,
    /// Column in characters, starting at 1.
    pub column: usize,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.line, self.column)
    }
}

/// What kind of structural problem a [`SchemaError`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaErrorKind {
    /// The file is larger than the tool reads.
    TooLarge,
    /// The file is not UTF-8.
    NotUtf8,
    /// The text is not YAML.
    Syntax,
    /// The file holds no document.
    Empty,
    /// The file holds more than one YAML document.
    MultipleDocuments,
    /// An anchor (`&name`) or alias (`*name`) is used.
    AnchorOrAlias,
    /// A tag (`!!str`, `!custom`) is used.
    Tag,
    /// A mapping key is not a plain string.
    ComplexKey,
    /// A mapping has the same key twice.
    DuplicateKey,
    /// Nesting is deeper than the tool reads.
    TooDeep,
    /// A key is not part of the schema.
    UnknownField,
    /// A required key is absent.
    MissingField,
    /// A key is present where the schema forbids it in this combination.
    ForbiddenField,
    /// A value has the wrong YAML type.
    TypeMismatch,
    /// A value is not one of the allowed words.
    InvalidEnum,
    /// A value has the right type but the wrong form.
    InvalidValue,
    /// A `${...}` interpolation is malformed or not allowed here.
    Interpolation,
    /// Two entries share a name that must be unique.
    DuplicateName,
    /// `apiVersion` is not the supported one.
    ApiVersion,
    /// `kind` is not `AgentEnvironment`.
    Kind,
    /// A key was accepted but not read. This is a bug in the tool.
    Internal,
}

/// A structural schema violation, with where it is and how to fix it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaError {
    /// What kind of problem this is.
    pub kind: SchemaErrorKind,
    /// The field the problem is in.
    pub path: FieldPath,
    /// The position in the text, when known.
    pub location: Option<Location>,
    /// Why it is a problem, naming the offending value.
    pub reason: String,
    /// A concrete rewrite that fixes it.
    pub fix: String,
}

impl SchemaErrorKind {
    /// A stable identifier for machine-readable output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::NotUtf8 => "not_utf8",
            Self::Syntax => "syntax",
            Self::Empty => "empty",
            Self::MultipleDocuments => "multiple_documents",
            Self::AnchorOrAlias => "anchor_or_alias",
            Self::Tag => "tag",
            Self::ComplexKey => "complex_key",
            Self::DuplicateKey => "duplicate_key",
            Self::TooDeep => "too_deep",
            Self::UnknownField => "unknown_field",
            Self::MissingField => "missing_field",
            Self::ForbiddenField => "forbidden_field",
            Self::TypeMismatch => "type_mismatch",
            Self::InvalidEnum => "invalid_enum",
            Self::InvalidValue => "invalid_value",
            Self::Interpolation => "interpolation",
            Self::DuplicateName => "duplicate_name",
            Self::ApiVersion => "api_version",
            Self::Kind => "kind",
            Self::Internal => "internal",
        }
    }
}

impl SchemaError {
    /// Creates an error.
    #[must_use]
    pub fn new(
        kind: SchemaErrorKind,
        path: FieldPath,
        location: Option<Location>,
        reason: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            path,
            location,
            reason: reason.into(),
            fix: fix.into(),
        }
    }
}
