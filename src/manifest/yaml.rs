//! Reads YAML text into a tree of nodes that remember where they came from.
//!
//! Only the subset of YAML 1.2 that a manifest needs is accepted: one
//! document, string keys, no anchors, aliases, or tags, and no duplicate
//! keys. Scalars keep their text and whether they were written plain, so the
//! schema can resolve types with the YAML 1.2 core schema (where `yes`, `no`,
//! `on`, and `off` stay strings).

use super::error::{Location, SchemaError};
use super::path::FieldPath;

/// The deepest nesting of sequences and mappings that is read.
///
/// The deepest manifest field is five levels down; the limit only keeps
/// hostile input from exhausting the stack.
pub const MAX_DEPTH: usize = 32;

/// A YAML node and where it starts.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// The content.
    pub value: Value,
    /// Where the node starts.
    pub location: Location,
}

/// The content of a [`Node`].
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// A scalar.
    Scalar(Scalar),
    /// A sequence, in order.
    Sequence(Vec<Node>),
    /// A mapping, in the order written.
    Mapping(Vec<Entry>),
}

/// A scalar as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scalar {
    /// The text after YAML unescaping.
    pub text: String,
    /// Whether it was written without quotes or block indicators.
    ///
    /// Only plain scalars can resolve to anything but a string.
    pub plain: bool,
}

/// One `key: value` pair of a mapping.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// The key.
    pub key: String,
    /// Where the key starts.
    pub key_location: Location,
    /// The value.
    pub value: Node,
}

/// A scalar resolved with the YAML 1.2 core schema.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Resolved<'a> {
    /// `null`, `~`, or nothing.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// An integer; `None` when it does not fit in 64 bits.
    Int(Option<i64>),
    /// A floating-point number, possibly infinite or NaN.
    Float(f64),
    /// Anything else, and every quoted or block scalar.
    Str(&'a str),
}

impl Scalar {
    /// Resolves the scalar with the YAML 1.2 core schema.
    #[must_use]
    pub fn resolve(&self) -> Resolved<'_> {
        Resolved::Str(&self.text)
    }
}

impl Resolved<'_> {
    /// The type name used in error messages.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        ""
    }
}

impl Value {
    /// The type name used in error messages.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        ""
    }
}

/// Parses `text` as a single YAML document.
///
/// # Errors
///
/// Returns the first problem found: a syntax error, an empty stream, more
/// than one document, an anchor, alias, or tag, a non-string or duplicate
/// key, or nesting deeper than [`MAX_DEPTH`].
pub fn parse(text: &str) -> Result<Node, SchemaError> {
    let _ = text;
    Err(SchemaError::new(
        super::error::SchemaErrorKind::Internal,
        FieldPath::root(),
        None,
        "",
        "",
    ))
}

#[cfg(test)]
mod tests {
    use super::{Entry, MAX_DEPTH, Node, Resolved, Scalar, Value, parse};
    use crate::manifest::error::{Location, SchemaErrorKind};
    use crate::manifest::path::FieldPath;

    fn scalar(text: &str, plain: bool) -> Scalar {
        Scalar {
            text: text.to_owned(),
            plain,
        }
    }

    fn mapping(node: &Node) -> &[Entry] {
        match &node.value {
            Value::Mapping(entries) => entries,
            other => panic!("expected a mapping, got {other:?}"),
        }
    }

    #[test]
    fn mapping_keeps_order_values_and_locations() {
        let root = parse("a: 1\nb:\n  - x\n  - 'y'\n").unwrap();
        assert_eq!(root.location, Location { line: 1, column: 1 });

        let entries = mapping(&root);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].key, "a");
        assert_eq!(entries[0].key_location, Location { line: 1, column: 1 });
        assert_eq!(entries[0].value.value, Value::Scalar(scalar("1", true)));
        assert_eq!(entries[0].value.location, Location { line: 1, column: 4 });

        assert_eq!(entries[1].key, "b");
        let Value::Sequence(items) = &entries[1].value.value else {
            panic!("expected a sequence");
        };
        assert_eq!(items[0].value, Value::Scalar(scalar("x", true)));
        assert_eq!(items[0].location, Location { line: 3, column: 5 });
        assert_eq!(items[1].value, Value::Scalar(scalar("y", false)));
    }

    #[test]
    fn quoted_and_block_scalars_are_not_plain() {
        let root = parse("a: \"x\"\nb: |\n  text\nc: >\n  folded\n").unwrap();
        for entry in mapping(&root) {
            let Value::Scalar(s) = &entry.value.value else {
                panic!("expected a scalar");
            };
            assert!(!s.plain, "key {}", entry.key);
        }
    }

    #[test]
    fn empty_value_is_a_plain_empty_scalar() {
        let root = parse("a:\n").unwrap();
        assert_eq!(
            mapping(&root)[0].value.value,
            Value::Scalar(scalar("", true))
        );
    }

    #[test]
    fn core_schema_keeps_yaml_1_1_booleans_as_strings() {
        for word in ["yes", "no", "on", "off", "y", "n", "Yes", "NO", "On", "OFF"] {
            assert_eq!(scalar(word, true).resolve(), Resolved::Str(word), "{word}");
        }
    }

    #[test]
    fn core_schema_resolves_null_bool_int_and_float() {
        for word in ["", "~", "null", "Null", "NULL"] {
            assert_eq!(scalar(word, true).resolve(), Resolved::Null, "{word:?}");
        }
        for word in ["true", "True", "TRUE"] {
            assert_eq!(scalar(word, true).resolve(), Resolved::Bool(true));
        }
        for word in ["false", "False", "FALSE"] {
            assert_eq!(scalar(word, true).resolve(), Resolved::Bool(false));
        }
        for (word, value) in [
            ("0", 0),
            ("443", 443),
            ("-5", -5),
            ("+7", 7),
            ("0o17", 15),
            ("0x1F", 31),
        ] {
            assert_eq!(
                scalar(word, true).resolve(),
                Resolved::Int(Some(value)),
                "{word}"
            );
        }
        assert_eq!(
            scalar("99999999999999999999", true).resolve(),
            Resolved::Int(None)
        );
        for (word, value) in [
            ("2.00", 2.0),
            ("0.5", 0.5),
            (".5", 0.5),
            ("-1.5", -1.5),
            ("1e3", 1000.0),
            ("1.", 1.0),
        ] {
            assert_eq!(
                scalar(word, true).resolve(),
                Resolved::Float(value),
                "{word}"
            );
        }
        assert_eq!(
            scalar(".inf", true).resolve(),
            Resolved::Float(f64::INFINITY)
        );
        assert_eq!(
            scalar("-.Inf", true).resolve(),
            Resolved::Float(f64::NEG_INFINITY)
        );
        assert!(matches!(scalar(".nan", true).resolve(), Resolved::Float(f) if f.is_nan()));
    }

    #[test]
    fn non_core_spellings_stay_strings() {
        for word in [
            "TRUE ",
            "tRUE",
            "0b101",
            "1_000",
            "0x",
            "0o8",
            "1.2.3",
            "30m",
            "2Gi",
            "1e",
            "inf",
            "NaN",
            ".NAn",
            "2027-03-31",
            "harness/v1",
            "-",
        ] {
            assert_eq!(
                scalar(word, true).resolve(),
                Resolved::Str(word),
                "{word:?}"
            );
        }
    }

    #[test]
    fn quoted_scalars_are_always_strings() {
        for word in ["true", "443", "null", "", "2.0"] {
            assert_eq!(
                scalar(word, false).resolve(),
                Resolved::Str(word),
                "{word:?}"
            );
        }
    }

    #[test]
    fn type_names_are_japanese() {
        assert_eq!(Resolved::Null.type_name(), "null");
        assert_eq!(Resolved::Bool(true).type_name(), "真偽値");
        assert_eq!(Resolved::Int(Some(1)).type_name(), "整数");
        assert_eq!(Resolved::Float(1.0).type_name(), "小数");
        assert_eq!(Resolved::Str("x").type_name(), "文字列");
        assert_eq!(Value::Sequence(Vec::new()).type_name(), "配列");
        assert_eq!(Value::Mapping(Vec::new()).type_name(), "マッピング");
    }

    #[test]
    fn duplicate_key_is_rejected_with_both_locations() {
        let err =
            parse("tools:\n  - name: a\n    approval: required\n    approval: none\n").unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::DuplicateKey);
        assert_eq!(
            err.path,
            FieldPath::root().field("tools").index(0).field("approval")
        );
        assert_eq!(err.location, Some(Location { line: 4, column: 5 }));
        assert!(err.reason.contains("approval"), "{}", err.reason);
        assert!(err.reason.contains("3行"), "{}", err.reason);
    }

    #[test]
    fn duplicate_key_is_rejected_at_top_level() {
        let err = parse("limits: {}\nlimits: {}\n").unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::DuplicateKey);
        assert_eq!(err.path, FieldPath::root().field("limits"));
    }

    #[test]
    fn anchors_and_aliases_are_rejected() {
        let err = parse("a: &x 1\nb: *x\n").unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::AnchorOrAlias);
        assert_eq!(err.path, FieldPath::root().field("a"));
        assert_eq!(err.location, Some(Location { line: 1, column: 4 }));

        let err = parse("a: *x\n").unwrap_err();
        assert!(
            matches!(
                err.kind,
                SchemaErrorKind::AnchorOrAlias | SchemaErrorKind::Syntax
            ),
            "{err:?}"
        );

        let err = parse("a: &list\n  - 1\n").unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::AnchorOrAlias);
    }

    #[test]
    fn exponential_alias_input_is_rejected_without_expansion() {
        use std::fmt::Write as _;

        let mut text = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..40 {
            let prev = i - 1;
            writeln!(
                text,
                "a{i}: &a{i} [*a{prev}, *a{prev}, *a{prev}, *a{prev}, *a{prev}]"
            )
            .unwrap();
        }
        let err = parse(&text).unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::AnchorOrAlias);
    }

    #[test]
    fn tags_are_rejected() {
        for text in [
            "a: !!str 1\n",
            "a: !custom x\n",
            "a: !!map {}\n",
            "!!str k: v\n",
        ] {
            let err = parse(text).unwrap_err();
            assert_eq!(err.kind, SchemaErrorKind::Tag, "{text:?}");
        }
    }

    #[test]
    fn non_scalar_keys_are_rejected() {
        let err = parse("? [a]\n: 1\n").unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::ComplexKey);
    }

    #[test]
    fn syntax_errors_carry_a_location() {
        let err = parse("a: [1, 2\n").unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::Syntax);
        assert_eq!(err.location, Some(Location { line: 2, column: 1 }));
        assert!(!err.reason.is_empty());
    }

    #[test]
    fn empty_stream_is_rejected() {
        for text in ["", "# only a comment\n", "\n\n"] {
            let err = parse(text).unwrap_err();
            assert_eq!(err.kind, SchemaErrorKind::Empty, "{text:?}");
        }
    }

    #[test]
    fn multiple_documents_are_rejected() {
        let err = parse("a: 1\n---\nb: 2\n").unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::MultipleDocuments);
        assert_eq!(err.location.map(|l| l.line), Some(2));
    }

    #[test]
    fn single_explicit_document_is_accepted() {
        let root = parse("---\na: 1\n...\n").unwrap();
        assert_eq!(mapping(&root)[0].key, "a");
    }

    #[test]
    fn nesting_up_to_the_limit_is_accepted_and_deeper_is_rejected() {
        let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        parse(&ok).unwrap();

        let deep = MAX_DEPTH + 1;
        let err = parse(&format!("{}{}", "[".repeat(deep), "]".repeat(deep))).unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::TooDeep);
    }

    #[test]
    fn hostile_nesting_does_not_overflow_the_stack() {
        let err = parse(&"[".repeat(100_000)).unwrap_err();
        assert!(
            matches!(err.kind, SchemaErrorKind::TooDeep | SchemaErrorKind::Syntax),
            "{err:?}"
        );
    }
}
