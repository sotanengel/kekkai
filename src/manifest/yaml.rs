//! Reads YAML text into a tree of nodes that remember where they came from.
//!
//! Only the subset of YAML 1.2 that a manifest needs is accepted: one
//! document, string keys, no anchors, aliases, or tags, and no duplicate
//! keys. Scalars keep their text and whether they were written plain, so the
//! schema can resolve types with the YAML 1.2 core schema (where `yes`, `no`,
//! `on`, and `off` stay strings).

use saphyr_parser::{Event, Marker, Parser, ScalarStyle, ScanError, Span, Tag};

use super::error::{Location, SchemaError, SchemaErrorKind};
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
        let text = self.text.as_str();
        if !self.plain {
            return Resolved::Str(text);
        }
        match text {
            "" | "~" | "null" | "Null" | "NULL" => return Resolved::Null,
            "true" | "True" | "TRUE" => return Resolved::Bool(true),
            "false" | "False" | "FALSE" => return Resolved::Bool(false),
            ".nan" | ".NaN" | ".NAN" => return Resolved::Float(f64::NAN),
            _ => {}
        }
        if let Some(int) = resolve_int(text) {
            return int;
        }
        if let Some(float) = resolve_float(text) {
            return Resolved::Float(float);
        }
        Resolved::Str(text)
    }
}

/// Core schema integers: `[-+]?[0-9]+`, `0o[0-7]+`, `0x[0-9a-fA-F]+`.
///
/// Returns `None` when `text` is not an integer at all.
fn resolve_int(text: &str) -> Option<Resolved<'static>> {
    let (digits, radix) = if let Some(octal) = text.strip_prefix("0o") {
        (octal, 8)
    } else if let Some(hex) = text.strip_prefix("0x") {
        (hex, 16)
    } else {
        let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
        if unsigned.is_empty() || !unsigned.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some(Resolved::Int(text.parse::<i64>().ok()));
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    Some(Resolved::Int(i64::from_str_radix(digits, radix).ok()))
}

/// Core schema floats:
/// `[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?` and `[-+]?\.inf`.
fn resolve_float(text: &str) -> Option<f64> {
    let (negative, unsigned) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if matches!(unsigned, ".inf" | ".Inf" | ".INF") {
        return Some(if negative {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        });
    }

    let bytes = unsigned.as_bytes();
    let count_digits = |from: usize| {
        bytes.get(from..).map_or(0, |rest| {
            rest.iter().take_while(|b| b.is_ascii_digit()).count()
        })
    };
    let mut pos = count_digits(0);
    let integer_digits = pos;
    let mut fraction_digits = 0;
    if bytes.get(pos) == Some(&b'.') {
        fraction_digits = count_digits(pos + 1);
        pos += 1 + fraction_digits;
    }
    if integer_digits == 0 && fraction_digits == 0 {
        return None;
    }
    if matches!(bytes.get(pos), Some(b'e' | b'E')) {
        pos += 1;
        if matches!(bytes.get(pos), Some(b'-' | b'+')) {
            pos += 1;
        }
        let exponent_digits = count_digits(pos);
        if exponent_digits == 0 {
            return None;
        }
        pos += exponent_digits;
    }
    if pos != bytes.len() {
        return None;
    }
    text.parse::<f64>().ok()
}

impl Resolved<'_> {
    /// The type name used in error messages.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "真偽値",
            Self::Int(_) => "整数",
            Self::Float(_) => "小数",
            Self::Str(_) => "文字列",
        }
    }
}

impl Value {
    /// The type name used in error messages.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Scalar(scalar) => scalar.resolve().type_name(),
            Self::Sequence(_) => "配列",
            Self::Mapping(_) => "マッピング",
        }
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
    Loader {
        events: Parser::new_from_str(text),
    }
    .document()
}

type Spanned<'input> = (Event<'input>, Span);

struct Loader<I> {
    events: I,
}

impl<'input, I> Loader<I>
where
    I: Iterator<Item = Result<Spanned<'input>, ScanError>>,
{
    fn document(&mut self) -> Result<Node, SchemaError> {
        let (event, span) = self.next()?;
        if !matches!(event, Event::StreamStart) {
            return Err(unexpected(&event, span));
        }
        let (event, span) = self.next()?;
        match event {
            Event::DocumentStart(_) => {}
            Event::StreamEnd => {
                return Err(SchemaError::new(
                    SchemaErrorKind::Empty,
                    FieldPath::root(),
                    None,
                    "宣言ファイルに YAML の文書がありません。",
                    "apiVersion、kind、metadata、model、runtime、limits を書いてください。",
                ));
            }
            other => return Err(unexpected(&other, span)),
        }

        let (event, span) = self.next()?;
        let root = self.node(event, span, &FieldPath::root(), 0)?;

        let (event, span) = self.next()?;
        if !matches!(event, Event::DocumentEnd) {
            return Err(unexpected(&event, span));
        }
        let (event, span) = self.next()?;
        match event {
            Event::StreamEnd => Ok(root),
            Event::DocumentStart(_) => Err(SchemaError::new(
                SchemaErrorKind::MultipleDocuments,
                FieldPath::root(),
                Some(location(span.start)),
                "宣言ファイルに YAML の文書が2つ以上あります（`---` で区切られています）。",
                "宣言は1つの文書にまとめ、2つ目以降の `---` を削除してください。",
            )),
            other => Err(unexpected(&other, span)),
        }
    }

    fn next(&mut self) -> Result<Spanned<'input>, SchemaError> {
        match self.events.next() {
            Some(Ok(spanned)) => Ok(spanned),
            Some(Err(err)) => Err(syntax_error(&err)),
            None => Err(SchemaError::new(
                SchemaErrorKind::Syntax,
                FieldPath::root(),
                None,
                "YAML の構文エラー: 文書が途中で終わっています。",
                "宣言ファイルが途中で切れていないか確認してください。",
            )),
        }
    }

    fn node(
        &mut self,
        event: Event<'input>,
        span: Span,
        path: &FieldPath,
        depth: usize,
    ) -> Result<Node, SchemaError> {
        let start = location(span.start);
        match event {
            Event::Scalar(text, style, anchor, tag) => {
                reject_anchor_and_tag(anchor, tag.as_deref(), path, start)?;
                Ok(Node {
                    value: Value::Scalar(Scalar {
                        text: text.into_owned(),
                        plain: matches!(style, ScalarStyle::Plain),
                    }),
                    location: start,
                })
            }
            Event::SequenceStart(anchor, tag) => {
                reject_anchor_and_tag(anchor, tag.as_deref(), path, start)?;
                check_depth(depth, path, start)?;
                let mut items = Vec::new();
                loop {
                    let (event, span) = self.next()?;
                    if matches!(event, Event::SequenceEnd) {
                        break;
                    }
                    let item = self.node(event, span, &path.index(items.len()), depth + 1)?;
                    items.push(item);
                }
                Ok(Node {
                    value: Value::Sequence(items),
                    location: start,
                })
            }
            Event::MappingStart(anchor, tag) => {
                reject_anchor_and_tag(anchor, tag.as_deref(), path, start)?;
                check_depth(depth, path, start)?;
                self.mapping(path, depth, start)
            }
            Event::Alias(_) => Err(anchor_or_alias_error(path, start, "エイリアス（*名前）")),
            other => Err(unexpected(&other, span)),
        }
    }

    fn mapping(
        &mut self,
        path: &FieldPath,
        depth: usize,
        start: Location,
    ) -> Result<Node, SchemaError> {
        let mut entries: Vec<Entry> = Vec::new();
        loop {
            let (event, span) = self.next()?;
            let key_location = location(span.start);
            let key = match event {
                Event::MappingEnd => break,
                Event::Scalar(text, _, anchor, tag) => {
                    reject_anchor_and_tag(anchor, tag.as_deref(), path, key_location)?;
                    text.into_owned()
                }
                Event::Alias(_) => {
                    return Err(anchor_or_alias_error(
                        path,
                        key_location,
                        "エイリアス（*名前）",
                    ));
                }
                _ => {
                    return Err(SchemaError::new(
                        SchemaErrorKind::ComplexKey,
                        path.clone(),
                        Some(key_location),
                        "マッピングのキーに配列やマッピングが使われています。キーは文字列だけです。",
                        "`名前: 値` の形で、キーを文字列にしてください。",
                    ));
                }
            };
            let key_path = path.field(&key);
            if let Some(first) = entries.iter().find(|entry| entry.key == key) {
                return Err(SchemaError::new(
                    SchemaErrorKind::DuplicateKey,
                    key_path,
                    Some(key_location),
                    format!(
                        "キー {key} が重複しています（最初は{}行{}列）。後に書いた値で前の値が上書きされると、権限が意図せず変わるためエラーにしています。",
                        first.key_location.line, first.key_location.column
                    ),
                    format!("{key} を1つにまとめ、もう一方を削除してください。"),
                ));
            }
            let (event, span) = self.next()?;
            let value = self.node(event, span, &key_path, depth + 1)?;
            entries.push(Entry {
                key,
                key_location,
                value,
            });
        }
        Ok(Node {
            value: Value::Mapping(entries),
            location: start,
        })
    }
}

fn location(marker: Marker) -> Location {
    Location {
        line: marker.line(),
        column: marker.col() + 1,
    }
}

fn check_depth(depth: usize, path: &FieldPath, start: Location) -> Result<(), SchemaError> {
    if depth < MAX_DEPTH {
        return Ok(());
    }
    Err(SchemaError::new(
        SchemaErrorKind::TooDeep,
        path.clone(),
        Some(start),
        format!("配列やマッピングの入れ子が{MAX_DEPTH}段を超えています。"),
        "宣言のスキーマに合わせて入れ子を浅くしてください。",
    ))
}

fn reject_anchor_and_tag(
    anchor: usize,
    tag: Option<&Tag>,
    path: &FieldPath,
    start: Location,
) -> Result<(), SchemaError> {
    if anchor != 0 {
        return Err(anchor_or_alias_error(path, start, "アンカー（&名前）"));
    }
    if let Some(tag) = tag {
        return Err(SchemaError::new(
            SchemaErrorKind::Tag,
            path.clone(),
            Some(start),
            format!(
                "タグ {} が使われています。宣言ではタグを使えません。",
                display_tag(tag)
            ),
            "タグを外し、値をそのまま書いてください。文字列にしたい値は \"...\" で囲んでください。",
        ));
    }
    Ok(())
}

fn display_tag(tag: &Tag) -> String {
    match tag.handle.as_str() {
        "tag:yaml.org,2002:" => format!("!!{}", tag.suffix),
        handle => format!("{handle}{}", tag.suffix),
    }
}

fn anchor_or_alias_error(path: &FieldPath, start: Location, what: &str) -> SchemaError {
    SchemaError::new(
        SchemaErrorKind::AnchorOrAlias,
        path.clone(),
        Some(start),
        format!(
            "{what}が使われています。宣言では権限がどこで与えられているかを1か所で読めるよう、アンカーとエイリアスを使えません。"
        ),
        "参照先の値をこの場所に直接書いてください。",
    )
}

fn syntax_error(err: &ScanError) -> SchemaError {
    SchemaError::new(
        SchemaErrorKind::Syntax,
        FieldPath::root(),
        Some(location(*err.marker())),
        format!("YAML の構文エラー: {}", err.info()),
        "表示された位置の前後のインデント、引用符、括弧の対応を確認してください。",
    )
}

fn unexpected(event: &Event<'_>, span: Span) -> SchemaError {
    SchemaError::new(
        SchemaErrorKind::Syntax,
        FieldPath::root(),
        Some(location(span.start)),
        format!("YAML の構文エラー: 予期しない要素 {event:?} があります。"),
        "表示された位置の前後のインデント、引用符、括弧の対応を確認してください。",
    )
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
