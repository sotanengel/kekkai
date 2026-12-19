//! Shared mapping-key checks for declaration files.
//!
//! Harness and boundary decoding both reject unknown keys against the lists
//! in [`super::schema_def`].

use super::error::{Location, SchemaError, SchemaErrorKind as Kind};
use super::path::FieldPath;
use super::yaml::{Entry, Node, Resolved, Value};
use crate::names;
use crate::suggest::closest;

/// A value in the tree with its path and where its key (or element) starts.
pub(crate) struct Field<'a> {
    pub(crate) node: &'a Node,
    pub(crate) path: FieldPath,
    /// Where the key of this value is; `None` for the document root.
    pub(crate) anchor: Option<Location>,
}

/// The keys of one mapping, checked against the schema's list.
pub(crate) struct Fields<'a> {
    path: FieldPath,
    anchor: Option<Location>,
    entries: &'a [Entry],
    taken: Vec<bool>,
}

impl<'a> Fields<'a> {
    /// Requires `field` to be a mapping whose keys are all in `allowed`.
    pub(crate) fn of(field: &Field<'a>, allowed: &[&str]) -> Result<Self, SchemaError> {
        let Value::Mapping(entries) = &field.node.value else {
            return Err(type_mismatch(
                field.node,
                &field.path,
                "マッピング",
                &format!("{}: の下に `キー: 値` を並べる形", last_key(&field.path)),
            ));
        };
        if let Some(entry) = entries
            .iter()
            .find(|entry| !allowed.contains(&entry.key.as_str()))
        {
            return Err(unknown_field(&field.path, entry, allowed));
        }
        Ok(Self {
            path: field.path.clone(),
            anchor: field.anchor,
            entries,
            taken: vec![false; entries.len()],
        })
    }

    pub(crate) fn take(&mut self, key: &str) -> Option<Field<'a>> {
        let index = self.entries.iter().position(|entry| entry.key == key)?;
        self.taken[index] = true;
        let entry = &self.entries[index];
        Some(Field {
            node: &entry.value,
            path: self.path.field(key),
            anchor: Some(entry.key_location),
        })
    }

    pub(crate) fn require(&mut self, key: &str, example: &str) -> Result<Field<'a>, SchemaError> {
        self.take(key).ok_or_else(|| {
            self.missing(
                key,
                format!("必須の {key} がありません。"),
                format!("{example} を追加してください。"),
            )
        })
    }

    pub(crate) fn missing(&self, key: &str, reason: String, fix: String) -> SchemaError {
        SchemaError::new(
            Kind::MissingField,
            self.path.field(key),
            self.anchor,
            reason,
            fix,
        )
    }

    /// Fails when `key` is present, which is not allowed in this combination.
    pub(crate) fn forbid(
        &mut self,
        key: &str,
        reason: String,
        fix: String,
    ) -> Result<(), SchemaError> {
        match self.take(key) {
            None => Ok(()),
            Some(field) => Err(SchemaError::new(
                Kind::ForbiddenField,
                field.path,
                field.anchor,
                reason,
                fix,
            )),
        }
    }

    /// Fails when a key passed the unknown-field check but was never read,
    /// so that no accepted key is ever silently ignored.
    pub(crate) fn finish(self) -> Result<(), SchemaError> {
        match self
            .entries
            .iter()
            .zip(&self.taken)
            .find(|(_, taken)| !**taken)
        {
            None => Ok(()),
            Some((entry, _)) => Err(SchemaError::new(
                Kind::Internal,
                self.path.field(&entry.key),
                Some(entry.key_location),
                format!(
                    "内部エラー: {} が {} を読み取っていません。",
                    names::COMMAND,
                    entry.key
                ),
                format!(
                    "{} の不具合です。この宣言を添えて報告してください。",
                    names::COMMAND
                ),
            )),
        }
    }
}

pub(crate) fn last_key(path: &FieldPath) -> String {
    match path.segments().last() {
        Some(super::path::Segment::Field(name)) => name.clone(),
        _ => path.to_string(),
    }
}

/// The path as the subject of a sentence: `最上位` for the root, and a
/// space before the particle that follows a path such as `tools[0]`.
pub(crate) fn place(path: &FieldPath) -> String {
    if path.is_root() {
        "最上位".to_owned()
    } else {
        format!("{path} ")
    }
}

/// `text` followed by a space when it ends in an ASCII character, so that
/// a Japanese particle does not stick to a quoted value or a number.
pub(crate) fn before_particle(text: &str) -> String {
    if text.ends_with(|c: char| c.is_ascii_graphic()) {
        format!("{text} ")
    } else {
        text.to_owned()
    }
}

fn unknown_field(path: &FieldPath, entry: &Entry, allowed: &[&str]) -> SchemaError {
    let key = &entry.key;
    let list = allowed.join(", ");
    let fix = match closest(key, allowed) {
        Some(intended) => format!(
            "{intended} の書き間違いではありませんか。{}に書けるフィールド: {list}",
            place(path)
        ),
        None => format!(
            "{key} を削除してください。{}に書けるフィールド: {list}",
            place(path)
        ),
    };
    SchemaError::new(
        Kind::UnknownField,
        path.field(key),
        Some(entry.key_location),
        format!(
            "未知のフィールド {key} があります。書き間違いで権限が意図せず緩むのを防ぐため、未知のフィールドはエラーにしています。"
        ),
        fix,
    )
}

/// How a node looks in an error message.
pub(crate) fn describe(node: &Node) -> String {
    match &node.value {
        Value::Scalar(scalar) => match scalar.resolve() {
            Resolved::Null => "値なし（null）".to_owned(),
            Resolved::Str(text) => format!("文字列 \"{text}\""),
            other => format!("{} {}", other.type_name(), scalar.text),
        },
        other => other.type_name().to_owned(),
    }
}

pub(crate) fn type_mismatch(
    node: &Node,
    path: &FieldPath,
    expected: &str,
    example: &str,
) -> SchemaError {
    let resolved = match &node.value {
        Value::Scalar(scalar) => Some((scalar, scalar.resolve())),
        _ => None,
    };
    let fix = match resolved {
        Some((_, Resolved::Null)) => format!("値を書いてください（例: {example}）。"),
        Some((scalar, Resolved::Bool(_) | Resolved::Int(_) | Resolved::Float(_)))
            if expected == "文字列" =>
        {
            format!("\"{}\" のように引用符で囲んでください。", scalar.text)
        }
        Some((_, Resolved::Str(_))) if expected == "真偽値" => {
            "true か false を書いてください（YAML 1.2 では yes/no/on/off や引用符で囲んだ値は真偽値ではありません）。"
                .to_owned()
        }
        Some((scalar, Resolved::Str(text)))
            if !scalar.plain && matches!(expected, "整数" | "数値") =>
        {
            format!("引用符を外して {text} と書いてください。")
        }
        _ => format!("{example} のように書いてください。"),
    };
    SchemaError::new(
        Kind::TypeMismatch,
        path.clone(),
        Some(node.location),
        format!(
            "{expected}が必要ですが、{}が書かれています。",
            before_particle(&describe(node))
        ),
        fix,
    )
}
