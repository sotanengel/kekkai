//! Field paths such as `tools[0].command` that point into a manifest.
//!
//! The canonical form uses indices for array elements, as in the design
//! document's JSON output (`tools[1].credentials[0]`).

use std::fmt;

use serde::{Serialize, Serializer};

/// One step of a [`FieldPath`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Segment {
    /// A mapping key.
    Field(String),
    /// An array index, starting at 0.
    Index(usize),
}

/// A location in the manifest tree, independent of line numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldPath(Vec<Segment>);

/// Why a string could not be read as a [`FieldPath`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldPathSyntaxError {
    /// Byte offset of the first character that does not fit the grammar.
    pub offset: usize,
}

impl FieldPath {
    /// The path of the whole document.
    #[must_use]
    pub fn root() -> Self {
        Self::default()
    }

    /// This path extended by a mapping key.
    #[must_use]
    pub fn field(&self, name: &str) -> Self {
        self.with(Segment::Field(name.to_owned()))
    }

    /// This path extended by an array index.
    #[must_use]
    pub fn index(&self, index: usize) -> Self {
        self.with(Segment::Index(index))
    }

    fn with(&self, segment: Segment) -> Self {
        let mut segments = self.0.clone();
        segments.push(segment);
        Self(segments)
    }

    /// Whether this is the path of the whole document.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The segments from the root.
    #[must_use]
    pub fn segments(&self) -> &[Segment] {
        &self.0
    }

    /// The path one step closer to the root, or `None` for the root.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let (_, rest) = self.0.split_last()?;
        Some(Self(rest.to_vec()))
    }

    /// The path for people, with the elements of top-level named arrays
    /// (such as `tools[mail-reader]`) shown by name.
    ///
    /// `name_of(section, index)` gives the name of element `index` of the
    /// top-level array `section`, if it has one. An element keeps its index
    /// when it has no name or its name is all digits, which would read as
    /// an index.
    #[must_use]
    pub fn to_named_string(&self, name_of: impl Fn(&str, usize) -> Option<String>) -> String {
        let mut text = String::new();
        for (i, segment) in self.0.iter().enumerate() {
            match segment {
                Segment::Field(name) if i == 0 => text.push_str(name),
                Segment::Field(name) => {
                    text.push('.');
                    text.push_str(name);
                }
                Segment::Index(index) => {
                    let name = match (i, self.0.first()) {
                        (1, Some(Segment::Field(section))) => name_of(section, *index)
                            .filter(|name| !name.bytes().all(|b| b.is_ascii_digit())),
                        _ => None,
                    };
                    text.push('[');
                    text.push_str(&name.unwrap_or_else(|| index.to_string()));
                    text.push(']');
                }
            }
        }
        text
    }

    /// Reads the canonical form: `name`, `name.child`, and `name[0]` steps.
    ///
    /// Names are lower-case snake case like the schema's keys. Indices are
    /// decimal without leading zeros.
    ///
    /// # Errors
    ///
    /// Returns where the text stops matching the grammar.
    pub fn parse(text: &str) -> Result<Self, FieldPathSyntaxError> {
        let bytes = text.as_bytes();
        let mut segments = Vec::new();
        let mut pos = 0;
        loop {
            let name_end = scan_name(bytes, pos);
            if name_end == pos {
                return Err(FieldPathSyntaxError { offset: pos });
            }
            segments.push(Segment::Field(text[pos..name_end].to_owned()));
            pos = name_end;

            while bytes.get(pos) == Some(&b'[') {
                let start = pos + 1;
                let digits_end = start
                    + bytes[start..]
                        .iter()
                        .take_while(|b| b.is_ascii_digit())
                        .count();
                let digits = &text[start..digits_end];
                let leading_zero = digits.len() > 1 && digits.starts_with('0');
                let index = match digits.parse::<usize>() {
                    Ok(index) if !leading_zero => index,
                    _ => return Err(FieldPathSyntaxError { offset: start }),
                };
                if bytes.get(digits_end) != Some(&b']') {
                    return Err(FieldPathSyntaxError { offset: digits_end });
                }
                segments.push(Segment::Index(index));
                pos = digits_end + 1;
            }

            match bytes.get(pos) {
                None => return Ok(Self(segments)),
                Some(b'.') => pos += 1,
                Some(_) => return Err(FieldPathSyntaxError { offset: pos }),
            }
        }
    }
}

/// Returns the end of the `[a-z_][a-z0-9_]*` name starting at `start`.
fn scan_name(bytes: &[u8], start: usize) -> usize {
    match bytes.get(start) {
        Some(b) if b.is_ascii_lowercase() || *b == b'_' => {}
        _ => return start,
    }
    start
        + bytes[start..]
            .iter()
            .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || **b == b'_')
            .count()
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, segment) in self.0.iter().enumerate() {
            match segment {
                Segment::Field(name) if i == 0 => f.write_str(name)?,
                Segment::Field(name) => write!(f, ".{name}")?,
                Segment::Index(index) => write!(f, "[{index}]")?,
            }
        }
        Ok(())
    }
}

impl Serialize for FieldPath {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{FieldPath, FieldPathSyntaxError, Segment};

    #[test]
    fn root_displays_as_empty_text() {
        assert_eq!(FieldPath::root().to_string(), "");
        assert!(FieldPath::root().is_root());
    }

    #[test]
    fn fields_are_joined_with_dots_and_indices_use_brackets() {
        let path = FieldPath::root().field("tools").index(0).field("command");
        assert_eq!(path.to_string(), "tools[0].command");

        let path = FieldPath::root()
            .field("runtime")
            .field("network")
            .field("egress")
            .index(2);
        assert_eq!(path.to_string(), "runtime.network.egress[2]");
    }

    #[test]
    fn parent_walks_towards_the_root() {
        let path = FieldPath::root().field("tools").index(1);
        assert_eq!(path.parent(), Some(FieldPath::root().field("tools")));
        assert_eq!(
            FieldPath::root().field("tools").parent(),
            Some(FieldPath::root())
        );
        assert_eq!(FieldPath::root().parent(), None);
    }

    #[test]
    fn parse_reads_the_canonical_form() {
        let path = FieldPath::parse("runtime.network.egress[2]").unwrap();
        assert_eq!(
            path.segments(),
            [
                Segment::Field("runtime".into()),
                Segment::Field("network".into()),
                Segment::Field("egress".into()),
                Segment::Index(2),
            ]
        );
        assert_eq!(
            FieldPath::parse("tools[0].credentials[1]")
                .unwrap()
                .to_string(),
            "tools[0].credentials[1]"
        );
        assert_eq!(
            FieldPath::parse("limits.cost.per_task_usd")
                .unwrap()
                .to_string(),
            "limits.cost.per_task_usd"
        );
    }

    #[test]
    fn parse_rejects_text_outside_the_grammar() {
        for (text, offset) in [
            ("", 0),
            (".tools", 0),
            ("tools.", 6),
            ("tools..name", 6),
            ("tools[slack-send]", 6),
            ("tools[]", 6),
            ("tools[0", 7),
            ("[0]", 0),
            ("tools[0]x", 8),
            ("Tools", 0),
            ("tools[01]", 6),
            ("tools[99999999999999999999999]", 6),
        ] {
            assert_eq!(
                FieldPath::parse(text),
                Err(FieldPathSyntaxError { offset }),
                "text: {text:?}"
            );
        }
    }

    #[test]
    fn named_form_uses_names_of_top_level_named_elements() {
        let name_of = |section: &str, index: usize| match (section, index) {
            ("tools", 0) => Some("mail-reader".to_owned()),
            ("tools", 1) => Some("2024".to_owned()),
            ("credentials", 0) => Some("gmail-token".to_owned()),
            _ => None,
        };
        let tools = FieldPath::root().field("tools");
        for (path, expected) in [
            (
                tools.index(0).field("command"),
                "tools[mail-reader].command",
            ),
            (
                tools.index(0).field("credentials").index(1),
                "tools[mail-reader].credentials[1]",
            ),
            (tools.index(0), "tools[mail-reader]"),
            (tools.index(1).field("command"), "tools[1].command"),
            (tools.index(5), "tools[5]"),
            (tools.clone(), "tools"),
            (
                FieldPath::root()
                    .field("credentials")
                    .index(0)
                    .field("scope"),
                "credentials[gmail-token].scope",
            ),
            (
                FieldPath::root()
                    .field("runtime")
                    .field("network")
                    .field("egress")
                    .index(0),
                "runtime.network.egress[0]",
            ),
            (FieldPath::root().field("limits"), "limits"),
            (FieldPath::root(), ""),
        ] {
            assert_eq!(path.to_named_string(name_of), expected, "{path}");
        }
    }
}
