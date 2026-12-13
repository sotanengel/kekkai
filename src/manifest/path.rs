//! Field paths such as `tools[0].command` that point into a manifest.
//!
//! The canonical form uses indices for array elements, as in the design
//! document's JSON output (`tools[1].credentials[0]`).

use std::fmt;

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
        let _ = name;
        Self::default()
    }

    /// This path extended by an array index.
    #[must_use]
    pub fn index(&self, index: usize) -> Self {
        let _ = index;
        Self::default()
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
        None
    }

    /// Reads the canonical form: `name`, `name.child`, and `name[0]` steps.
    ///
    /// # Errors
    ///
    /// Returns where the text stops matching the grammar.
    pub fn parse(text: &str) -> Result<Self, FieldPathSyntaxError> {
        let _ = text;
        Err(FieldPathSyntaxError { offset: 0 })
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = f;
        Ok(())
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
}
