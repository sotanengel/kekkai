//! Maps field paths back to positions in the manifest text.
//!
//! The typed model carries no positions. Rules report paths, and output
//! looks the positions up here.

use std::collections::BTreeMap;

use super::error::Location;
use super::path::FieldPath;
use super::yaml::Node;

/// Where each field and array element of a manifest starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceMap {
    locations: BTreeMap<FieldPath, Location>,
}

impl SourceMap {
    /// Records every mapping key and array element of `root`.
    ///
    /// A mapping entry is located at its key, an array element at its start.
    #[must_use]
    pub fn build(root: &Node) -> Self {
        let _ = root;
        Self::default()
    }

    /// The position of `path`, or of its nearest present ancestor when the
    /// field itself is missing. `None` when only the root would match.
    #[must_use]
    pub fn locate(&self, path: &FieldPath) -> Option<Location> {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::SourceMap;
    use crate::manifest::error::Location;
    use crate::manifest::path::FieldPath;
    use crate::manifest::yaml::parse;

    fn at(line: usize, column: usize) -> Location {
        Location { line, column }
    }

    #[test]
    fn keys_and_elements_are_located() {
        let root =
            parse("tools:\n  - name: a\n    command: \"x y\"\nlimits:\n  cost: {}\n").unwrap();
        let map = SourceMap::build(&root);
        let tools = FieldPath::root().field("tools");
        assert_eq!(map.locate(&tools), Some(at(1, 1)));
        assert_eq!(map.locate(&tools.index(0)), Some(at(2, 5)));
        assert_eq!(map.locate(&tools.index(0).field("command")), Some(at(3, 5)));
        assert_eq!(
            map.locate(&FieldPath::root().field("limits").field("cost")),
            Some(at(5, 3))
        );
    }

    #[test]
    fn missing_fields_fall_back_to_the_nearest_ancestor() {
        let root = parse("limits:\n  cost: {}\n").unwrap();
        let map = SourceMap::build(&root);
        let missing = FieldPath::root()
            .field("limits")
            .field("cost")
            .field("per_task_usd");
        assert_eq!(map.locate(&missing), Some(at(2, 3)));
        assert_eq!(map.locate(&FieldPath::root().field("waivers")), None);
        assert_eq!(map.locate(&FieldPath::root()), None);
    }
}
