//! The manifest (`harness.yaml`): reading, the typed model, and its schema.

pub mod decode;
pub mod error;
pub mod interpolation;
pub mod model;
pub mod path;
pub mod source_map;
pub mod values;
pub mod yaml;

use self::error::SchemaError;
use self::model::{Draft, Manifest};
use self::source_map::SourceMap;

/// A manifest that passed the schema, with the positions of its fields.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedManifest {
    /// The typed model.
    pub manifest: Manifest<Draft>,
    /// Where each field is in the text.
    pub source_map: SourceMap,
}

/// Parses manifest text and checks it against the schema.
///
/// # Errors
///
/// Returns the first structural schema violation.
pub fn parse_manifest(text: &str) -> Result<ParsedManifest, SchemaError> {
    let root = yaml::parse(text)?;
    let manifest = decode::decode(&root)?;
    Ok(ParsedManifest {
        manifest,
        source_map: SourceMap::build(&root),
    })
}
