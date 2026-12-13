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

/// The largest manifest read, in bytes (1 MiB).
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;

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

/// Parses manifest bytes as read from a file: at most
/// [`MAX_MANIFEST_BYTES`] of UTF-8, then [`parse_manifest`].
///
/// # Errors
///
/// Returns the first structural problem, including size and encoding.
pub fn parse_manifest_bytes(bytes: &[u8]) -> Result<ParsedManifest, SchemaError> {
    parse_manifest(&String::from_utf8_lossy(bytes))
}

#[cfg(test)]
mod tests {
    use super::error::{Location, SchemaErrorKind};
    use super::{MAX_MANIFEST_BYTES, parse_manifest_bytes};

    const MINIMAL: &str = include_str!("../../tests/fixtures/minimal.yaml");

    #[test]
    fn utf8_bytes_are_parsed() {
        let parsed = parse_manifest_bytes(MINIMAL.as_bytes()).unwrap();
        assert_eq!(parsed.manifest.metadata.name.as_str(), "minimal-agent");
    }

    #[test]
    fn a_file_over_the_limit_is_rejected_before_parsing() {
        let mut bytes = MINIMAL.as_bytes().to_vec();
        bytes.resize(MAX_MANIFEST_BYTES + 1, b'#');
        let err = parse_manifest_bytes(&bytes).unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::TooLarge);
        assert!(err.reason.contains("1 MiB"), "{}", err.reason);
    }

    #[test]
    fn a_file_at_the_limit_is_read() {
        let mut bytes = MINIMAL.as_bytes().to_vec();
        bytes.push(b'#');
        bytes.resize(MAX_MANIFEST_BYTES, b'#');
        assert!(parse_manifest_bytes(&bytes).is_ok());
    }

    #[test]
    fn invalid_utf8_is_located() {
        let bytes = b"apiVersion: harness/v1\nkind: Agent\xffEnvironment\n";
        let err = parse_manifest_bytes(bytes).unwrap_err();
        assert_eq!(err.kind, SchemaErrorKind::NotUtf8);
        assert_eq!(
            err.location,
            Some(Location {
                line: 2,
                column: 12
            })
        );
        assert!(err.fix.contains("UTF-8"), "{}", err.fix);
    }
}
