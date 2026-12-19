//! The manifest (`harness.yaml`): reading, the typed model, and its schema.

pub mod decode;
pub mod error;
pub(crate) mod fields;
pub mod hash;
pub mod interpolation;
pub mod model;
pub mod path;
pub mod schema_def;
pub mod source_map;
pub mod values;
pub mod yaml;

use self::error::{Location, SchemaError, SchemaErrorKind};
use self::model::{Draft, Manifest};
use self::path::FieldPath;
use self::source_map::SourceMap;
use crate::names;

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
    let source_map = SourceMap::build(&root);
    let manifest = decode::decode(&root).map_err(|mut err| {
        // Some checks, such as unique names, run on decoded values that
        // carry no position; the field's path still finds it.
        if err.location.is_none() {
            err.location = source_map.locate(&err.path);
        }
        err
    })?;
    Ok(ParsedManifest {
        manifest,
        source_map,
    })
}

/// Parses manifest bytes as read from a file: at most
/// [`MAX_MANIFEST_BYTES`] of UTF-8, then [`parse_manifest`].
///
/// # Errors
///
/// Returns the first structural problem, including size and encoding.
pub fn parse_manifest_bytes(bytes: &[u8]) -> Result<ParsedManifest, SchemaError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(SchemaError::new(
            SchemaErrorKind::TooLarge,
            FieldPath::root(),
            None,
            format!(
                "宣言ファイルが大きすぎます。{} が読むのは 1 MiB（{MAX_MANIFEST_BYTES} バイト）までです。",
                names::COMMAND
            ),
            "宣言ファイルを 1 MiB 以下にしてください。手書きの宣言がこの大きさになることは想定していません。",
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        let valid = String::from_utf8_lossy(bytes.get(..err.valid_up_to()).unwrap_or_default());
        let line = valid.matches('\n').count() + 1;
        let column = valid
            .rsplit('\n')
            .next()
            .map_or(0, |last| last.chars().count())
            + 1;
        SchemaError::new(
            SchemaErrorKind::NotUtf8,
            FieldPath::root(),
            Some(Location { line, column }),
            format!("宣言ファイルが UTF-8 ではありません（{line}行{column}列に不正なバイト）。"),
            "宣言ファイルを UTF-8 で保存し直してください。",
        )
    })?;
    parse_manifest(text)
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
    fn a_duplicate_name_is_located_at_the_second_declaration() {
        const SAFE: &str = include_str!("../../tests/fixtures/safe.yaml");
        for (from, to, line) in [
            ("  - name: slack-draft", "  - name: doc-search", 49),
            (
                "  - name: slack-bot-token",
                "  - name: anthropic-api-key",
                69,
            ),
        ] {
            let err = parse_manifest_bytes(SAFE.replacen(from, to, 1).as_bytes()).unwrap_err();
            assert_eq!(err.kind, SchemaErrorKind::DuplicateName);
            assert_eq!(err.location, Some(Location { line, column: 5 }), "{to}");
        }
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
