//! The SHA-256 of a manifest file's bytes, written `sha256:<hex>`.

use std::fmt;

/// The hash of the exact bytes of a manifest file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ManifestHash([u8; 32]);

/// Why a string is not a `sha256:<64 lower-case hex digits>` hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashSyntaxError;

impl ManifestHash {
    /// Hashes `bytes`.
    #[must_use]
    pub fn of(_bytes: &[u8]) -> Self {
        Self([0; 32])
    }

    /// The first hex digits, for human output.
    #[must_use]
    pub fn short(&self) -> String {
        String::new()
    }

    /// Reads the `sha256:<hex>` form.
    ///
    /// # Errors
    ///
    /// Fails unless `text` is `sha256:` and 64 lower-case hex digits.
    pub fn parse(_text: &str) -> Result<Self, HashSyntaxError> {
        Err(HashSyntaxError)
    }
}

impl fmt::Display for ManifestHash {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ManifestHash;

    const EMPTY: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn known_inputs_have_known_hashes() {
        assert_eq!(ManifestHash::of(b"").to_string(), EMPTY);
        assert_eq!(ManifestHash::of(b"abc").to_string(), ABC);
        assert_eq!(
            ManifestHash::of(include_bytes!("../../tests/fixtures/safe.yaml")).to_string(),
            "sha256:7ef3ec8a17e24492027ddf9e8afd5a30f4d1fef42117b35f1e4c168fb1601729"
        );
    }

    #[test]
    fn the_short_form_is_the_first_twelve_digits() {
        assert_eq!(ManifestHash::of(b"abc").short(), "ba7816bf8f01");
    }

    #[test]
    fn parse_reads_what_display_writes() {
        for text in [EMPTY, ABC] {
            assert_eq!(ManifestHash::parse(text).unwrap().to_string(), text);
        }
        assert_eq!(ManifestHash::parse(ABC), Ok(ManifestHash::of(b"abc")));
    }

    #[test]
    fn parse_rejects_other_forms() {
        let digits = ABC.trim_start_matches("sha256:");
        for text in [
            "",
            "sha256:",
            digits,
            &format!("SHA256:{digits}"),
            &format!("sha1:{digits}"),
            &format!("sha256:{}", digits.to_uppercase()),
            &format!("sha256:{}", &digits[1..]),
            &format!("sha256:{digits}0"),
            &format!("sha256:{}g", &digits[1..]),
            &format!(" sha256:{digits}"),
            &format!("sha256:{}é", &digits[2..]),
        ] {
            assert!(ManifestHash::parse(text).is_err(), "{text:?}");
        }
    }
}
