//! The SHA-256 of a manifest file's bytes, written `sha256:<hex>`.
//!
//! JSON output, the state file, and saved plans carry this hash so that
//! `apply` can tell whether the manifest changed since `plan` (design
//! document section 5.5).

use std::fmt::{self, Write as _};

use serde::de::{self, Deserialize, Deserializer, Visitor};
use serde::{Serialize, Serializer};
use sha2::{Digest as _, Sha256};

/// The prefix of the written form.
const PREFIX: &str = "sha256:";

/// How many hex digits [`ManifestHash::short`] shows.
const SHORT_DIGITS: usize = 12;

/// The hash of the exact bytes of a manifest file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ManifestHash([u8; 32]);

/// Why a string is not a `sha256:<64 lower-case hex digits>` hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashSyntaxError {
    /// The text that was read.
    pub text: String,
}

impl fmt::Display for HashSyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "\"{}\" は宣言ファイルのハッシュの形式ではありません。{PREFIX} に続けて16進数の小文字64桁を書きます。",
            self.text
        )
    }
}

impl std::error::Error for HashSyntaxError {}

impl ManifestHash {
    /// Hashes `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// The first hex digits, for human output.
    #[must_use]
    pub fn short(&self) -> String {
        hex(&self.0[..SHORT_DIGITS / 2])
    }

    /// Reads the `sha256:<hex>` form.
    ///
    /// # Errors
    ///
    /// Fails unless `text` is `sha256:` and 64 lower-case hex digits.
    pub fn parse(text: &str) -> Result<Self, HashSyntaxError> {
        let error = || HashSyntaxError {
            text: text.to_owned(),
        };
        let digits = text.strip_prefix(PREFIX).ok_or_else(error)?.as_bytes();
        if digits.len() != 64 {
            return Err(error());
        }
        let mut bytes = [0; 32];
        for (byte, pair) in bytes.iter_mut().zip(digits.chunks_exact(2)) {
            let [high, low] = pair else {
                return Err(error());
            };
            *byte = (nibble(*high).ok_or_else(error)? << 4) | nibble(*low).ok_or_else(error)?;
        }
        Ok(Self(bytes))
    }
}

/// The value of one lower-case hex digit.
fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

impl fmt::Display for ManifestHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", hex(&self.0))
    }
}

impl Serialize for ManifestHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ManifestHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HashVisitor;

        impl Visitor<'_> for HashVisitor {
            type Value = ManifestHash;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sha256:<64 hex digits> string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<ManifestHash, E> {
                ManifestHash::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(HashVisitor)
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
            "sha256:5ded819229496570e63c78a06220e6ad2e5bae02576d9b4d43be04cbc91220bd"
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
