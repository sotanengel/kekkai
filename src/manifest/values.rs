//! Checked value types used by the manifest model.
//!
//! Each `parse` function returns an [`Invalid`] that names the offending
//! value and a concrete rewrite. The schema decoder adds the field path and
//! position.

use std::fmt;

use super::interpolation::{Piece, Text};

/// Why a value has the wrong form, in Japanese.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    /// What is wrong, naming the value.
    pub reason: String,
    /// How to rewrite it.
    pub fix: String,
}

impl Invalid {
    fn new(reason: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            fix: fix.into(),
        }
    }
}

/// An identifier for the environment, a tool, or a credential.
///
/// Lower-case letters, digits, and hyphens, 1 to 63 characters, starting
/// and ending with a letter or digit. A leading hyphen would read as an
/// option when the name is passed to other commands.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(String);

/// The longest [`Name`] accepted (a DNS label).
pub const NAME_MAX_LEN: usize = 63;

impl Name {
    /// Checks and wraps a name.
    ///
    /// # Errors
    ///
    /// Returns why `text` is not a valid name.
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
        let edge =
            |c: Option<char>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        let valid = !text.is_empty()
            && text.len() <= NAME_MAX_LEN
            && text.chars().all(allowed)
            && edge(text.chars().next())
            && edge(text.chars().last());
        if valid {
            return Ok(Self(text.to_owned()));
        }
        let suggestion: String = text
            .trim()
            .chars()
            .map(|c| match c {
                '_' | ' ' | '.' => '-',
                c => c.to_ascii_lowercase(),
            })
            .filter(|c| allowed(*c))
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(NAME_MAX_LEN)
            .collect();
        let fix = if suggestion.is_empty() {
            "doc-search のように、英小文字・数字・ハイフンで書いてください。".to_owned()
        } else {
            format!("\"{suggestion}\" のように、英小文字・数字・ハイフンで書いてください。")
        };
        Err(Invalid::new(
            format!(
                "名前 \"{text}\" は使えません。名前は英小文字・数字・ハイフンの1〜{NAME_MAX_LEN}文字で、先頭と末尾は英小文字か数字です。"
            ),
            fix,
        ))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A length of time written as `<integer><unit>` with unit `s`, `m`, `h`,
/// or `d`, such as `30m` or `24h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Duration {
    seconds: u64,
}

impl Duration {
    /// Checks and converts a duration.
    ///
    /// # Errors
    ///
    /// Returns why `text` is not a duration.
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let invalid = || {
            Invalid::new(
                format!(
                    "\"{text}\" は時間の形式ではありません。時間は整数と単位（s、m、h、d）を続けて書きます。"
                ),
                "30m や 24h のように書いてください。",
            )
        };
        let (number, unit) = split_number(text).ok_or_else(invalid)?;
        let scale = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            _ => return Err(invalid()),
        };
        number
            .checked_mul(scale)
            .filter(|seconds| *seconds <= MAX_DURATION_SECONDS)
            .map(Self::from_seconds)
            .ok_or_else(|| {
                Invalid::new(
                    format!("時間 \"{text}\" が大きすぎます。"),
                    "1タスクや承認待ちの上限として現実的な長さ（30m、24h など）を書いてください。",
                )
            })
    }

    /// Creates a duration of `seconds` seconds.
    #[must_use]
    pub const fn from_seconds(seconds: u64) -> Self {
        Self { seconds }
    }

    /// The length in seconds.
    #[must_use]
    pub const fn seconds(self) -> u64 {
        self.seconds
    }
}

impl fmt::Display for Duration {
    /// Writes the largest unit that divides the length exactly.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.seconds;
        for (unit, scale) in [("d", 86_400), ("h", 3600), ("m", 60)] {
            if seconds != 0 && seconds.is_multiple_of(scale) {
                return write!(f, "{}{unit}", seconds / scale);
            }
        }
        write!(f, "{seconds}s")
    }
}

/// The longest duration accepted: 100 years. Larger values are typos.
const MAX_DURATION_SECONDS: u64 = 100 * 366 * 86_400;

/// Splits `123unit` into the number and the unit. The number has no sign.
fn split_number(text: &str) -> Option<(u64, &str)> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let (number, unit) = text.split_at(digits);
    Some((number.parse().ok()?, unit))
}

/// A size in bytes written with a binary unit: `Ki`, `Mi`, `Gi`, or `Ti`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ByteSize {
    bytes: u64,
}

impl ByteSize {
    /// Checks and converts a size such as `2Gi`.
    ///
    /// # Errors
    ///
    /// Returns why `text` is not a size.
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let invalid = |fix: String| {
            Invalid::new(
                format!(
                    "\"{text}\" はサイズの形式ではありません。サイズは正の整数と単位（Ki、Mi、Gi、Ti）を続けて書きます。"
                ),
                fix,
            )
        };
        let default_fix = || "2Gi や 512Mi のように書いてください。".to_owned();
        let (number, unit) = split_number(text).ok_or_else(|| invalid(default_fix()))?;
        let shift = match unit {
            "Ki" => 10,
            "Mi" => 20,
            "Gi" => 30,
            "Ti" => 40,
            "K" | "k" | "M" | "m" | "G" | "g" | "T" | "t" | "KB" | "MB" | "GB" | "TB" | "kb"
            | "mb" | "gb" | "tb" => {
                let binary = unit[..1].to_ascii_uppercase();
                return Err(invalid(format!(
                    "{number}{binary}i のように2進接頭辞で書いてください（10進か2進かの曖昧さを避けるため）。"
                )));
            }
            _ => return Err(invalid(default_fix())),
        };
        if number == 0 {
            return Err(Invalid::new(
                format!("サイズ \"{text}\" が0です。"),
                "2Gi や 512Mi のように正の値を書いてください。",
            ));
        }
        number
            .checked_mul(1 << shift)
            .map(Self::from_bytes)
            .ok_or_else(|| {
                Invalid::new(
                    format!("サイズ \"{text}\" が大きすぎます。"),
                    "2Gi や 512Mi のように現実的な値を書いてください。",
                )
            })
    }

    /// Creates a size of `bytes` bytes.
    #[must_use]
    pub const fn from_bytes(bytes: u64) -> Self {
        Self { bytes }
    }

    /// The size in bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.bytes
    }

    /// Compose Specification byte suffix (`k`/`m`/`g`/`t`, powers of 1024).
    ///
    /// The manifest keeps binary IEC units (`Ki`/`Mi`/`Gi`/`Ti`). Compose's
    /// parser rejects those suffixes (`invalid suffix: 'gi'`). `compose-go`
    /// treats `k`/`m`/`g`/`t` as powers of 1024, so `2Gi` and `2g` are the
    /// same number of bytes.
    ///
    /// Spec: <https://compose-spec.github.io/compose-spec/spec.html#specifying-byte-values>
    #[must_use]
    pub fn to_compose_unit(self) -> String {
        let bytes = self.bytes;
        for (unit, shift) in [("t", 40_u32), ("g", 30), ("m", 20), ("k", 10)] {
            let scale = 1_u64 << shift;
            if bytes != 0 && bytes.is_multiple_of(scale) {
                return format!("{}{unit}", bytes / scale);
            }
        }
        bytes.to_string()
    }
}

impl fmt::Display for ByteSize {
    /// Writes the largest binary unit that divides the size exactly.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.bytes;
        for (unit, shift) in [("Ti", 40), ("Gi", 30), ("Mi", 20), ("Ki", 10)] {
            let scale = 1_u64 << shift;
            if bytes != 0 && bytes.is_multiple_of(scale) {
                return write!(f, "{}{unit}", bytes / scale);
            }
        }
        write!(f, "{bytes}")
    }
}

/// A CPU quota in the Docker `--cpus` form, such as `"1"` or `"0.5"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cpus {
    millis: u64,
}

impl Cpus {
    /// Checks and converts a quota. At most three decimal places.
    ///
    /// # Errors
    ///
    /// Returns why `text` is not a positive quota.
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let invalid = || {
            Invalid::new(
                format!(
                    "\"{text}\" はCPU数の形式ではありません。CPU数は正の10進数（小数点以下3桁まで）で書きます。"
                ),
                "\"1\" や \"0.5\" のように書いてください。",
            )
        };
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let is_digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        if whole.is_empty()
            || !is_digits(whole)
            || !is_digits(fraction)
            || fraction.len() > 3
            || (text.contains('.') && fraction.is_empty())
        {
            return Err(invalid());
        }
        let whole: u64 = whole.parse().map_err(|_| invalid())?;
        let mut fraction_millis = 0;
        for (digit, scale) in fraction.bytes().zip([100, 10, 1]) {
            fraction_millis += u64::from(digit - b'0') * scale;
        }
        let millis = whole
            .checked_mul(1000)
            .and_then(|m| m.checked_add(fraction_millis))
            .ok_or_else(invalid)?;
        if millis == 0 {
            return Err(Invalid::new(
                format!("CPU数 \"{text}\" が0です。"),
                "\"1\" や \"0.5\" のように正の値を書いてください。",
            ));
        }
        Ok(Self::from_millis(millis))
    }

    /// Creates a quota of `millis` thousandths of a CPU.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self { millis }
    }

    /// The quota in thousandths of a CPU.
    #[must_use]
    pub const fn millis(self) -> u64 {
        self.millis
    }
}

impl fmt::Display for Cpus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.millis / 1000;
        let fraction = self.millis % 1000;
        if fraction == 0 {
            return write!(f, "{whole}");
        }
        let fraction = format!("{fraction:03}");
        write!(f, "{whole}.{}", fraction.trim_end_matches('0'))
    }
}

/// A TCP port, 1 to 65535.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Port(u16);

impl Port {
    /// The port used when an egress entry has none (443).
    pub const HTTPS: Self = Self(443);

    /// Checks a port number.
    ///
    /// # Errors
    ///
    /// Returns why `number` is out of range.
    pub fn from_number(number: i64) -> Result<Self, Invalid> {
        u16::try_from(number)
            .ok()
            .filter(|port| *port != 0)
            .map(Self)
            .ok_or_else(|| {
                Invalid::new(
                    format!("ポート番号 {number} は範囲外です。ポート番号は1〜65535です。"),
                    "443 のように1〜65535の整数を書いてください。",
                )
            })
    }

    /// The port number.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// An amount in US dollars. Any finite number; whether it is positive is a
/// rule (`HARNESS-E008`), not a schema check.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub struct Usd(f64);

impl Usd {
    /// Checks that the amount is finite.
    ///
    /// # Errors
    ///
    /// Returns why `amount` is not usable.
    pub fn new(amount: f64) -> Result<Self, Invalid> {
        if amount.is_finite() {
            Ok(Self(amount))
        } else {
            Err(Invalid::new(
                format!("金額 {amount} は有限の数値ではありません。"),
                "2.00 のように米ドルの金額を数値で書いてください。",
            ))
        }
    }

    /// The amount.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

/// A calendar date written `YYYY-MM-DD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

impl Date {
    /// Checks and converts a date.
    ///
    /// # Errors
    ///
    /// Returns why `text` is not a valid date.
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        let invalid = || {
            Invalid::new(
                format!(
                    "\"{text}\" は日付の形式ではないか、存在しない日付です。日付は YYYY-MM-DD で書きます。"
                ),
                "2027-03-31 のように書いてください。",
            )
        };
        let bytes = text.as_bytes();
        let shape_ok = bytes.len() == 10
            && bytes[4] == b'-'
            && bytes[7] == b'-'
            && bytes
                .iter()
                .enumerate()
                .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
        if !shape_ok {
            return Err(invalid());
        }
        let year: u16 = text[..4].parse().map_err(|_| invalid())?;
        let month: u8 = text[5..7].parse().map_err(|_| invalid())?;
        let day: u8 = text[8..].parse().map_err(|_| invalid())?;
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days_in_month = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(invalid()),
        };
        if day == 0 || day > days_in_month {
            return Err(invalid());
        }
        Ok(Self { year, month, day })
    }

    /// The year.
    #[must_use]
    pub const fn year(self) -> u16 {
        self.year
    }

    /// The month, 1 to 12.
    #[must_use]
    pub const fn month(self) -> u8 {
        self.month
    }

    /// The day of the month, starting at 1.
    #[must_use]
    pub const fn day(self) -> u8 {
        self.day
    }

    /// Builds a date whose parts are already known to be valid (callers only).
    #[must_use]
    pub(crate) const fn from_ymd_unchecked(year: u16, month: u8, day: u8) -> Self {
        Self { year, month, day }
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// An egress host name. Wildcards are accepted here and judged by rule
/// `HARNESS-E005`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host(Text);

impl Host {
    /// Checks the host form: no scheme, port, path, or spaces.
    ///
    /// # Errors
    ///
    /// Returns why `text` is not a host name.
    pub fn parse(text: Text) -> Result<Self, Invalid> {
        let shape = shape(&text, 'x');
        let valid = !shape.is_empty()
            && shape
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*'));
        if valid {
            return Ok(Self(text));
        }
        let raw = text.as_str();
        let without_scheme = raw.split_once("://").map_or(raw, |(_, rest)| rest);
        let bare = without_scheme
            .split(['/', ':', '?', '#'])
            .next()
            .unwrap_or_default()
            .trim();
        let fix = if bare.is_empty() || bare == raw {
            "api.anthropic.com のように、ホスト名だけを書いてください。".to_owned()
        } else {
            format!("host: {bare} のようにホスト名だけを書いてください。ポートは port に書きます。")
        };
        Err(Invalid::new(
            format!(
                "\"{raw}\" はホスト名ではありません。スキーム（https://）、ポート、パス、空白は書けません。"
            ),
            fix,
        ))
    }

    /// The host as written.
    #[must_use]
    pub fn text(&self) -> &Text {
        &self.0
    }
}

/// An `http://` or `https://` URL for an HTTP tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url(Text);

impl Url {
    /// Checks that the scheme is written literally and a host follows.
    ///
    /// # Errors
    ///
    /// Returns why `text` is not a usable URL.
    pub fn parse(text: Text) -> Result<Self, Invalid> {
        let literal_head = match text.pieces().first() {
            Some(Piece::Literal(head)) => head.as_str(),
            _ => "",
        };
        let after_scheme = ["https://", "http://"]
            .iter()
            .find_map(|scheme| literal_head.strip_prefix(scheme).map(|_| scheme.len()));
        let valid = after_scheme.is_some_and(|start| {
            let shape = shape(&text, 'x');
            let rest = &shape[start..];
            !rest.is_empty() && !rest.starts_with('/') && !rest.chars().any(char::is_whitespace)
        });
        if valid {
            return Ok(Self(text));
        }
        Err(Invalid::new(
            format!(
                "\"{}\" は使える URL ではありません。URL は https:// か http:// で始め、続けてホスト名を書きます（スキームは補間できません）。",
                text.as_str()
            ),
            "https://api.example.com/v1 のように書いてください。",
        ))
    }

    /// The URL as written.
    #[must_use]
    pub fn text(&self) -> &Text {
        &self.0
    }
}

/// A container image reference with a tag or digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image(Text);

impl Image {
    /// Checks that the reference has a tag (`:1.4.0`) or digest (`@sha256:...`)
    /// that can be seen without resolving `${env:...}`.
    ///
    /// # Errors
    ///
    /// Returns why `text` is not an image reference with a tag.
    pub fn parse(text: Text) -> Result<Self, Invalid> {
        let shape = shape(&text, 'x');
        let last = shape.rsplit('/').next().unwrap_or_default();
        let has_reference = match last.split_once('@') {
            Some((name, digest)) => !name.is_empty() && !digest.is_empty(),
            None => last
                .split_once(':')
                .is_some_and(|(name, tag)| !name.is_empty() && !tag.is_empty()),
        };
        let valid = has_reference && !shape.chars().any(char::is_whitespace);
        if valid {
            return Ok(Self(text));
        }
        Err(Invalid::new(
            format!(
                "イメージ \"{}\" にタグかダイジェストが見当たりません。イメージはタグ（:1.4.0）かダイジェスト（@sha256:...）が必須で、${{env:...}} の外に書く必要があります。",
                text.as_str()
            ),
            "ghcr.io/example/agent-runtime:1.4.0 のようにタグを付けてください。",
        ))
    }

    /// The reference as written.
    #[must_use]
    pub fn text(&self) -> &Text {
        &self.0
    }
}

/// The text with each `${env:NAME}` replaced by `stand_in`, for checking
/// the parts that are written literally.
fn shape(text: &Text, stand_in: char) -> String {
    text.pieces()
        .iter()
        .map(|piece| match piece {
            Piece::Literal(literal) => literal.clone(),
            Piece::Env(_) => stand_in.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{ByteSize, Cpus, Date, Duration, Host, Image, NAME_MAX_LEN, Name, Port, Url, Usd};
    use crate::manifest::interpolation::Text;

    fn text(raw: &str) -> Text {
        Text::parse(raw).unwrap()
    }

    #[test]
    fn names_accept_lower_case_digits_and_inner_hyphens() {
        let longest = "a".repeat(NAME_MAX_LEN);
        for name in [
            "doc-summarizer",
            "a",
            "a1",
            "1a",
            "slack-draft",
            "a--b",
            &longest,
        ] {
            assert_eq!(Name::parse(name).unwrap().as_str(), name);
        }
    }

    #[test]
    fn names_reject_other_forms_and_explain() {
        let too_long = "a".repeat(NAME_MAX_LEN + 1);
        for name in [
            "",
            "Doc",
            "doc_summarizer",
            "-doc",
            "doc-",
            "doc summarizer",
            "ドキュメント",
            "doc.summarizer",
            &too_long,
        ] {
            let err = Name::parse(name).unwrap_err();
            assert!(!err.reason.is_empty() && !err.fix.is_empty(), "{name:?}");
        }
        let err = Name::parse("Doc_Search").unwrap_err();
        assert!(err.reason.contains("Doc_Search"), "{}", err.reason);
        assert!(err.fix.contains("doc-search"), "{}", err.fix);
    }

    #[test]
    fn durations_accept_integer_and_unit() {
        for (raw, seconds) in [
            ("30m", 1800),
            ("24h", 86_400),
            ("1h", 3600),
            ("45s", 45),
            ("7d", 604_800),
            ("0m", 0),
        ] {
            assert_eq!(Duration::parse(raw).unwrap().seconds(), seconds, "{raw}");
        }
    }

    #[test]
    fn durations_reject_other_forms() {
        for raw in [
            "",
            "30",
            "m",
            "30 m",
            "30min",
            "1h30m",
            "-5m",
            "+5m",
            "1.5h",
            "30M",
            "99999999999999999999d",
            "999999999999999999d",
        ] {
            let err = Duration::parse(raw).unwrap_err();
            assert!(err.reason.contains(raw), "{raw:?}: {}", err.reason);
            assert!(!err.fix.is_empty());
        }
    }

    #[test]
    fn durations_display_in_the_largest_exact_unit() {
        assert_eq!(Duration::from_seconds(1800).to_string(), "30m");
        assert_eq!(Duration::from_seconds(86_400).to_string(), "1d");
        assert_eq!(Duration::from_seconds(3600).to_string(), "1h");
        assert_eq!(Duration::from_seconds(90).to_string(), "90s");
        assert_eq!(Duration::from_seconds(0).to_string(), "0s");
    }

    #[test]
    fn sizes_accept_binary_units() {
        for (raw, bytes) in [
            ("2Gi", 2 << 30),
            ("512Mi", 512 << 20),
            ("1Ki", 1024),
            ("1Ti", 1 << 40),
        ] {
            assert_eq!(ByteSize::parse(raw).unwrap().bytes(), bytes, "{raw}");
        }
    }

    #[test]
    fn sizes_reject_other_forms() {
        for raw in [
            "",
            "2G",
            "2gb",
            "0Mi",
            "Gi",
            "2",
            "2.5Gi",
            "-1Mi",
            "2 Gi",
            "99999999999Ti",
        ] {
            let err = ByteSize::parse(raw).unwrap_err();
            assert!(err.reason.contains(raw), "{raw:?}: {}", err.reason);
        }
        assert!(ByteSize::parse("2G").unwrap_err().fix.contains("2Gi"));
    }

    #[test]
    fn sizes_display_in_the_largest_exact_unit() {
        assert_eq!(ByteSize::from_bytes(2 << 30).to_string(), "2Gi");
        assert_eq!(ByteSize::from_bytes(512 << 20).to_string(), "512Mi");
        assert_eq!(ByteSize::from_bytes(1536).to_string(), "1536");
    }

    #[test]
    fn compose_units_use_compose_spec_suffixes() {
        // Compose spec byte units are b/k/m/g (powers of 1024 in compose-go).
        // Kubernetes Gi/Mi are rejected by `docker compose config` (`invalid suffix: 'gi'`).
        assert_eq!(ByteSize::parse("2Gi").unwrap().to_compose_unit(), "2g");
        assert_eq!(ByteSize::parse("512Mi").unwrap().to_compose_unit(), "512m");
        assert_eq!(ByteSize::parse("1Ki").unwrap().to_compose_unit(), "1k");
        assert_eq!(ByteSize::parse("1Ti").unwrap().to_compose_unit(), "1t");
        assert_eq!(ByteSize::from_bytes(1536).to_compose_unit(), "1536");
    }

    #[test]
    fn cpus_accept_positive_decimals() {
        for (raw, millis) in [("1", 1000), ("0.5", 500), ("1.25", 1250), ("2.125", 2125)] {
            assert_eq!(Cpus::parse(raw).unwrap().millis(), millis, "{raw}");
        }
        assert_eq!(Cpus::from_millis(1000).to_string(), "1");
        assert_eq!(Cpus::from_millis(1500).to_string(), "1.5");
        assert_eq!(Cpus::from_millis(125).to_string(), "0.125");
    }

    #[test]
    fn cpus_reject_other_forms() {
        for raw in [
            "0",
            "0.0",
            "",
            "1.2345",
            "-1",
            "1/2",
            ".5",
            "1.",
            "1e3",
            "99999999999999999",
        ] {
            let err = Cpus::parse(raw).unwrap_err();
            assert!(err.reason.contains(raw), "{raw:?}: {}", err.reason);
        }
    }

    #[test]
    fn ports_are_1_to_65535() {
        assert_eq!(Port::from_number(443).unwrap().get(), 443);
        assert_eq!(Port::from_number(65_535).unwrap().get(), 65_535);
        for number in [0, 65_536, -1] {
            let err = Port::from_number(number).unwrap_err();
            assert!(err.reason.contains(&number.to_string()), "{}", err.reason);
        }
        assert_eq!(Port::HTTPS.get(), 443);
    }

    #[test]
    fn usd_must_be_finite() {
        assert!((Usd::new(2.0).unwrap().get() - 2.0).abs() < f64::EPSILON);
        assert!((Usd::new(-1.0).unwrap().get() + 1.0).abs() < f64::EPSILON);
        assert!(Usd::new(0.0).is_ok());
        for amount in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
            assert!(Usd::new(amount).is_err());
        }
    }

    #[test]
    fn dates_are_valid_calendar_days() {
        let date = Date::parse("2027-03-31").unwrap();
        assert_eq!((date.year(), date.month(), date.day()), (2027, 3, 31));
        assert_eq!(date.to_string(), "2027-03-31");
        Date::parse("2028-02-29").unwrap();
        Date::parse("2000-02-29").unwrap();
        for raw in [
            "2027-02-29",
            "1900-02-29",
            "2027-13-01",
            "2027-00-10",
            "2027-04-31",
            "2027-04-00",
            "2027-3-31",
            "27-03-31",
            "2027/03/31",
            "2027-03-31T00:00:00",
            "",
        ] {
            let err = Date::parse(raw).unwrap_err();
            assert!(err.reason.contains(raw), "{raw:?}: {}", err.reason);
        }
        assert!(Date::parse("2027-01-31").unwrap() < Date::parse("2027-02-01").unwrap());
    }

    #[test]
    fn hosts_are_bare_names_and_may_hold_wildcards() {
        for raw in [
            "api.anthropic.com",
            "*.example.com",
            "*",
            "10.0.0.1",
            "${env:HOST}",
            "api.${env:DOMAIN}",
        ] {
            assert_eq!(Host::parse(text(raw)).unwrap().text().as_str(), raw);
        }
        for raw in [
            "",
            "https://slack.com",
            "slack.com:443",
            "slack.com/path",
            "slack com",
            "a@b",
        ] {
            let err = Host::parse(text(raw)).unwrap_err();
            assert!(err.reason.contains(raw), "{raw:?}: {}", err.reason);
        }
        assert!(
            Host::parse(text("https://slack.com"))
                .unwrap_err()
                .fix
                .contains("slack.com")
        );
    }

    #[test]
    fn urls_need_a_literal_http_scheme_and_a_host() {
        for raw in [
            "https://example.com/api",
            "http://internal:8080/x",
            "https://${env:HOST}/x",
        ] {
            assert_eq!(Url::parse(text(raw)).unwrap().text().as_str(), raw);
        }
        for raw in [
            "",
            "example.com",
            "ftp://x",
            "https://",
            "https:///x",
            "${env:URL}",
            "https://a b",
        ] {
            let err = Url::parse(text(raw)).unwrap_err();
            assert!(err.reason.contains(raw), "{raw:?}: {}", err.reason);
        }
    }

    #[test]
    fn images_need_a_visible_tag_or_digest() {
        for raw in [
            "ghcr.io/example/agent-runtime:1.4.0",
            "example/agent:latest",
            "img@sha256:abc",
            "localhost:5000/img:1",
            "ghcr.io/x/y:${env:TAG}",
            "${env:REGISTRY}/y:1",
        ] {
            assert_eq!(Image::parse(text(raw)).unwrap().text().as_str(), raw);
        }
        for raw in [
            "",
            "example/agent",
            "localhost:5000/img",
            "img:",
            "img@",
            "${env:IMAGE}",
            "img: 1",
        ] {
            let err = Image::parse(text(raw)).unwrap_err();
            assert!(err.reason.contains(raw), "{raw:?}: {}", err.reason);
        }
    }
}
