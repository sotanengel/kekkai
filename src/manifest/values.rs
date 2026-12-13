//! Checked value types used by the manifest model.
//!
//! Each `parse` function returns an [`Invalid`] that names the offending
//! value and a concrete rewrite. The schema decoder adds the field path and
//! position.

use std::fmt;

use super::interpolation::Text;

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
        let _ = text;
        Err(Invalid::new("", ""))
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
        let _ = text;
        Err(Invalid::new("", ""))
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
        let _ = f;
        Ok(())
    }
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
        let _ = text;
        Err(Invalid::new("", ""))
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
}

impl fmt::Display for ByteSize {
    /// Writes the largest binary unit that divides the size exactly.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = f;
        Ok(())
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
        let _ = text;
        Err(Invalid::new("", ""))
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
        let _ = f;
        Ok(())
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
        let _ = number;
        Err(Invalid::new("", ""))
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
        let _ = amount;
        Err(Invalid::new("", ""))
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
        let _ = text;
        Err(Invalid::new("", ""))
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
        drop(Self(text));
        Err(Invalid::new("", ""))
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
        drop(Self(text));
        Err(Invalid::new("", ""))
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
        drop(Self(text));
        Err(Invalid::new("", ""))
    }

    /// The reference as written.
    #[must_use]
    pub fn text(&self) -> &Text {
        &self.0
    }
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
