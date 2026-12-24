//! Canonical domain name used for rule matching.

use std::fmt;
use std::str::FromStr;

use dnscraft_proto::Name;

use crate::error::NameError;

const MAX_LABEL: usize = 63;
const MAX_NAME: usize = 253;

/// A domain name in canonical matching form.
///
/// Canonical form: ASCII lower-case, no trailing dot, 1 to 253 octets, every
/// label 1 to 63 octets.
///
/// Allowed characters are ASCII letters, digits, hyphen and underscore
/// (underscore is needed for names such as `_dmarc.example.org`). The check is
/// deliberately lenient about *position*: hyphens at the start or end of a
/// label and all-numeric labels are accepted, because real-world block lists
/// contain such names. It is strict about length and character set. The root
/// name is not representable. Non-ASCII input is rejected; IDNA (punycode)
/// conversion is the parser's job.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String")]
pub struct DomainName(Box<str>);

impl DomainName {
    /// Parses and canonicalises `input`. A single trailing dot is accepted.
    pub fn parse(input: &str) -> Result<Self, NameError> {
        let s = input.strip_suffix('.').unwrap_or(input);
        if s.is_empty() {
            return if input.is_empty() || input == "." {
                Err(NameError::Empty)
            } else {
                Err(NameError::EmptyLabel)
            };
        }
        if let Some(ch) = s.chars().find(|c| !c.is_ascii()) {
            return Err(NameError::NonAscii { ch });
        }
        if s.len() > MAX_NAME {
            return Err(NameError::TooLong { len: s.len() });
        }
        for label in s.split('.') {
            if label.is_empty() {
                return Err(NameError::EmptyLabel);
            }
            if label.len() > MAX_LABEL {
                return Err(NameError::LabelTooLong { len: label.len() });
            }
            if let Some(ch) = label
                .chars()
                .find(|c| !(c.is_ascii_alphanumeric() || *c == '-' || *c == '_'))
            {
                return Err(NameError::InvalidChar { ch });
            }
        }
        Ok(Self(s.to_ascii_lowercase().into_boxed_str()))
    }

    /// Builds the canonical matching form straight from a wire-format
    /// [`Name`](dnscraft_proto::Name), without going through presentation
    /// format: one allocation instead of the `Display` `String` plus the
    /// lower-case copy that [`DomainName::parse`](`Self::parse`) of the same
    /// name needs.
    ///
    /// Canonicalises exactly like parsing the name's text form: ASCII
    /// lower-case, no trailing dot, labels 1–63 octets, total length at most
    /// 253 octets, only ASCII letters, digits, `-` and `_`. A label holding
    /// any other byte (dot, backslash, non-printable or non-ASCII — all of
    /// which the text form would render as escapes) is rejected, the same way
    /// `parse` rejects the escaped text. The root name is rejected as
    /// [`NameError::Empty`].
    pub fn from_name(name: &Name) -> Result<Self, NameError> {
        if name.is_root() {
            return Err(NameError::Empty);
        }
        // Wire length is an upper bound on the text form (sum of labels plus
        // separators is one less than the wire form's length prefixes + root).
        let mut s = String::with_capacity(name.wire_len());
        let mut len = 0usize;
        let mut first = true;
        for label in name.labels() {
            if first {
                first = false;
            } else {
                s.push('.');
                len += 1;
            }
            if label.is_empty() {
                return Err(NameError::EmptyLabel);
            }
            if label.len() > MAX_LABEL {
                return Err(NameError::LabelTooLong { len: label.len() });
            }
            for &b in label {
                match b {
                    b'A'..=b'Z' => {
                        s.push(char::from(b + 32));
                        len += 1;
                    }
                    b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => {
                        s.push(char::from(b));
                        len += 1;
                    }
                    b if b.is_ascii() => {
                        return Err(NameError::InvalidChar { ch: char::from(b) });
                    }
                    b => {
                        return Err(NameError::NonAscii { ch: char::from(b) });
                    }
                }
            }
        }
        if len > MAX_NAME {
            return Err(NameError::TooLong { len });
        }
        Ok(Self(s.into_boxed_str()))
    }

    /// The canonical text form (lower-case, no trailing dot).
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Number of labels (at least 1).
    pub fn label_count(&self) -> usize {
        self.0.bytes().filter(|&b| b == b'.').count() + 1
    }

    /// Iterates over the labels, left to right (`a.b.c` yields `a`, `b`, `c`).
    /// Does not allocate.
    pub fn labels(&self) -> Labels<'_> {
        Labels(self.0.split('.'))
    }

    /// Iterates over the name and its parent suffixes, longest first
    /// (`a.b.c` yields `a.b.c`, `b.c`, `c`). Does not allocate.
    pub fn suffixes(&self) -> Suffixes<'_> {
        Suffixes(Some(&self.0))
    }

    /// The labels in reverse order, joined by dots (`a.b.c` becomes `c.b.a`).
    ///
    /// The rule index stores names in this form so that all names under a
    /// suffix share a common byte prefix, which makes suffix lookups prefix
    /// lookups. Allocates one `String`.
    pub fn reversed(&self) -> String {
        let mut out = String::with_capacity(self.0.len());
        for (i, label) in self.0.rsplit('.').enumerate() {
            if i > 0 {
                out.push('.');
            }
            out.push_str(label);
        }
        out
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DomainName({})", self.0)
    }
}

impl FromStr for DomainName {
    type Err = NameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for DomainName {
    type Error = NameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl AsRef<str> for DomainName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Iterator over the labels of a [`DomainName`], left to right.
#[derive(Clone, Debug)]
pub struct Labels<'a>(std::str::Split<'a, char>);

impl<'a> Iterator for Labels<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        self.0.next()
    }
}

/// Iterator over a [`DomainName`] and its parent suffixes, longest first.
#[derive(Clone, Debug)]
pub struct Suffixes<'a>(Option<&'a str>);

impl<'a> Iterator for Suffixes<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<&'a str> {
        let cur = self.0?;
        self.0 = cur.split_once('.').map(|(_, rest)| rest);
        Some(cur)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn ok(s: &str) -> DomainName {
        DomainName::parse(s).expect("valid name")
    }

    fn code(s: &str) -> &'static str {
        DomainName::parse(s).expect_err("invalid name").code()
    }

    #[test]
    fn canonicalises_case_and_trailing_dot() {
        assert_eq!(ok("WWW.Example.COM.").as_str(), "www.example.com");
        assert_eq!(ok("example.com").to_string(), "example.com");
        assert_eq!("A.B".parse::<DomainName>().unwrap().as_str(), "a.b");
    }

    #[test]
    fn label_length_limits() {
        let l63 = "a".repeat(63);
        let l64 = "a".repeat(64);
        assert!(DomainName::parse(&format!("{l63}.com")).is_ok());
        assert_eq!(code(&format!("{l64}.com")), "filter_name.label_too_long");
    }

    #[test]
    fn total_length_limits() {
        // 3 x 63 + 1 + 3 x ... build exactly 253 and 254 octets.
        let l = "a".repeat(63);
        let n253 = format!("{l}.{l}.{l}.{}", "a".repeat(61)); // 63*3 + 3 + 61 = 253
        assert_eq!(n253.len(), 253);
        assert!(DomainName::parse(&n253).is_ok());
        assert!(DomainName::parse(&format!("{n253}.")).is_ok());
        let n254 = format!("{l}.{l}.{l}.{}", "a".repeat(62));
        assert_eq!(n254.len(), 254);
        assert_eq!(code(&n254), "filter_name.too_long");
    }

    #[test]
    fn empty_inputs_and_labels() {
        assert_eq!(code(""), "filter_name.empty");
        assert_eq!(code("."), "filter_name.empty");
        assert_eq!(code("a..b"), "filter_name.empty_label");
        assert_eq!(code(".a.b"), "filter_name.empty_label");
        assert_eq!(code("a.b.."), "filter_name.empty_label");
    }

    #[test]
    fn underscore_and_lenient_hyphens() {
        assert_eq!(ok("_dmarc.example.org").as_str(), "_dmarc.example.org");
        assert!(DomainName::parse("-a-.b-.-c").is_ok());
        assert!(DomainName::parse("123.456").is_ok());
    }

    #[test]
    fn invalid_characters() {
        for bad in [
            "a b.com",
            "*.example.com",
            "a/b.com",
            "a@b",
            "a:b",
            "a^b.com",
        ] {
            assert_eq!(code(bad), "filter_name.invalid_char", "{bad}");
        }
    }

    #[test]
    fn non_ascii_is_rejected() {
        assert_eq!(code("münchen.de"), "filter_name.non_ascii");
        assert_eq!(code("例え.jp"), "filter_name.non_ascii");
    }

    #[test]
    fn suffix_iteration() {
        let n = ok("a.b.c");
        assert_eq!(n.suffixes().collect::<Vec<_>>(), ["a.b.c", "b.c", "c"]);
        assert_eq!(ok("com").suffixes().collect::<Vec<_>>(), ["com"]);
    }

    #[test]
    fn label_iteration_and_count() {
        let n = ok("a.b.c");
        assert_eq!(n.labels().collect::<Vec<_>>(), ["a", "b", "c"]);
        assert_eq!(n.label_count(), 3);
        assert_eq!(ok("x").label_count(), 1);
    }

    #[test]
    fn reversed_form() {
        assert_eq!(ok("a.b.c").reversed(), "c.b.a");
        assert_eq!(ok("Example.com.").reversed(), "com.example");
        assert_eq!(ok("single").reversed(), "single");
    }

    #[test]
    fn from_name_matches_parse_of_the_text_form() {
        for text in [
            "www.example.com",
            "A.Mixed.CASE.Example.COM.",
            "_dmarc.example.org",
            "123.456",
            "-weird-.label",
            "a",
        ] {
            let name = dnscraft_proto::Name::from_ascii(text).expect("valid proto name");
            assert_eq!(
                DomainName::from_name(&name).expect("valid DomainName"),
                DomainName::parse(&name.to_string()).expect("valid parse"),
                "{text}"
            );
        }
    }

    #[test]
    fn from_name_rejects_what_parse_rejects() {
        let root = dnscraft_proto::Name::root();
        assert_eq!(
            DomainName::from_name(&root).expect_err("root").code(),
            "filter_name.empty"
        );
        // A label containing a dot byte renders escaped in text form; both
        // conversions must reject it.
        let dotted = dnscraft_proto::Name::from_ascii("a\\..b").expect("escapes allowed");
        assert!(DomainName::parse(&dotted.to_string()).is_err());
        assert!(DomainName::from_name(&dotted).is_err());
        // Non-ASCII bytes: text form escapes them, parse rejects the escape.
        let non_ascii = dnscraft_proto::Name::from_ascii("münchen.de").expect("utf-8 bytes");
        assert!(DomainName::parse(&non_ascii.to_string()).is_err());
        assert!(DomainName::from_name(&non_ascii).is_err());
    }

    #[test]
    fn from_name_enforces_length_limits() {
        let l = "a".repeat(63);
        let ok63 = dnscraft_proto::Name::from_ascii(&format!("{l}.com")).unwrap();
        assert!(DomainName::from_name(&ok63).is_ok());
        // 253 text octets is the ceiling and is reachable: a proto name's
        // wire form is text + 2, so 255 wire octets (proto's own maximum)
        // is exactly the 253-octet text form parse accepts.
        let n253 =
            dnscraft_proto::Name::from_ascii(&format!("{l}.{l}.{l}.{}", "a".repeat(61))).unwrap();
        assert_eq!(n253.wire_len(), 255);
        assert!(DomainName::from_name(&n253).is_ok());
        assert_eq!(
            DomainName::from_name(&n253).unwrap(),
            DomainName::parse(&n253.to_string()).unwrap()
        );
    }
}
