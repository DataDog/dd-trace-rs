// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! `DD_TRACE_OBFUSCATION_QUERY_STRING_REGEXP`

use std::borrow::Cow;
use std::convert::Infallible;
use std::fmt::Display;
use std::sync::LazyLock;

use crate::configuration::sources::ConfigParser;
use crate::dd_error;

/// The default of `DD_TRACE_OBFUSCATION_QUERY_STRING_REGEXP`: version G in the configuration
/// registry, the same as dd-trace-go's `defaultQueryStringPattern`. Capture group 1 is the
/// delimiter before a JWT, which `DEFAULT_QUERY_STRING_REPLACEMENT` keeps.
pub(crate) const DEFAULT_QUERY_STRING_PATTERN: &str = r#"(?i)(?:(?:"|%22)?)(?:(?:old[-_]?|new[-_]?)?p(?:ass)?w(?:or)?d(?:1|2)?|pass(?:[-_]?phrase)?|secret|(?:api[-_]?|private[-_]?|public[-_]?|access[-_]?|secret[-_]?|app(?:lication)?[-_]?)key(?:[-_]?id)?|token|consumer[-_]?(?:id|key|secret)|sign(?:ed|ature)?|auth(?:entication|orization)?)(?:(?:\s|%20)*(?:=|%3D)[^&]+|(?:"|%22)(?:\s|%20)*(?::|%3A)(?:\s|%20)*(?:"|%22)(?:%2[^2]|%[^2]|[^"%])+(?:"|%22))|(?:bearer(?:\s|%20)+[a-z0-9._\-]+|token(?::|%3A)[a-z0-9]{13}|gh[opsu]_[0-9a-zA-Z]{36}|(^|[^\w%-]|%[0-9a-f]{2})ey[I-L][\w-]+(?:=|%3D)*\.ey[I-L][\w-]+(?:=|%3D)*(?:\.(?:[\w.+/=-]|%3D|%2F|%2B)+)?|-{5}BEGIN(?:[a-z\s]|%20)+PRIVATE(?:\s|%20)KEY-{5}[^\-]+-{5}END(?:[a-z\s]|%20)+PRIVATE(?:\s|%20)KEY(?:-{5})?(?:\n|%0A)?|(?:ssh-(?:rsa|dss)|ecdsa-[a-z0-9]+-[a-z0-9]+)(?:\s|%20|%09)+(?:[a-z0-9/.+]|%2F|%5C|%2B){100,}(?:=|%3D)*(?:(?:\s|%20|%09)+[a-z0-9._-]+)?)"#;
const DEFAULT_QUERY_STRING_REPLACEMENT: &str = "${1}<redacted>";
const QUERY_STRING_REPLACEMENT: &str = "<redacted>";

/// The maximum size, in bytes, of a query string matched against the regex, as the default of
/// `DD_HTTP_SERVER_TAG_QUERY_STRING_SIZE` in other SDKs. A longer query string is replaced with
/// `<redacted>` as a whole: the `regex` crate finds each match in linear time, but finding all of
/// them can take quadratic time, e.g. `.*password.*|token` on `token&token&…`, and the export
/// worker must not stall on it.
const QUERY_STRING_SIZE_LIMIT: usize = 5000;

static DEFAULT_QUERY_STRING_REGEX: LazyLock<regex::Regex> = LazyLock::new(|| {
    #[allow(clippy::unwrap_used)]
    regex::Regex::new(DEFAULT_QUERY_STRING_PATTERN).unwrap()
});

/// DD_TRACE_OBFUSCATION_QUERY_STRING_REGEXP
///
/// Replaces the matches of a regex in the query string of the `http.url` and `url.query` tags
/// with `<redacted>`. An empty value disables the obfuscation. An invalid regex drops the query
/// strings, as in the other SDKs: falling back to the default pattern would report the values
/// that the configured one was meant to redact.
#[derive(Clone, Debug)]
pub(crate) enum QueryStringObfuscation {
    Disabled,
    Enabled {
        regex: regex::Regex,
        replacement: &'static str,
    },
    DropQueryString {
        invalid_pattern: String,
    },
}

impl Default for QueryStringObfuscation {
    fn default() -> Self {
        Self::Enabled {
            regex: DEFAULT_QUERY_STRING_REGEX.clone(),
            replacement: DEFAULT_QUERY_STRING_REPLACEMENT,
        }
    }
}

impl QueryStringObfuscation {
    /// Returns `url` with its query string obfuscated, borrowed if nothing was redacted. The
    /// fragment, from the first `#`, is not part of the query string and is kept as is.
    pub(crate) fn obfuscate_url<'a>(&self, url: &'a str) -> Cow<'a, str> {
        let (before_fragment, fragment) = url.split_at(url.find('#').unwrap_or(url.len()));
        let Some((before_query, query)) = before_fragment.split_once('?') else {
            return Cow::Borrowed(url);
        };
        if query.is_empty() {
            return Cow::Borrowed(url);
        }
        if let Self::DropQueryString { .. } = self {
            return Cow::Owned(format!("{before_query}{fragment}"));
        }
        match self.obfuscate_query(query) {
            Cow::Borrowed(_) => Cow::Borrowed(url),
            Cow::Owned(query) => Cow::Owned(format!("{before_query}?{query}{fragment}")),
        }
    }

    /// Returns the query string `query`, without its `?`, obfuscated, borrowed if nothing was
    /// redacted. A query string longer than `QUERY_STRING_SIZE_LIMIT` is redacted as a whole, and
    /// an empty string means that the query string is dropped.
    pub(crate) fn obfuscate_query<'a>(&self, query: &'a str) -> Cow<'a, str> {
        match self {
            Self::Disabled => Cow::Borrowed(query),
            Self::DropQueryString { .. } if query.is_empty() => Cow::Borrowed(query),
            Self::DropQueryString { .. } => Cow::Owned(String::new()),
            Self::Enabled { .. } if query.len() > QUERY_STRING_SIZE_LIMIT => {
                Cow::Owned(QUERY_STRING_REPLACEMENT.to_owned())
            }
            Self::Enabled { regex, replacement } => regex.replace_all(query, *replacement),
        }
    }
}

impl ConfigParser for QueryStringObfuscation {
    type Parsed = Self;
    type ParseError = Infallible;

    fn parse(s: &str) -> Result<Self, Self::ParseError> {
        if s.is_empty() {
            return Ok(Self::Disabled);
        }
        match regex::Regex::new(s) {
            Ok(regex) => Ok(Self::Enabled {
                regex,
                replacement: QUERY_STRING_REPLACEMENT,
            }),
            Err(error) => {
                dd_error!(
                    "Invalid DD_TRACE_OBFUSCATION_QUERY_STRING_REGEXP '{s}', the query strings \
                     won't be reported: {error}"
                );
                Ok(Self::DropQueryString {
                    invalid_pattern: s.to_owned(),
                })
            }
        }
    }
}

impl Display for QueryStringObfuscation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => Ok(()),
            Self::Enabled { regex, .. } => f.write_str(regex.as_str()),
            Self::DropQueryString { invalid_pattern } => f.write_str(invalid_pattern),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_query_string_obfuscation_default() {
        let obfuscation = QueryStringObfuscation::default();
        // The expectations of system-tests' Test_StandardTagsUrl
        for (url, expected) in [
            (
                "/waf?pass=03cb9f67-dbbc-4cb8-b966-329951e10934&key2=val2&key3=val3",
                "/waf?<redacted>&key2=val2&key3=val3",
            ),
            (
                "/waf?key1=val1&public_key=MDNjYjlmNjctZGJiYy00Y2I4LWI5NjYtMzI5OTUxZTEwOTM0&key3=val3",
                "/waf?key1=val1&<redacted>&key3=val3",
            ),
            (
                "/waf?key1=val1&key2=val2&token=03cb9f67dbbc4cb8b966329951e10934",
                "/waf?key1=val1&key2=val2&<redacted>",
            ),
            (
                "/waf?key1=val1&key2=val2&application_key=123",
                "/waf?key1=val1&key2=val2&<redacted>",
            ),
            (
                "/waf?json=%7B%20%22sign%22%3A%20%22%7B0x03cb9f67%2C0xdbbc%2C0x4cb8%2C%7B0xb9%2C0x66%2C0x32%2C0x99%2C0x51%2C0xe1%2C0x09%2C0x34%7D%7D%22%7D",
                "/waf?json=%7B%20<redacted>%7D",
            ),
            (
                "/waf?token=03cb9f67dbbc4cb8b9&key1=val1&key2=val2&pass=03cb9f67-dbbc-4cb8-b966-329951e10934&public_key=MDNjYjlmNjctZGJiYy00Y2I4LWI5NjYtMzI5OTUxZTEwOTM0&key3=val3&application-key=dogkey&json=%7B%20%22sign%22%3A%20%22%7D%7D%22%7D&ecdsa-1-1%20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=%09test&json=%7B%20%22app-key%22%3A%20%22test%22%7D",
                "/waf?<redacted>&key1=val1&key2=val2&<redacted>&<redacted>&key3=val3&<redacted>&json=%7B%20<redacted>%7D&<redacted>&json=%7B%20<redacted>%7D",
            ),
            ("http://weblog:7777/?token=value", "http://weblog:7777/?<redacted>"),
            // The delimiter before a JWT is kept
            (
                "/?id=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
                "/?id=<redacted>",
            ),
            // The fragment is kept
            (
                "https://example.com/?token=secret#section",
                "https://example.com/?<redacted>#section",
            ),
            (
                "https://example.com/?a=1&token=secret#section?token=secret",
                "https://example.com/?a=1&<redacted>#section?token=secret",
            ),
        ] {
            assert_eq!(obfuscation.obfuscate_url(url), expected, "{url}");
        }

        assert_eq!(
            obfuscation.obfuscate_query("token=value&key1=val1"),
            "<redacted>&key1=val1"
        );

        // Only the query string is obfuscated
        for url in [
            "/waf?key1=val1&key2=val2",
            "/token=value",
            "/waf",
            "/waf?",
            // A `?` in the fragment doesn't start a query string
            "/waf#section?token=secret",
        ] {
            assert!(
                matches!(obfuscation.obfuscate_url(url), Cow::Borrowed(u) if u == url),
                "{url}"
            );
        }
    }

    #[test]
    fn test_query_string_obfuscation_size_limit() {
        for obfuscation in [
            QueryStringObfuscation::default(),
            QueryStringObfuscation::parse(".*password.*|token").unwrap(),
        ] {
            let query = "a".repeat(QUERY_STRING_SIZE_LIMIT);
            assert!(matches!(
                obfuscation.obfuscate_query(&query),
                Cow::Borrowed(_)
            ));

            let query = "token&".repeat(QUERY_STRING_SIZE_LIMIT);
            assert_eq!(obfuscation.obfuscate_query(&query), "<redacted>");
            assert_eq!(
                obfuscation.obfuscate_url(&format!("/waf?{query}#section")),
                "/waf?<redacted>#section"
            );
        }
        let query = "a".repeat(QUERY_STRING_SIZE_LIMIT + 1);
        assert_eq!(
            QueryStringObfuscation::Disabled.obfuscate_query(&query),
            query
        );
    }

    #[test]
    fn test_query_string_obfuscation_parse() {
        let obfuscation = QueryStringObfuscation::parse(r"ssn=\d{3}-\d{2}-\d{4}").unwrap();
        assert_eq!(obfuscation.to_string(), r"ssn=\d{3}-\d{2}-\d{4}");
        assert_eq!(
            obfuscation.obfuscate_url("http://weblog:7777/?ssn=123-45-6789&token=value"),
            "http://weblog:7777/?<redacted>&token=value"
        );

        // The default pattern, when configured, also replaces the delimiter before a JWT
        let obfuscation = QueryStringObfuscation::parse(DEFAULT_QUERY_STRING_PATTERN).unwrap();
        assert_eq!(
            obfuscation.obfuscate_url("/?id=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"),
            "/?id<redacted>"
        );

        let obfuscation = QueryStringObfuscation::parse("").unwrap();
        assert_eq!(obfuscation.to_string(), "");
        assert_eq!(
            obfuscation.obfuscate_url("/?application_key=value"),
            "/?application_key=value"
        );

        // An invalid regex drops the query strings, keeping the fragment
        let obfuscation = QueryStringObfuscation::parse("(").unwrap();
        assert_eq!(obfuscation.to_string(), "(");
        assert_eq!(
            obfuscation.obfuscate_url("/waf?key1=val1&ssn=123-45-6789#section"),
            "/waf#section"
        );
        assert_eq!(obfuscation.obfuscate_query("key1=val1"), "");
        for url in [
            "/waf",
            "/waf#section?ssn=123-45-6789",
            "?",
            "/waf?",
            "/waf?#section",
        ] {
            assert!(
                matches!(obfuscation.obfuscate_url(url), Cow::Borrowed(u) if u == url),
                "{url}"
            );
        }
    }
}
