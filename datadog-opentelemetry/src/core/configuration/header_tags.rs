// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! `DD_TRACE_HEADER_TAGS`

use std::convert::Infallible;
use std::fmt::Display;

use opentelemetry::propagation::Extractor;
use opentelemetry::KeyValue;

use crate::configuration::sources::ConfigParser;
use crate::dd_warn;

const REQUEST_HEADERS_PREFIX: &str = "http.request.headers.";

/// The most headers reported by `*` on a span, besides the ones that entries list. The span
/// attribute limit of the SDK, 128 by default, drops the attributes set after it, e.g. the status
/// code set when the request ends: a request with many headers mustn't use it up.
const WILDCARD_MAX_TAGS: usize = 32;

/// The headers that hold credentials, not reported by `*`: only an entry that lists them does
const WILDCARD_DENIED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-amz-security-token",
    "dd-api-key",
];

/// DD_TRACE_HEADER_TAGS
///
/// A comma-separated list of HTTP headers to report as span tags. An entry is a header name,
/// reported as `http.request.headers.<normalized name>`, or `<header>:<tag>` to choose the tag.
/// `*` reports every header, up to 32 by name, except the ones that hold credentials, like
/// `authorization` or `cookie`, unless an entry lists them. Header names are case-insensitive, and
/// the names, tags and values are trimmed. When a header is listed more than once, the last entry
/// wins. An entry with an empty header or tag, like `:tag` or `header:`, is ignored.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct HeaderTags {
    /// `(lowercase header, tag)`, in the configured order, a header at most once
    headers: Vec<(String, String)>,
    /// `*`: report every header, with the default tag unless an entry chooses one
    all: bool,
}

impl HeaderTags {
    pub(crate) fn is_empty(&self) -> bool {
        self.headers.is_empty() && !self.all
    }

    /// The tag of a header, with the position of its entry, `None` if it isn't reported. The
    /// headers that only `*` reports come after the entries.
    fn tag(&self, header: &str) -> Option<(usize, String)> {
        if let Some(index) = self.headers.iter().position(|(name, _)| name == header) {
            return Some((index, self.headers[index].1.clone()));
        }
        (self.all && !WILDCARD_DENIED_HEADERS.contains(&header))
            .then(|| (self.headers.len(), default_tag(header)))
    }

    /// The tags of the headers of a request, from the extractor of the propagator. Multiple
    /// values of a header are joined with commas. When headers have the same tag, the one whose
    /// entry comes first wins, then, among the headers only `*` reports, the first by name: not the
    /// first in the request, whose order depends on the extractor. `*` reports at most
    /// [`WILDCARD_MAX_TAGS`] headers, the first by name.
    pub(crate) fn request_tags(&self, extractor: &dyn Extractor) -> Vec<KeyValue> {
        if self.is_empty() {
            return Vec::new();
        }
        let mut tags: Vec<((usize, String), KeyValue)> = Vec::new();
        for key in extractor.keys() {
            let header = key.to_ascii_lowercase();
            let Some((index, tag)) = self.tag(&header) else {
                continue;
            };
            let rank = (index, header);
            let existing = tags.iter().position(|(_, kv)| kv.key.as_str() == tag);
            if existing.is_some_and(|i| tags[i].0 <= rank) {
                continue;
            }
            // Values that aren't valid strings, e.g. non-ASCII HTTP header values, are skipped
            let Some(values) = extractor.get_all(key).filter(|values| !values.is_empty()) else {
                continue;
            };
            let value = values
                .iter()
                .map(|value| value.trim())
                .collect::<Vec<_>>()
                .join(",");
            let tag = (rank, KeyValue::new(tag, value));
            match existing {
                Some(i) => tags[i] = tag,
                None => tags.push(tag),
            }
        }
        tags.sort_by(|(a, _), (b, _)| a.cmp(b));
        let wildcard = self.headers.len();
        let mut wildcard_tags = 0;
        tags.into_iter()
            .filter(|((index, _), _)| {
                if *index < wildcard {
                    return true;
                }
                wildcard_tags += 1;
                wildcard_tags <= WILDCARD_MAX_TAGS
            })
            .map(|(_, kv)| kv)
            .collect()
    }
}

/// `http.request.headers.<header>`, with the characters other than letters, digits, `-` and `_`
/// replaced with `_`
fn default_tag(header: &str) -> String {
    let normalized: String = header
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{REQUEST_HEADERS_PREFIX}{normalized}")
}

impl ConfigParser for HeaderTags {
    type Parsed = Self;
    type ParseError = Infallible;

    fn parse(s: &str) -> Result<Self, Self::ParseError> {
        let mut header_tags = Self::default();
        for entry in s.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            if entry == "*" {
                header_tags.all = true;
                continue;
            }
            let (header, tag) = match entry.split_once(':') {
                Some((header, tag)) => (header.trim().to_ascii_lowercase(), tag.trim().to_owned()),
                None => {
                    let header = entry.to_ascii_lowercase();
                    let tag = default_tag(&header);
                    (header, tag)
                }
            };
            if header.is_empty() || tag.is_empty() {
                dd_warn!("DD_TRACE_HEADER_TAGS: ignoring the entry {entry:?}: the header and the tag must not be empty");
                continue;
            }
            // As in most tracers, the last entry of a header wins
            match header_tags
                .headers
                .iter_mut()
                .find(|(name, _)| *name == header)
            {
                Some((_, existing)) => *existing = tag,
                None => header_tags.headers.push((header, tag)),
            }
        }
        for (i, (header, tag)) in header_tags.headers.iter().enumerate() {
            if let Some((first, _)) = header_tags.headers[..i].iter().find(|(_, t)| t == tag) {
                dd_warn!("DD_TRACE_HEADER_TAGS: the headers {first:?} and {header:?} have the same tag {tag:?}: only {first:?} is reported when a request has both");
            }
        }
        Ok(header_tags)
    }
}

impl Display for HeaderTags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut entries: Vec<String> = self
            .headers
            .iter()
            .map(|(header, tag)| format!("{header}:{tag}"))
            .collect();
        if self.all {
            entries.push("*".to_owned());
        }
        f.write_str(&entries.join(","))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn parse(s: &str) -> HeaderTags {
        let Ok(header_tags) = HeaderTags::parse(s);
        header_tags
    }

    fn tags(config: &str, headers: &[(&str, &str)]) -> Vec<(String, String)> {
        let headers: HashMap<String, String> = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let mut tags: Vec<(String, String)> = parse(config)
            .request_tags(&headers)
            .into_iter()
            .map(|kv| (kv.key.to_string(), kv.value.to_string()))
            .collect();
        tags.sort();
        tags
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn test_parse() {
        assert!(parse("").is_empty());
        assert!(parse(" , ").is_empty());
        assert_eq!(
            parse(" Header1 , header2:mapped-header,header4: t a g ,*").to_string(),
            "header1:http.request.headers.header1,header2:mapped-header,header4:t a g,*"
        );
    }

    #[test]
    fn test_parse_last_duplicate_wins() {
        assert_eq!(
            parse("x-user:a,header1,X-User:b").to_string(),
            "x-user:b,header1:http.request.headers.header1"
        );
        assert_eq!(
            parse("x-user:a,x-user").to_string(),
            "x-user:http.request.headers.x-user"
        );
    }

    #[test]
    fn test_parse_ignores_empty_header_or_tag() {
        assert!(parse(":header7").is_empty());
        assert!(parse("header8:").is_empty());
        assert!(parse(" : ").is_empty());
        assert_eq!(
            parse(":header7,header1").to_string(),
            "header1:http.request.headers.header1"
        );
    }

    #[test]
    fn test_default_tag_is_normalized() {
        assert_eq!(
            parse("x.custom header").to_string(),
            "x.custom header:http.request.headers.x_custom_header"
        );
    }

    #[test]
    fn test_request_tags() {
        assert_eq!(
            tags(
                "header1,header2:mapped-header,missing",
                &[("header1", "val"), ("header2", " v a l "), ("other", "x")]
            ),
            pairs(&[
                ("http.request.headers.header1", "val"),
                ("mapped-header", "v a l"),
            ])
        );
    }

    #[test]
    fn test_request_tags_all() {
        assert_eq!(
            tags(
                "*,header2:mapped-header",
                &[("header1", "val"), ("header2", "val2")]
            ),
            pairs(&[
                ("http.request.headers.header1", "val"),
                ("mapped-header", "val2"),
            ])
        );
    }

    #[test]
    fn test_request_tags_all_skips_credentials() {
        let headers = [
            ("header1", "val"),
            ("authorization", "Bearer secret"),
            ("cookie", "session=secret"),
            ("x-api-key", "secret"),
        ];
        assert_eq!(
            tags("*", &headers),
            pairs(&[("http.request.headers.header1", "val")])
        );
        // Unless an entry lists them
        assert_eq!(
            tags("*,Authorization", &headers),
            pairs(&[
                ("http.request.headers.authorization", "Bearer secret"),
                ("http.request.headers.header1", "val"),
            ])
        );
    }

    /// A value that isn't a valid string, e.g. a non-ASCII HTTP header value
    const NOT_A_STRING: &str = "<not a string>";

    /// Headers like an HTTP `HeaderMap`, unlike a `HashMap`: in a given order, with names in any
    /// case, repeated headers, and values that aren't valid strings, that `get_all` skips
    struct OrderedHeaders<'a>(&'a [(&'a str, &'a str)]);

    impl Extractor for OrderedHeaders<'_> {
        fn get(&self, key: &str) -> Option<&str> {
            self.get_all(key)?.first().copied()
        }

        fn keys(&self) -> Vec<&str> {
            let mut keys: Vec<&str> = Vec::new();
            for (k, _) in self.0 {
                if !keys.iter().any(|key| key.eq_ignore_ascii_case(k)) {
                    keys.push(k);
                }
            }
            keys
        }

        fn get_all(&self, key: &str) -> Option<Vec<&str>> {
            let mut found = false;
            let values = self
                .0
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(key))
                .inspect(|_| found = true)
                .map(|(_, v)| *v)
                .filter(|v| *v != NOT_A_STRING)
                .collect();
            found.then_some(values)
        }
    }

    fn ordered_tags(config: &str, headers: &[(&str, &str)]) -> Vec<(String, String)> {
        parse(config)
            .request_tags(&OrderedHeaders(headers))
            .into_iter()
            .map(|kv| (kv.key.to_string(), kv.value.to_string()))
            .collect()
    }

    #[test]
    fn test_request_tags_repeated_header() {
        assert_eq!(
            ordered_tags(
                "x-multi",
                &[("x-multi", "a"), ("X-Multi", " b "), ("x-multi", "c")]
            ),
            pairs(&[("http.request.headers.x-multi", "a,b,c")])
        );
    }

    #[test]
    fn test_request_tags_skips_values_not_strings() {
        assert!(ordered_tags("bad", &[("bad", NOT_A_STRING)]).is_empty());
        assert_eq!(
            ordered_tags("mixed", &[("mixed", "a"), ("mixed", NOT_A_STRING)]),
            pairs(&[("http.request.headers.mixed", "a")])
        );
    }

    #[test]
    fn test_request_tags_header_name_in_any_case() {
        assert_eq!(
            ordered_tags("HEADER1,header2:t", &[("Header1", "1"), ("HEADER2", "2")]),
            pairs(&[("http.request.headers.header1", "1"), ("t", "2")])
        );
        assert_eq!(
            ordered_tags("*", &[("X-Custom", "1")]),
            pairs(&[("http.request.headers.x-custom", "1")])
        );
    }

    #[test]
    fn test_request_tags_same_tag() {
        let tags = |config: &str, headers: &[(&str, &str)]| {
            let header_tags = parse(config);
            let mut reversed = headers.to_vec();
            reversed.reverse();
            let tags = header_tags.request_tags(&OrderedHeaders(headers));
            // Whatever the order of the headers
            assert_eq!(tags, header_tags.request_tags(&OrderedHeaders(&reversed)));
            tags.into_iter()
                .map(|kv| (kv.key.to_string(), kv.value.to_string()))
                .collect::<Vec<_>>()
        };
        // The first entry
        assert_eq!(
            tags("a:t,b:t", &[("a", "1"), ("b", "2")]),
            pairs(&[("t", "1")])
        );
        assert_eq!(
            tags("b:t,a:t", &[("a", "1"), ("b", "2")]),
            pairs(&[("t", "2")])
        );
        // An entry before the headers only `*` reports
        assert_eq!(
            tags("*,b:http.request.headers.a", &[("a", "1"), ("b", "2")]),
            pairs(&[("http.request.headers.a", "2")])
        );
        // The first header by name among the ones only `*` reports
        assert_eq!(
            tags("*", &[("x_a", "1"), ("x.a", "2")]),
            pairs(&[("http.request.headers.x_a", "2")])
        );
        // The other header, when the request only has it
        assert_eq!(tags("a:t,b:t", &[("b", "2")]), pairs(&[("t", "2")]));
    }

    #[test]
    fn test_request_tags_all_capped() {
        let headers: Vec<(String, String)> = (0..WILDCARD_MAX_TAGS + 10)
            .map(|i| (format!("h{i:03}"), i.to_string()))
            .collect();
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .rev()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let tags = parse("*,h041:listed").request_tags(&OrderedHeaders(&headers));
        let keys: Vec<String> = tags.iter().map(|kv| kv.key.to_string()).collect();
        // The listed header, then the first ones by name
        let mut expected = vec!["listed".to_owned()];
        expected.extend((0..WILDCARD_MAX_TAGS).map(|i| format!("http.request.headers.h{i:03}")));
        assert_eq!(keys, expected);
    }

    #[test]
    fn test_request_tags_empty_config() {
        assert!(tags("", &[("header1", "val")]).is_empty());
    }

    /// The tags captured by the propagator are set on the server span started with the extracted
    /// context, and only on it
    #[test]
    fn test_header_tags_set_on_server_span() {
        use std::sync::{Arc, RwLock};

        use opentelemetry::propagation::TextMapPropagator;
        use opentelemetry::trace::{SpanKind, TraceContextExt, Tracer, TracerProvider};

        use crate::configuration::sources::{CompositeSource, ConfigSourceOrigin, HashMapSource};
        use crate::core::configuration::Config;
        use opentelemetry_sdk::trace::SpanProcessor;

        use crate::span_processor::DatadogSpanProcessor;
        use crate::text_map_propagator::DatadogPropagator;
        use crate::TraceRegistry;

        let mut sources = CompositeSource::new();
        sources.add_source(HashMapSource::from_iter(
            [("DD_TRACE_HEADER_TAGS", "header1,header2:mapped-header")],
            ConfigSourceOrigin::EnvVar,
        ));
        let config = Arc::new(Config::builder_with_sources(&sources).build());
        let registry = TraceRegistry::new(config.clone());
        let propagator = DatadogPropagator::new(config.clone(), registry.clone());
        let resource = Arc::new(RwLock::new(
            opentelemetry_sdk::Resource::builder_empty().build(),
        ));
        // The processor isn't registered in the provider, which would start the global telemetry
        // that other tests replace, so it's called directly
        let processor = DatadogSpanProcessor::new(config, registry, resource, None).unwrap();
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let tracer = provider.tracer("test");

        let span_tags = |span: &opentelemetry_sdk::trace::Span| -> Vec<(String, String)> {
            let mut tags: Vec<(String, String)> = span
                .exported_data()
                .unwrap()
                .attributes
                .into_iter()
                .map(|kv| (kv.key.to_string(), kv.value.to_string()))
                .filter(|(key, _)| key.starts_with("http.") || key == "mapped-header")
                .collect();
            tags.sort();
            tags
        };
        let expected = pairs(&[
            ("http.request.headers.header1", "val"),
            ("mapped-header", "val2"),
        ]);

        // With and without a trace context to continue
        for trace_context in [
            &[][..],
            &[
                ("x-datadog-trace-id", "1"),
                ("x-datadog-parent-id", "2"),
                ("x-datadog-sampling-priority", "1"),
            ],
        ] {
            let headers: HashMap<String, String> = [("header1", "val"), ("header2", "val2")]
                .iter()
                .chain(trace_context)
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            let cx = propagator.extract(&headers);

            let mut server = tracer
                .span_builder("server")
                .with_kind(SpanKind::Server)
                .start_with_context(&tracer, &cx);
            processor.on_start(&mut server, &cx);
            assert_eq!(span_tags(&server), expected, "{trace_context:?}");

            let child_cx = cx.with_span(server);
            let mut child = tracer.start_with_context("child", &child_cx);
            processor.on_start(&mut child, &child_cx);
            assert!(span_tags(&child).is_empty(), "{trace_context:?}");

            // The headers of a consumed message are extracted too, but not reported
            let mut consumer = tracer
                .span_builder("consumer")
                .with_kind(SpanKind::Consumer)
                .start_with_context(&tracer, &cx);
            processor.on_start(&mut consumer, &cx);
            assert!(span_tags(&consumer).is_empty(), "{trace_context:?}");

            // A request without tagged headers, extracted while the context of the previous one
            // is still attached, doesn't get its tags
            let _guard = cx.attach();
            let headers: HashMap<String, String> = [("other", "val")]
                .iter()
                .chain(trace_context)
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            let next_cx = propagator.extract(&headers);
            let mut next_server = tracer
                .span_builder("next_server")
                .with_kind(SpanKind::Server)
                .start_with_context(&tracer, &next_cx);
            processor.on_start(&mut next_server, &next_cx);
            assert!(span_tags(&next_server).is_empty(), "{trace_context:?}");
        }
    }
    /// A panic while capturing the header tags, e.g. in the application's extractor, only loses
    /// the header tags: the trace context is still extracted
    #[test]
    fn test_header_tags_capture_panic_keeps_trace_context() {
        use std::sync::Arc;

        use opentelemetry::propagation::TextMapPropagator;
        use opentelemetry::trace::TraceContextExt;

        use crate::configuration::sources::{CompositeSource, ConfigSourceOrigin, HashMapSource};
        use crate::core::configuration::Config;
        use crate::text_map_propagator::{DatadogPropagator, RequestHeaderTags};
        use crate::TraceRegistry;

        /// Has a trace context, but panics when its keys are listed, which only the header
        /// tags capture does
        struct PanickingKeys;

        impl Extractor for PanickingKeys {
            fn get(&self, key: &str) -> Option<&str> {
                match key {
                    "x-datadog-trace-id" => Some("1"),
                    "x-datadog-parent-id" => Some("2"),
                    "x-datadog-sampling-priority" => Some("1"),
                    _ => None,
                }
            }

            fn keys(&self) -> Vec<&str> {
                panic!("keys");
            }
        }

        let mut sources = CompositeSource::new();
        sources.add_source(HashMapSource::from_iter(
            [
                ("DD_TRACE_HEADER_TAGS", "*"),
                ("DD_TRACE_PROPAGATION_STYLE_EXTRACT", "datadog"),
            ],
            ConfigSourceOrigin::EnvVar,
        ));
        let config = Arc::new(Config::builder_with_sources(&sources).build());
        let propagator = DatadogPropagator::new(config.clone(), TraceRegistry::new(config));

        let cx = propagator.extract(&PanickingKeys);
        assert!(cx.get::<RequestHeaderTags>().is_none());
        let span_context = cx.span().span_context().clone();
        assert!(span_context.is_remote());
        assert_eq!(span_context.span_id(), opentelemetry::SpanId::from(2));
    }
}
