// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! `DD_TRACE_CLIENT_IP_ENABLED` and `DD_TRACE_CLIENT_IP_HEADER`: the client IP address resolved
//! from the headers of a request

use std::convert::Infallible;
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use opentelemetry::propagation::Extractor;

use crate::configuration::sources::ConfigParser;

/// The headers that can hold the client IP address, by precedence
const CLIENT_IP_HEADERS: &[&str] = &[
    "x-forwarded-for",
    "x-real-ip",
    "true-client-ip",
    "x-client-ip",
    "x-forwarded",
    "forwarded-for",
    "x-cluster-client-ip",
    "fastly-client-ip",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
];

/// DD_TRACE_CLIENT_IP_HEADER
///
/// The only header to resolve the client IP address from, instead of the usual ones. Unset if
/// empty.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ClientIpHeader(Option<String>);

impl ConfigParser for ClientIpHeader {
    type Parsed = Self;
    type ParseError = Infallible;

    fn parse(s: &str) -> Result<Self, Self::ParseError> {
        let header = s.trim().to_ascii_lowercase();
        Ok(Self((!header.is_empty()).then_some(header)))
    }
}

impl Display for ClientIpHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.as_deref().unwrap_or_default())
    }
}

impl ClientIpHeader {
    /// The client IP address of a request: the first public address of the first header that
    /// has one, by precedence, else its first address
    pub(crate) fn resolve(&self, extractor: &dyn Extractor) -> Option<IpAddr> {
        let custom;
        let headers = match &self.0 {
            Some(header) => {
                custom = [header.as_str()];
                &custom[..]
            }
            None => CLIENT_IP_HEADERS,
        };
        let mut first_private = None;
        for header in headers {
            let Some(values) = extractor.get_all(header) else {
                continue;
            };
            for ip in values.iter().flat_map(|value| parse_ips(value)) {
                if is_public(&ip) {
                    return Some(ip);
                }
                first_private.get_or_insert(ip);
            }
        }
        first_private
    }
}

/// The addresses of a header value: a comma-separated list of addresses, with an optional port,
/// or of `for=` directives as in `Forwarded`
fn parse_ips(value: &str) -> impl Iterator<Item = IpAddr> + '_ {
    value.split(',').filter_map(|element| {
        let address = match element.split(';').find_map(|directive| {
            let (key, value) = directive.split_once('=')?;
            key.trim().eq_ignore_ascii_case("for").then_some(value)
        }) {
            Some(address) => address,
            None if element.contains('=') => return None,
            None => element,
        };
        parse_ip(address.trim().trim_matches('"'))
    })
}

/// An address, `[IPv6]` with an optional port, or IPv4 with an optional port
fn parse_ip(address: &str) -> Option<IpAddr> {
    if let Some(rest) = address.strip_prefix('[') {
        return rest
            .split_once(']')?
            .0
            .parse::<Ipv6Addr>()
            .ok()
            .map(IpAddr::V6);
    }
    if let Ok(ip) = address.parse::<IpAddr>() {
        return Some(ip);
    }
    let (ip, _port) = address.rsplit_once(':')?;
    ip.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
}

/// Whether an address isn't private, loopback, link-local, unspecified or otherwise reserved
fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => is_public_v4(&ip),
            None => {
                let first = ip.segments()[0];
                !(ip.is_unspecified()
                    || ip.is_loopback()
                    // Unique local fc00::/7 and link-local fe80::/10
                    || (first & 0xfe00) == 0xfc00
                    || (first & 0xffc0) == 0xfe80)
            }
        },
    }
}

fn is_public_v4(ip: &Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        // Shared address space 100.64.0.0/10
        || (a == 100 && (b & 0xc0) == 64))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn resolve(custom_header: &str, headers: &[(&str, &str)]) -> Option<String> {
        let Ok(header) = ClientIpHeader::parse(custom_header);
        let headers: HashMap<String, String> = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        header.resolve(&headers).map(|ip| ip.to_string())
    }

    #[test]
    fn test_parse_header() {
        let Ok(header) = ClientIpHeader::parse(" Custom-IP-Header ");
        assert_eq!(header.to_string(), "custom-ip-header");
        let Ok(header) = ClientIpHeader::parse(" ");
        assert_eq!(header, ClientIpHeader::default());
    }

    #[test]
    fn test_resolve_by_precedence() {
        assert_eq!(
            resolve(
                "",
                &[("x-real-ip", "8.7.6.5"), ("x-forwarded-for", "5.6.7.0")]
            ),
            Some("5.6.7.0".to_owned())
        );
        assert_eq!(
            resolve("", &[("cf-connecting-ipv6", "0:2:3:4:5:6:7:8")]),
            Some("0:2:3:4:5:6:7:8".to_owned())
        );
        assert_eq!(resolve("", &[("other", "5.6.7.0")]), None);
    }

    #[test]
    fn test_resolve_prefers_public_addresses() {
        assert_eq!(
            resolve(
                "",
                &[("x-cluster-client-ip", "10.42.42.42, 43.43.43.43, fe80::1")]
            ),
            Some("43.43.43.43".to_owned())
        );
        // A public address of a header with less precedence wins over a private one
        assert_eq!(
            resolve(
                "",
                &[("x-forwarded-for", "192.168.1.1"), ("x-real-ip", "8.7.6.5")]
            ),
            Some("8.7.6.5".to_owned())
        );
        // Else the first private address
        assert_eq!(
            resolve("", &[("x-forwarded-for", "127.0.0.1, 10.0.0.1")]),
            Some("127.0.0.1".to_owned())
        );
    }

    #[test]
    fn test_resolve_custom_header() {
        assert_eq!(
            resolve(
                "custom-ip-header",
                &[
                    ("custom-ip-header", "5.6.7.9"),
                    ("x-forwarded-for", "5.6.7.0")
                ]
            ),
            Some("5.6.7.9".to_owned())
        );
        // The usual headers are ignored
        assert_eq!(
            resolve("custom-ip-header", &[("x-forwarded-for", "5.6.7.0")]),
            None
        );
    }

    #[test]
    fn test_parse_ips() {
        let ips = |value| {
            parse_ips(value)
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(ips(" 1.2.3.4 , 5.6.7.8:80"), ["1.2.3.4", "5.6.7.8"]);
        assert_eq!(ips("[2001:db8::1]:8080, ::1"), ["2001:db8::1", "::1"]);
        assert_eq!(
            ips(r#"for=1.2.3.4;proto=http, For="[2001:db8::2]:80", by=5.6.7.8"#),
            ["1.2.3.4", "2001:db8::2"]
        );
        assert!(ips("unknown, , 999.1.1.1").is_empty());
    }

    #[test]
    fn test_is_public() {
        for ip in ["43.43.43.43", "2001:4860:4860::8888", "::ffff:43.43.43.43"] {
            assert!(is_public(&ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "10.1.1.1",
            "172.16.0.1",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public(&ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn test_client_ip_set_on_server_span() {
        use std::sync::{Arc, RwLock};

        use opentelemetry::propagation::TextMapPropagator;
        use opentelemetry::trace::{SpanKind, TraceContextExt, Tracer, TracerProvider};
        use opentelemetry::KeyValue;

        use crate::configuration::sources::{CompositeSource, ConfigSourceOrigin, HashMapSource};
        use crate::core::configuration::Config;
        use opentelemetry_sdk::trace::SpanProcessor;

        use crate::span_processor::DatadogSpanProcessor;
        use crate::text_map_propagator::DatadogPropagator;
        use crate::TraceRegistry;

        // The processor isn't registered in the provider, which would start the global telemetry
        // that other tests replace, so it's called directly
        let setup = |env: &[(&str, &str)]| {
            let mut sources = CompositeSource::new();
            sources.add_source(HashMapSource::from_iter(
                env.iter().copied(),
                ConfigSourceOrigin::EnvVar,
            ));
            let config = Arc::new(Config::builder_with_sources(&sources).build());
            let registry = TraceRegistry::new(config.clone());
            let propagator = DatadogPropagator::new(config.clone(), registry.clone());
            let resource = Arc::new(RwLock::new(
                opentelemetry_sdk::Resource::builder_empty().build(),
            ));
            let processor = DatadogSpanProcessor::new(config, registry, resource, None).unwrap();
            (propagator, processor)
        };
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder().build();
        let tracer = provider.tracer("test");
        let client_ip = |(propagator, processor): &(DatadogPropagator, DatadogSpanProcessor),
                         headers: &[(&str, &str)],
                         attributes: Vec<KeyValue>|
         -> Option<String> {
            let headers: HashMap<String, String> = headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            let cx = propagator.extract(&headers);
            let mut server = tracer
                .span_builder("server")
                .with_kind(SpanKind::Server)
                .with_attributes(attributes)
                .start_with_context(&tracer, &cx);
            processor.on_start(&mut server, &cx);
            let ip = server
                .exported_data()
                .unwrap()
                .attributes
                .into_iter()
                .find(|kv| kv.key.as_str() == "http.client_ip")
                .map(|kv| kv.value.to_string());

            // Only the server span gets it
            let child_cx = cx.with_span(server);
            let mut child = tracer.start_with_context("child", &child_cx);
            processor.on_start(&mut child, &child_cx);
            assert!(!child
                .exported_data()
                .unwrap()
                .attributes
                .iter()
                .any(|kv| kv.key.as_str() == "http.client_ip"));
            ip
        };

        let headers = [("x-forwarded-for", "10.0.0.1, 43.43.43.43")];

        let disabled = setup(&[]);
        assert_eq!(client_ip(&disabled, &headers, vec![]), None);

        let enabled = setup(&[("DD_TRACE_CLIENT_IP_ENABLED", "true")]);
        assert_eq!(
            client_ip(&enabled, &headers, vec![]),
            Some("43.43.43.43".to_owned())
        );
        assert_eq!(client_ip(&enabled, &[("other", "1.2.3.4")], vec![]), None);
        // The address set by the instrumentation wins
        assert_eq!(
            client_ip(
                &enabled,
                &headers,
                vec![KeyValue::new("http.client_ip", "9.9.9.9")]
            ),
            Some("9.9.9.9".to_owned())
        );
        assert_eq!(
            client_ip(
                &enabled,
                &headers,
                vec![KeyValue::new("client.address", "9.9.9.9")]
            ),
            None
        );

        // A configured header replaces the standard ones
        let custom = setup(&[
            ("DD_TRACE_CLIENT_IP_ENABLED", "true"),
            ("DD_TRACE_CLIENT_IP_HEADER", "Custom-IP"),
        ]);
        assert_eq!(
            client_ip(&custom, &[("custom-ip", "5.6.7.8"), headers[0]], vec![]),
            Some("5.6.7.8".to_owned())
        );
        assert_eq!(client_ip(&custom, &headers, vec![]), None);
    }
}
