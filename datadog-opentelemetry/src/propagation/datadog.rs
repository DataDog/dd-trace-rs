// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::{borrow::Cow, str::FromStr, sync::LazyLock};

use crate::propagation::{
    carrier::{Extractor, Injector},
    context::{
        combine_trace_id, format_u64_hex_16, intern_tag_key, split_trace_id, CachedDatadogTags,
        ExtractedSpanContext, InjectOverrides, InjectSpanContext, InternalInjectSpanContext,
        PropagationTags, Sampling, SpanContext, TagSource, DATADOG_PROPAGATION_TAG_PREFIX,
    },
    error::Error,
};

use crate::{
    core::{
        constants::SAMPLING_DECISION_MAKER_TAG_KEY,
        sampling::{SamplingMechanism, SamplingPriority},
    },
    dd_debug, dd_error, dd_warn,
    propagation::PropagationConfig,
};

/// Datadog trace ID header.
pub const DATADOG_TRACE_ID_KEY: &str = "x-datadog-trace-id";
/// Datadog parent span ID header.
pub const DATADOG_PARENT_ID_KEY: &str = "x-datadog-parent-id";
/// Datadog sampling priority header.
pub const DATADOG_SAMPLING_PRIORITY_KEY: &str = "x-datadog-sampling-priority";
/// Datadog origin header.
pub const DATADOG_ORIGIN_KEY: &str = "x-datadog-origin";
/// Datadog propagation tags header.
pub const DATADOG_TAGS_KEY: &str = "x-datadog-tags";
/// Higher-order 64-bit trace ID propagation tag.
pub const DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY: &str = "_dd.p.tid";
/// Last parent span ID propagation tag.
pub const DATADOG_LAST_PARENT_ID_KEY: &str = "_dd.parent_id";
pub(crate) const DATADOG_PROPAGATION_ERROR_KEY: &str = "_dd.propagation_error";

static DATADOG_HEADER_KEYS: LazyLock<[String; 5]> = LazyLock::new(|| {
    [
        DATADOG_TRACE_ID_KEY.to_owned(),
        DATADOG_ORIGIN_KEY.to_owned(),
        DATADOG_PARENT_ID_KEY.to_owned(),
        DATADOG_SAMPLING_PRIORITY_KEY.to_owned(),
        DATADOG_TAGS_KEY.to_owned(),
    ]
});

/// Inject trace context into a carrier using Datadog headers.
#[allow(dead_code)]
pub fn inject(
    context: &mut InjectSpanContext,
    carrier: &mut dyn Injector,
    config: &(impl PropagationConfig + ?Sized),
) {
    let mut overrides = InjectOverrides::default();
    inject_public_with_overrides(context, carrier, config, &mut overrides);
}

pub(crate) fn inject_public_with_overrides(
    context: &mut InjectSpanContext,
    carrier: &mut dyn Injector,
    config: &(impl PropagationConfig + ?Sized),
    overrides: &mut InjectOverrides,
) {
    let internal = InternalInjectSpanContext::from_public(context);
    if let Err(err_msg) = inject_internal(&internal, carrier, config, overrides) {
        context.tags.insert(
            DATADOG_PROPAGATION_ERROR_KEY.to_string(),
            err_msg.to_string(),
        );
    }
}

pub(crate) fn inject_internal(
    context: &InternalInjectSpanContext,
    carrier: &mut dyn Injector,
    config: &(impl PropagationConfig + ?Sized),
    overrides: &mut InjectOverrides,
) -> Result<(), &'static str> {
    let (higher, lower) = split_trace_id(context.trace_id);

    dd_debug!("Propagator (datadog): injecting {DATADOG_TRACE_ID_KEY}: {lower}");
    carrier.set(DATADOG_TRACE_ID_KEY, lower.to_string());

    dd_debug!(
        "Propagator (datadog): injecting {DATADOG_PARENT_ID_KEY}: {}",
        context.span_id
    );
    carrier.set(DATADOG_PARENT_ID_KEY, context.span_id.to_string());

    if let Some(origin) = context.origin {
        carrier.set(DATADOG_ORIGIN_KEY, origin.to_string());
    }

    if let Some(priority) = context.sampling.priority {
        dd_debug!("Propagator (datadog): injecting {DATADOG_SAMPLING_PRIORITY_KEY}: {priority}");
        carrier.set(DATADOG_SAMPLING_PRIORITY_KEY, priority.to_string());
    }

    overrides.datadog_injected = true;
    overrides.tid = higher;
    overrides.dm = context.sampling.mechanism;

    inject_tags(
        context.tags,
        higher,
        context.sampling.mechanism,
        carrier,
        config.datadog_tags_max_length(),
    )
}

fn inject_tags(
    tags: TagSource<'_>,
    higher: Option<u64>,
    mechanism: Option<SamplingMechanism>,
    carrier: &mut dyn Injector,
    max_length: usize,
) -> Result<(), &'static str> {
    if max_length == 0 {
        return Err("disabled");
    }

    match get_propagation_tags(tags, higher, mechanism, max_length) {
        Ok(propagation_tags) => {
            if !propagation_tags.is_empty() {
                dd_debug!("Propagator (datadog): injecting {DATADOG_TAGS_KEY}: {propagation_tags}");
                carrier.set(DATADOG_TAGS_KEY, propagation_tags);
            }
            Ok(())
        }
        Err(err) => {
            dd_error!("Propagator (datadog): Error getting propagation tags {err}");
            Err(err.message)
        }
    }
}

fn get_propagation_tags(
    tags: TagSource<'_>,
    higher: Option<u64>,
    mechanism: Option<SamplingMechanism>,
    max_length: usize,
) -> Result<String, Error> {
    // Fast path: reuse the validated raw incoming `x-datadog-tags` header verbatim when no
    // `_dd.p.*` tags have changed and the effective `_dd.p.tid` / `_dd.p.dm` match.
    if let Some(cached) = tags.cached_datadog_tags() {
        if cached.matches(higher, mechanism) {
            if cached.raw.len() > max_length {
                return Err(Error::inject("inject_max_size", "datadog"));
            }
            return Ok(cached.raw.clone());
        }
    }

    let tid_buf = higher.map(format_u64_hex_16);
    let tid_str = tid_buf.as_ref().and_then(|b| std::str::from_utf8(b).ok());
    let dm_cow = mechanism.map(|m| m.to_cow());
    let dm_str = dm_cow.as_deref();

    // Compute exact serialized size before allocating to prevent reallocations.
    let mut total_size = 0usize;
    let mut count = 0usize;

    for (k, v) in tags.iter() {
        if !should_emit_existing_tag(k, dm_str.is_some()) {
            continue;
        }
        // Length is len(key) + len("=") + len(value) + optional leading ","
        total_size += k.len() + v.len() + 1 + usize::from(count > 0);
        count += 1;
    }

    if let Some(tid) = tid_str {
        total_size +=
            DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY.len() + tid.len() + 1 + usize::from(count > 0);
        count += 1;
    }

    if let Some(dm) = dm_str {
        total_size += SAMPLING_DECISION_MAKER_TAG_KEY.len() + dm.len() + 1 + usize::from(count > 0);
    }

    if total_size > max_length {
        return Err(Error::inject("inject_max_size", "datadog"));
    }

    if total_size == 0 {
        return Ok(String::new());
    }

    let mut propagation_tags = String::with_capacity(total_size);
    let mut written = 0usize;

    for (key, value) in tags.iter() {
        if !should_emit_existing_tag(key, dm_str.is_some()) {
            continue;
        }
        if !validate_tag_key(key) || !validate_tag_value(value) {
            return Err(Error::inject("encoding_error", "datadog"));
        }
        append_tag_pair(&mut propagation_tags, key, value, &mut written);
    }

    if let Some(tid) = tid_str {
        append_tag_pair(
            &mut propagation_tags,
            DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY,
            tid,
            &mut written,
        );
    }

    if let Some(dm) = dm_str {
        if !validate_tag_value(dm) {
            return Err(Error::inject("encoding_error", "datadog"));
        }
        append_tag_pair(
            &mut propagation_tags,
            SAMPLING_DECISION_MAKER_TAG_KEY,
            dm,
            &mut written,
        );
    }

    Ok(propagation_tags)
}

#[inline]
fn should_emit_existing_tag(key: &str, has_dm_override: bool) -> bool {
    key.starts_with(DATADOG_PROPAGATION_TAG_PREFIX)
        && key != DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY
        && !(has_dm_override && key == SAMPLING_DECISION_MAKER_TAG_KEY)
}

#[inline]
fn append_tag_pair(out: &mut String, key: &str, value: &str, written: &mut usize) {
    if *written > 0 {
        out.push(',');
    }
    out.push_str(key);
    out.push('=');
    out.push_str(value);
    *written += 1;
}

fn validate_tag_key(key: &str) -> bool {
    let Some(tail) = key.strip_prefix("_dd.p.") else {
        return false;
    };
    tail.as_bytes()
        .iter()
        .all(|c| matches!(c, b'!'..=b'+' | b'-'..=b'~'))
}

fn validate_tag_value(value: &str) -> bool {
    value
        .as_bytes()
        .iter()
        .all(|c| matches!(c, b' '..=b'+' | b'-'..=b'~'))
}

/// Extract trace context from a carrier using Datadog headers.
///
/// `DatadogCompositePropagator` calls `try_extract_internal` instead; this is for direct
/// callers of the public propagation API (`_unstable_propagation`/`test-utils`).
#[allow(dead_code)]
pub fn extract(
    carrier: &dyn Extractor,
    config: &(impl PropagationConfig + ?Sized),
) -> Option<SpanContext> {
    match try_extract_internal(carrier, config)? {
        Ok(context) => Some(context.into_span_context()),
        Err(e) => {
            dd_error!("Propagator (datadog): Error extracting trace_id {e}");
            None
        }
    }
}

/// Same as [`extract`], but returns the trace-id error instead of logging it.
#[cfg(test)]
pub(crate) fn try_extract(
    carrier: &dyn Extractor,
    config: &(impl PropagationConfig + ?Sized),
) -> Option<Result<SpanContext, Error>> {
    try_extract_internal(carrier, config)
        .map(|result| result.map(ExtractedSpanContext::into_span_context))
}

/// Internal extraction returning compact [`ExtractedSpanContext`] with cached raw `x-datadog-tags`.
pub(crate) fn try_extract_internal(
    carrier: &dyn Extractor,
    config: &(impl PropagationConfig + ?Sized),
) -> Option<Result<ExtractedSpanContext, Error>> {
    let lower_trace_id = match extract_trace_id(carrier) {
        Ok(trace_id) => trace_id?,
        Err(e) => return Some(Err(e)),
    };

    let parent_id = match extract_parent_id(carrier) {
        Ok(parent_id) => parent_id.unwrap_or_default(),
        Err(e) => {
            dd_warn!("Propagator (datadog): Error extracting parent_id {e}");
            0
        }
    };

    let origin = extract_origin(carrier);
    let tags = extract_tags(carrier, config.datadog_tags_max_length());

    let sampling = match extract_sampling_priority(carrier) {
        Ok(sampling_priority) => Sampling {
            priority: sampling_priority,
            mechanism: if sampling_priority.is_some() {
                tags.get(SAMPLING_DECISION_MAKER_TAG_KEY)
                    .and_then(|sm| SamplingMechanism::from_str(sm).ok())
            } else {
                None
            },
        },
        Err(e) => {
            dd_warn!("Propagator (datadog): Error extracting sampling priority {e}");
            Sampling {
                priority: None,
                mechanism: None,
            }
        }
    };

    let trace_id = combine_trace_id(
        lower_trace_id,
        tags.get(DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY),
    );

    Some(Ok(ExtractedSpanContext {
        trace_id,
        span_id: parent_id,
        sampling,
        origin,
        tags,
        links: Vec::new(),
        is_remote: true,
        tracestate: None,
    }))
}

fn extract_trace_id(carrier: &dyn Extractor) -> Result<Option<u64>, Error> {
    let trace_id = match carrier.get(DATADOG_TRACE_ID_KEY) {
        Some(trace_id) => trace_id,
        None => return Ok(None),
    };

    let trace_id = trace_id
        .parse::<u64>()
        .map_err(|_| Error::extract("Failed to decode `trace_id`", "datadog"))?;
    if trace_id == 0 {
        return Err(Error::extract("Invalid `trace_id` found", "datadog"));
    }
    Ok(Some(trace_id))
}

fn extract_parent_id(carrier: &dyn Extractor) -> Result<Option<u64>, Error> {
    let parent_id = match carrier.get(DATADOG_PARENT_ID_KEY) {
        Some(parent_id) => parent_id,
        None => return Ok(None),
    };

    parent_id
        .parse::<u64>()
        .map(Some)
        .map_err(|_| Error::extract("Failed to decode `parent_id`", "datadog"))
}

fn extract_sampling_priority(carrier: &dyn Extractor) -> Result<Option<SamplingPriority>, Error> {
    carrier
        .get(DATADOG_SAMPLING_PRIORITY_KEY)
        .map(SamplingPriority::from_str)
        .transpose()
        .map_err(|_| Error::extract("Failed to decode `sampling_priority`", "datadog"))
}

fn extract_origin(carrier: &dyn Extractor) -> Option<String> {
    let origin = carrier.get(DATADOG_ORIGIN_KEY)?;
    Some(origin.to_string())
}

fn extract_tags(carrier: &dyn Extractor, max_length: usize) -> PropagationTags {
    let Some(carrier_tags) = carrier.get(DATADOG_TAGS_KEY) else {
        return PropagationTags::new();
    };

    if carrier_tags.len() > max_length {
        let error_message = if max_length == 0 {
            "disabled"
        } else {
            "extract_max_size"
        };

        let mut tags = PropagationTags::with_capacity(1);
        tags.insert(
            Cow::Borrowed(DATADOG_PROPAGATION_ERROR_KEY),
            error_message.to_string(),
        );

        return tags;
    }

    if carrier_tags.is_empty() {
        return PropagationTags::new();
    }

    let mut entries: Vec<(Cow<'static, str>, String)> = Vec::new();
    let mut cacheable = true;

    for pair in carrier_tags.split(',') {
        let Some((k, v)) = pair.split_once('=') else {
            cacheable = false;
            continue;
        };

        // todo: reject key on tags extract reject
        if !k.starts_with(DATADOG_PROPAGATION_TAG_PREFIX) {
            cacheable = false;
            continue;
        }

        if cacheable && (!validate_tag_key(k) || !validate_tag_value(v)) {
            cacheable = false;
        }

        if let Some((_, existing)) = entries.iter_mut().find(|(ek, _)| ek.as_ref() == k) {
            cacheable = false;
            existing.clear();
            existing.push_str(v);
        } else {
            entries.push((intern_tag_key(k), v.to_owned()));
        }
    }

    if entries.is_empty() {
        return PropagationTags::new();
    }

    let mut tags = PropagationTags::from_entries(entries);

    // Handle 128bit trace ID
    let mut cached_tid: Option<u64> = None;
    if let Some(tid_str) = tags.get(DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY) {
        if let Some(parsed_tid) = parse_higher_order_bits(tid_str) {
            if tid_str
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            {
                cached_tid = Some(parsed_tid);
            } else {
                cacheable = false;
            }
        } else {
            dd_warn!("Malformed Trace ID: {tid_str} Failed to decode trace ID from carrier.");
            let err_msg = format!("malformed_tid {tid_str}");
            tags.insert(Cow::Borrowed(DATADOG_PROPAGATION_ERROR_KEY), err_msg);
            tags.remove(DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY);
            cacheable = false;
        }
    }

    let cached_dm = validate_sampling_decision(&mut tags, &mut cacheable);

    if cacheable {
        tags.set_cached_raw(CachedDatadogTags {
            raw: carrier_tags.to_owned(),
            tid: cached_tid,
            dm: cached_dm,
        });
    }

    tags
}

fn validate_sampling_decision(
    tags: &mut PropagationTags,
    cacheable: &mut bool,
) -> Option<SamplingMechanism> {
    let sampling_decision = tags.get(SAMPLING_DECISION_MAKER_TAG_KEY)?;

    let is_invalid = sampling_decision
        .parse::<i8>()
        .ok()
        .map(|m| m > 0)
        .unwrap_or(true);
    if is_invalid {
        dd_warn!("Failed to decode `_dd.p.dm`: {}", sampling_decision);
        tags.remove(SAMPLING_DECISION_MAKER_TAG_KEY);
        tags.insert(
            Cow::Borrowed(DATADOG_PROPAGATION_ERROR_KEY),
            "decoding_error".to_string(),
        );
        *cacheable = false;
        return None;
    }

    SamplingMechanism::from_str(sampling_decision)
        .ok()
        .filter(|m| m.to_cow().as_ref() == sampling_decision)
}

fn parse_higher_order_bits(trace_id_higher_order_bits: &str) -> Option<u64> {
    if trace_id_higher_order_bits.len() != 16 {
        return None;
    }

    u64::from_str_radix(trace_id_higher_order_bits, 16).ok()
}

/// Returns the header keys used by Datadog propagation.
pub fn keys() -> &'static [String] {
    DATADOG_HEADER_KEYS.as_slice()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod test {
    use std::collections::HashMap;

    use crate::core::{
        configuration::{Config, TracePropagationStyle},
        sampling::{mechanism, priority},
    };

    use crate::propagation::{
        context::{span_context_to_inject, split_trace_id},
        Propagator,
    };

    use super::*;

    #[test]
    fn test_extract_datadog_propagator() {
        let headers = HashMap::from([
            ("x-datadog-trace-id".to_string(), "1234".to_string()),
            ("x-datadog-parent-id".to_string(), "5678".to_string()),
            ("x-datadog-sampling-priority".to_string(), "1".to_string()),
            ("x-datadog-origin".to_string(), "synthetics".to_string()),
            (
                "x-datadog-tags".to_string(),
                "_dd.p.test=value,_dd.p.tid=0000000000004321,any=tag".to_string(),
            ),
        ]);

        let propagator = TracePropagationStyle::Datadog;

        let context = propagator
            .try_extract(&headers, &Config::builder().build())
            .map(Result::unwrap)
            .expect("couldn't extract trace context");

        assert_eq!(context.trace_id, 317_007_296_906_698_644_522_194);
        assert_eq!(context.span_id, 5678);
        assert_eq!(context.sampling.priority, Some(priority::AUTO_KEEP));
        assert_eq!(context.origin, Some("synthetics".to_string()));

        assert_eq!(context.tags.get("_dd.p.test").unwrap(), "value");
        assert_eq!(context.tags.get("_dd.p.tid").unwrap(), "0000000000004321");
        assert_eq!(context.tags.get("_dd.p.dm"), None);

        let (higher, lower) = split_trace_id(context.trace_id);
        assert_eq!(higher, u64::from_str_radix("0000000000004321", 16).ok());
        assert_eq!(lower, 1234);
    }

    #[test]
    fn test_extract_datadog_propagator_with_malformed_traceid() {
        let headers = HashMap::from([
            ("x-datadog-trace-id".to_string(), "1234".to_string()),
            ("x-datadog-parent-id".to_string(), "5678".to_string()),
            ("x-datadog-sampling-priority".to_string(), "1".to_string()),
            ("x-datadog-origin".to_string(), "synthetics".to_string()),
            (
                "x-datadog-tags".to_string(),
                "_dd.p.test=value,_dd.p.tid=4321,any=tag".to_string(),
            ),
        ]);

        let propagator = TracePropagationStyle::Datadog;

        let context = propagator
            .try_extract(&headers, &Config::builder().build())
            .map(Result::unwrap)
            .expect("couldn't extract trace context");

        assert_eq!(context.trace_id, 1234);
        assert_eq!(context.span_id, 5678);
        assert_eq!(context.sampling.priority, Some(priority::AUTO_KEEP));
        assert_eq!(context.origin, Some("synthetics".to_string()));
        println!("{:?}", context.tags);
        assert_eq!(context.tags.get("_dd.p.test").unwrap(), "value");
        assert_eq!(context.tags.get("_dd.p.dm"), None);
    }

    #[test]
    fn test_extract_datadog_propagator_64_simple() {
        let headers = HashMap::from([
            ("x-datadog-trace-id".to_string(), "1234".to_string()),
            ("x-datadog-parent-id".to_string(), "5678".to_string()),
            ("x-datadog-sampling-priority".to_string(), "1".to_string()),
            ("x-datadog-origin".to_string(), "synthetics".to_string()),
            (
                "x-datadog-tags".to_string(),
                "_dd.p.test=value,any=tag".to_string(),
            ),
        ]);

        let propagator = TracePropagationStyle::Datadog;

        let context = propagator
            .try_extract(&headers, &Config::builder().build())
            .map(Result::unwrap)
            .expect("couldn't extract trace context");

        assert_eq!(context.trace_id, 1234);
        assert_eq!(context.span_id, 5678);
        assert_eq!(context.sampling.priority, Some(priority::AUTO_KEEP));
        assert_eq!(context.origin, Some("synthetics".to_string()));
        println!("{:?}", context.tags);
        assert_eq!(context.tags.get("_dd.p.test").unwrap(), "value");
        assert_eq!(context.tags.get("_dd.p.tid"), None);
        assert_eq!(context.tags.get("_dd.p.dm"), None);
    }

    #[test]
    fn test_extract_datadog_propagator_very_long_tags() {
        let headers = HashMap::from([
            ("x-datadog-trace-id".to_string(), "1234".to_string()),
            ("x-datadog-parent-id".to_string(), "5678".to_string()),
            ("x-datadog-sampling-priority".to_string(), "1".to_string()),
            ("x-datadog-origin".to_string(), "synthetics".to_string()),
            (
                "x-datadog-tags".to_string(),
                "_dd.p.test=value,any=tag".to_string(),
            ),
        ]);

        let propagator = TracePropagationStyle::Datadog;

        let context = propagator
            .try_extract(
                &headers,
                &Config::builder().set_datadog_tags_max_length(5).build(),
            )
            .map(Result::unwrap)
            .expect("couldn't extract trace context");

        assert_eq!(context.trace_id, 1234);
        assert_eq!(context.span_id, 5678);
        assert_eq!(context.sampling.priority, Some(priority::AUTO_KEEP));
        assert_eq!(context.origin, Some("synthetics".to_string()));

        assert_eq!(
            context.tags.get("_dd.propagation_error").unwrap(),
            "extract_max_size"
        );
    }

    #[test]
    fn test_extract_datadog_propagator_incorrect_sampling_priority() {
        let headers = HashMap::from([
            ("x-datadog-trace-id".to_string(), "1234".to_string()),
            ("x-datadog-parent-id".to_string(), "5678".to_string()),
            (
                "x-datadog-sampling-priority".to_string(),
                "incorrect".to_string(),
            ),
        ]);

        let propagator = TracePropagationStyle::Datadog;

        let context = propagator
            .try_extract(&headers, &Config::builder().build())
            .map(Result::unwrap)
            .expect("couldn't extract trace context");

        assert_eq!(context.trace_id, 1234);
        assert_eq!(context.span_id, 5678);
        assert_eq!(context.sampling.priority, None);
        assert_eq!(context.sampling.mechanism, None);
    }

    #[test]
    fn test_extract_datadog_propagator_missing_sampling_priority() {
        let headers = HashMap::from([
            ("x-datadog-trace-id".to_string(), "1234".to_string()),
            ("x-datadog-parent-id".to_string(), "5678".to_string()),
        ]);

        let propagator = TracePropagationStyle::Datadog;

        let context = propagator
            .try_extract(&headers, &Config::builder().build())
            .map(Result::unwrap)
            .expect("couldn't extract trace context");

        assert_eq!(context.trace_id, 1234);
        assert_eq!(context.span_id, 5678);
        assert_eq!(context.sampling.priority, None);
    }

    #[test]
    fn test_inject_datadog_propagator() {
        let mut tags = HashMap::new();
        tags.set("_dd.p.test", "value".to_string());
        tags.set("_dd.any", "tag".to_string());

        let mut context = SpanContext {
            trace_id: 1234,
            span_id: 5678,
            sampling: Sampling {
                priority: Some(priority::AUTO_KEEP),
                mechanism: None,
            },
            origin: Some("synthetics".to_string()),
            tags,
            links: vec![],
            is_remote: true,
            tracestate: None,
        };

        let propagator = TracePropagationStyle::Datadog;

        let mut carrier = HashMap::new();
        propagator.inject(
            &mut span_context_to_inject(&mut context),
            &mut carrier,
            &Config::builder().build(),
        );

        assert_eq!(carrier[DATADOG_TRACE_ID_KEY], "1234");
        assert_eq!(carrier[DATADOG_PARENT_ID_KEY], "5678");
        assert_eq!(carrier[DATADOG_ORIGIN_KEY], "synthetics");
        assert_eq!(carrier[DATADOG_SAMPLING_PRIORITY_KEY], "1");
    }

    fn get_span_context(trace_id: Option<u128>) -> SpanContext {
        let mut tags = HashMap::new();
        tags.set("_dd.any", "tag".to_string());

        let trace_id = trace_id.unwrap_or(171_395_628_812_617_415_352_188_477_958_425_669_623);
        SpanContext {
            trace_id,
            span_id: 5678,
            sampling: Sampling {
                priority: Some(priority::AUTO_KEEP),
                mechanism: None,
            },
            origin: Some("synthetics".to_string()),
            tags,
            links: vec![],
            is_remote: true,
            tracestate: None,
        }
    }

    #[test]
    fn test_inject_datadog_propagator_128bit() {
        let trace_id: u128 = 171_395_628_812_617_415_352_188_477_958_425_669_623;
        let lower = trace_id as u64;
        let higher = (trace_id >> 64) as u64;

        let mut context = get_span_context(None);

        let propagator = TracePropagationStyle::Datadog;

        let mut carrier = HashMap::new();
        propagator.inject(
            &mut span_context_to_inject(&mut context),
            &mut carrier,
            &Config::builder().build(),
        );

        assert_eq!(carrier[DATADOG_TRACE_ID_KEY], lower.to_string());
        assert_eq!(carrier[DATADOG_ORIGIN_KEY], "synthetics");
        assert_eq!(
            carrier[DATADOG_TAGS_KEY],
            format!("_dd.p.tid={higher:016x}")
        );
    }

    #[test]
    fn test_inject_datadog_decision_marker() {
        let mut context = get_span_context(Some(42));
        context.sampling = Sampling {
            priority: Some(priority::AUTO_KEEP),
            mechanism: Some(mechanism::MANUAL),
        };

        let propagator = TracePropagationStyle::Datadog;

        let mut carrier = HashMap::new();
        propagator.inject(
            &mut span_context_to_inject(&mut context),
            &mut carrier,
            &Config::builder().build(),
        );

        assert_eq!(carrier[DATADOG_TAGS_KEY], "_dd.p.dm=-4");
    }

    #[test]
    fn test_inject_datadog_propagator_invalid_tag_key() {
        let mut context = get_span_context(None);

        context.tags.set("_dd.p.a,ny", "invalid".to_string());
        context.tags.set("_dd.p.valid", "valid".to_string());

        let propagator = TracePropagationStyle::Datadog;

        let mut carrier = HashMap::new();
        propagator.inject(
            &mut span_context_to_inject(&mut context),
            &mut carrier,
            &Config::builder().build(),
        );

        assert_eq!(carrier.get(DATADOG_TAGS_KEY), None);
    }

    #[test]
    fn test_inject_datadog_drop_long_tags() {
        let mut context = get_span_context(None);

        context
            .tags
            .set("_dd.p.foo", "valid".repeat(500).to_string());

        let propagator = TracePropagationStyle::Datadog;

        let mut carrier = HashMap::new();
        propagator.inject(
            &mut span_context_to_inject(&mut context),
            &mut carrier,
            &Config::builder().build(),
        );

        assert_eq!(carrier.get(DATADOG_TAGS_KEY), None);
    }

    #[test]
    fn test_inject_datadog_tags_disabled() {
        let mut context = get_span_context(None);

        context.tags.set("_dd.p.foo", "valid".to_string());

        let propagator = TracePropagationStyle::Datadog;

        let mut carrier = HashMap::new();
        propagator.inject(
            &mut span_context_to_inject(&mut context),
            &mut carrier,
            &Config::builder().set_datadog_tags_max_length(0).build(),
        );

        assert_eq!(carrier.get(DATADOG_TAGS_KEY), None);
    }

    #[test]
    fn test_inject_datadog_drop_invalid_value_tags() {
        let mut context = get_span_context(None);

        context.tags.set("_dd.p.foo", "hélicoptère".to_string());

        let propagator = TracePropagationStyle::Datadog;

        let mut carrier = HashMap::new();
        propagator.inject(
            &mut span_context_to_inject(&mut context),
            &mut carrier,
            &Config::builder().build(),
        );

        assert_eq!(carrier.get(DATADOG_TAGS_KEY), None);
    }

    #[test]
    fn test_inject_datadog_remove_tid_propagation_tag() {
        let mut context = get_span_context(Some(42));

        context.tags.set("_dd.p.tid", "c0ffee".to_string());
        context.tags.set("_dd.p.other", "test".to_string());

        let propagator = TracePropagationStyle::Datadog;

        let mut carrier = HashMap::new();
        propagator.inject(
            &mut span_context_to_inject(&mut context),
            &mut carrier,
            &Config::builder().build(),
        );

        assert_eq!(carrier[DATADOG_TAGS_KEY], "_dd.p.other=test");
    }

    #[test]
    fn test_inject_datadog_does_not_mutate_context_tags() {
        let mut context = get_span_context(None);
        context.sampling.mechanism = Some(mechanism::MANUAL);
        let tags_before = context.tags.clone();

        let mut carrier = HashMap::new();
        inject(
            &mut span_context_to_inject(&mut context),
            &mut carrier,
            &Config::builder().build(),
        );

        assert_eq!(
            context.tags, tags_before,
            "inject must not mutate context.tags on the normal path"
        );
        let injected = carrier[DATADOG_TAGS_KEY].split(',').collect::<Vec<_>>();
        assert!(injected.contains(&"_dd.p.dm=-4"));
        assert!(injected.iter().any(|p| p.starts_with("_dd.p.tid=")));
    }

    #[test]
    fn test_propagation_tags_cache_and_mutation_invalidation() {
        let config = Config::builder().build();

        // Valid _dd.p.* header populates cached raw header.
        let headers = HashMap::from([
            (DATADOG_TRACE_ID_KEY.to_string(), "1234".to_string()),
            (DATADOG_PARENT_ID_KEY.to_string(), "5678".to_string()),
            (DATADOG_SAMPLING_PRIORITY_KEY.to_string(), "1".to_string()),
            (
                DATADOG_TAGS_KEY.to_string(),
                "_dd.p.b=2,_dd.p.a=1,_dd.p.tid=0000000000004321,_dd.p.dm=-1".to_string(),
            ),
        ]);
        let mut ctx = try_extract_internal(&headers, &config)
            .unwrap()
            .expect("should extract");
        assert_eq!(
            ctx.tags.cached_datadog_tags().map(|c| c.raw.as_str()),
            Some("_dd.p.b=2,_dd.p.a=1,_dd.p.tid=0000000000004321,_dd.p.dm=-1")
        );

        // Non-_dd.p.* tag insertion does not invalidate cache.
        ctx.tags.insert(
            Cow::Borrowed(DATADOG_LAST_PARENT_ID_KEY),
            "000000000000162e".to_string(),
        );
        assert!(ctx.tags.cached_datadog_tags().is_some());

        // Re-inserting an identical _dd.p.* value does not invalidate cache.
        ctx.tags.insert(Cow::Borrowed("_dd.p.a"), "1".to_string());
        assert!(ctx.tags.cached_datadog_tags().is_some());

        // Changing a _dd.p.* value invalidates cache.
        ctx.tags
            .insert(Cow::Borrowed("_dd.p.a"), "changed".to_string());
        assert!(ctx.tags.cached_datadog_tags().is_none());

        // Removing a _dd.p.* key invalidates cache.
        let mut ctx2 = try_extract_internal(&headers, &config)
            .unwrap()
            .expect("should extract");
        assert!(ctx2.tags.cached_datadog_tags().is_some());
        ctx2.tags.remove("_dd.p.b");
        assert!(ctx2.tags.cached_datadog_tags().is_none());

        // Headers with non-_dd.p.* tags, duplicate keys, or uppercase tid do not cache raw header.
        for non_cacheable in [
            "_dd.p.a=1,any=tag",
            "_dd.p.a=1,_dd.p.a=2",
            "_dd.p.tid=000000000000ABCD",
        ] {
            let h = HashMap::from([
                (DATADOG_TRACE_ID_KEY.to_string(), "1234".to_string()),
                (DATADOG_PARENT_ID_KEY.to_string(), "5678".to_string()),
                (DATADOG_TAGS_KEY.to_string(), non_cacheable.to_string()),
            ]);
            let extracted = try_extract_internal(&h, &config)
                .unwrap()
                .expect("should extract");
            assert!(
                extracted.tags.cached_datadog_tags().is_none(),
                "expected no cached raw header for `{non_cacheable}`"
            );
        }
    }

    #[test]
    fn test_cached_tags_bypassed_on_mismatched_tid_or_max_length() {
        let config = Config::builder().build();
        let headers = HashMap::from([
            (DATADOG_TRACE_ID_KEY.to_string(), "1234".to_string()),
            (DATADOG_PARENT_ID_KEY.to_string(), "5678".to_string()),
            (DATADOG_SAMPLING_PRIORITY_KEY.to_string(), "1".to_string()),
            (
                DATADOG_TAGS_KEY.to_string(),
                "_dd.p.foo=bar,_dd.p.tid=0000000000004321,_dd.p.dm=-1".to_string(),
            ),
        ]);
        let extracted = try_extract_internal(&headers, &config)
            .unwrap()
            .expect("should extract");
        assert!(extracted.tags.cached_datadog_tags().is_some());

        // Injecting with a 64-bit trace ID must bypass cache and omit `_dd.p.tid`.
        let internal_64 = InternalInjectSpanContext {
            trace_id: 1234,
            span_id: 5678,
            sampling: extracted.sampling,
            origin: None,
            tags: TagSource::Propagation(&extracted.tags),
            is_remote: true,
            tracestate: None,
            ot_member: None,
        };
        let mut carrier = HashMap::new();
        let mut overrides = InjectOverrides::default();
        assert!(inject_internal(&internal_64, &mut carrier, &config, &mut overrides).is_ok());
        assert_eq!(carrier[DATADOG_TAGS_KEY], "_dd.p.foo=bar,_dd.p.dm=-1");

        // Injecting with max_length smaller than cached header must fail with inject_max_size.
        let small_config = Config::builder().set_datadog_tags_max_length(10).build();
        let internal_128 = InternalInjectSpanContext {
            trace_id: extracted.trace_id,
            span_id: 5678,
            sampling: extracted.sampling,
            origin: None,
            tags: TagSource::Propagation(&extracted.tags),
            is_remote: true,
            tracestate: None,
            ot_member: None,
        };
        let mut carrier_small = HashMap::new();
        let err = inject_internal(
            &internal_128,
            &mut carrier_small,
            &small_config,
            &mut overrides,
        );
        assert_eq!(err, Err("inject_max_size"));
        assert!(!carrier_small.contains_key(DATADOG_TAGS_KEY));
    }
}
