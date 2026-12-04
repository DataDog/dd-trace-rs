// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Span context types for trace propagation.
//!
//! This module provides types representing span context information that is
//! propagated across service boundaries, including trace IDs, span IDs,
//! sampling decisions, and W3C tracestate data.

use std::{borrow::Cow, collections::HashMap};

pub use super::tracecontext::{InjectTraceState, Tracestate};
use crate::core::{
    configuration::TracePropagationStyle,
    constants::SAMPLING_DECISION_MAKER_TAG_KEY,
    sampling::{SamplingMechanism, SamplingPriority},
};

use super::{
    datadog::{
        DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY, DATADOG_LAST_PARENT_ID_KEY,
        DATADOG_PROPAGATION_ERROR_KEY,
    },
    tracecontext::TRACESTATE_KEY,
};

pub(super) const DATADOG_PROPAGATION_TAG_PREFIX: &str = "_dd.p.";

/// Interns well-known Datadog propagation tag keys as static borrows to avoid heap allocations.
#[inline]
pub(crate) fn intern_tag_key(key: &str) -> Cow<'static, str> {
    match key {
        SAMPLING_DECISION_MAKER_TAG_KEY => Cow::Borrowed(SAMPLING_DECISION_MAKER_TAG_KEY),
        DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY => {
            Cow::Borrowed(DATADOG_HIGHER_ORDER_TRACE_ID_BITS_KEY)
        }
        DATADOG_LAST_PARENT_ID_KEY => Cow::Borrowed(DATADOG_LAST_PARENT_ID_KEY),
        DATADOG_PROPAGATION_ERROR_KEY => Cow::Borrowed(DATADOG_PROPAGATION_ERROR_KEY),
        _ => Cow::Owned(key.to_owned()),
    }
}

/// Formats a `u64` as 16 lowercase hexadecimal ASCII bytes on the stack without heap allocation.
#[inline]
pub(crate) fn format_u64_hex_16(value: u64) -> [u8; 16] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        let nibble = ((value >> ((15 - i) * 4)) & 0xf) as usize;
        buf[i] = HEX[nibble];
        i += 1;
    }
    buf
}

/// Cached raw `x-datadog-tags` header value for zero-rebuild passthrough during injection.
///
/// Populated only when the incoming `x-datadog-tags` header is non-empty, valid, contains no
/// duplicate keys, and contains exclusively `_dd.p.*` propagation tags. Any subsequent mutation
/// to a `_dd.p.*` tag on [`PropagationTags`] invalidates this cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CachedDatadogTags {
    pub(crate) raw: String,
    pub(crate) tid: Option<u64>,
    pub(crate) dm: Option<SamplingMechanism>,
}

impl CachedDatadogTags {
    /// Returns `true` if `self.raw` can be injected verbatim for the given trace ID upper bits
    /// and sampling mechanism without rebuilding the header.
    #[inline]
    pub(crate) fn matches(
        &self,
        higher_tid: Option<u64>,
        mechanism: Option<SamplingMechanism>,
    ) -> bool {
        self.tid == higher_tid && (mechanism.is_none() || self.dm == mechanism)
    }
}

/// Compact internal storage for Datadog propagation tags and optional cached raw header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PropagationTags {
    entries: Vec<(Cow<'static, str>, String)>,
    cached_raw: Option<CachedDatadogTags>,
}

impl PropagationTags {
    pub(crate) const fn new() -> Self {
        Self {
            entries: Vec::new(),
            cached_raw: None,
        }
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            cached_raw: None,
        }
    }

    pub(crate) fn from_entries(entries: Vec<(Cow<'static, str>, String)>) -> Self {
        Self {
            entries,
            cached_raw: None,
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.as_ref() == key)
            .map(|(_, v)| v.as_str())
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn contains_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub(crate) fn insert(&mut self, key: impl Into<Cow<'static, str>>, value: String) {
        let key = key.into();
        if let Some((_, existing)) = self
            .entries
            .iter_mut()
            .find(|(k, _)| k.as_ref() == key.as_ref())
        {
            if *existing != value {
                if key.starts_with(DATADOG_PROPAGATION_TAG_PREFIX) {
                    self.cached_raw = None;
                }
                *existing = value;
            }
            return;
        }
        if key.starts_with(DATADOG_PROPAGATION_TAG_PREFIX) {
            self.cached_raw = None;
        }
        self.entries.push((key, value));
    }

    pub(crate) fn remove(&mut self, key: &str) -> Option<String> {
        let pos = self.entries.iter().position(|(k, _)| k.as_ref() == key)?;
        if key.starts_with(DATADOG_PROPAGATION_TAG_PREFIX) {
            self.cached_raw = None;
        }
        Some(self.entries.swap_remove(pos).1)
    }

    /// Retains only Datadog-internal (`_dd.*`) tags in place.
    ///
    /// Because every `_dd.p.*` propagation tag starts with `_dd.`, this preserves any cached
    /// raw `x-datadog-tags` header.
    pub(crate) fn retain_dd_internal(&mut self) {
        self.entries.retain(|(k, _)| k.starts_with("_dd."));
    }

    #[inline]
    pub(crate) fn set_cached_raw(&mut self, cached: CachedDatadogTags) {
        self.cached_raw = Some(cached);
    }

    #[inline]
    pub(crate) fn cached_datadog_tags(&self) -> Option<&CachedDatadogTags> {
        self.cached_raw.as_ref()
    }

    #[inline]
    pub(crate) fn iter_entries(&self) -> std::slice::Iter<'_, (Cow<'static, str>, String)> {
        self.entries.iter()
    }

    pub(crate) fn into_hash_map(self) -> HashMap<String, String> {
        let mut map = HashMap::with_capacity(self.entries.len());
        for (k, v) in self.entries {
            map.insert(k.into_owned(), v);
        }
        map
    }
}

/// Read-only view over propagation tags used during injection without cloning or mutating.
#[derive(Clone, Copy)]
pub(crate) enum TagSource<'a> {
    Empty,
    Map(&'a HashMap<String, String>),
    Propagation(&'a PropagationTags),
}

impl<'a> TagSource<'a> {
    #[inline]
    pub(crate) fn get(&self, key: &str) -> Option<&'a str> {
        match self {
            Self::Empty => None,
            Self::Map(map) => map.get(key).map(String::as_str),
            Self::Propagation(tags) => tags.get(key),
        }
    }

    #[inline]
    pub(crate) fn iter(&self) -> TagSourceIter<'a> {
        match self {
            Self::Empty => TagSourceIter::Empty,
            Self::Map(map) => TagSourceIter::Map(map.iter()),
            Self::Propagation(tags) => TagSourceIter::Propagation(tags.iter_entries()),
        }
    }

    #[inline]
    pub(crate) fn cached_datadog_tags(&self) -> Option<&'a CachedDatadogTags> {
        match self {
            Self::Propagation(tags) => tags.cached_datadog_tags(),
            Self::Empty | Self::Map(_) => None,
        }
    }
}

pub(crate) enum TagSourceIter<'a> {
    Empty,
    Map(std::collections::hash_map::Iter<'a, String, String>),
    Propagation(std::slice::Iter<'a, (Cow<'static, str>, String)>),
}

impl<'a> Iterator for TagSourceIter<'a> {
    type Item = (&'a str, &'a str);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Map(iter) => iter.next().map(|(k, v)| (k.as_str(), v.as_str())),
            Self::Propagation(iter) => iter.next().map(|(k, v)| (k.as_ref(), v.as_str())),
        }
    }
}

/// Ephemeral overrides passed between propagators during a single composite `inject()` call,
/// avoiding mutations to the underlying tags collection.
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct InjectOverrides {
    pub(crate) datadog_injected: bool,
    pub(crate) tid: Option<u64>,
    pub(crate) dm: Option<SamplingMechanism>,
}

/// Internal non-mutating view of span context data prepared for injection.
pub(crate) struct InternalInjectSpanContext<'a> {
    pub(crate) trace_id: u128,
    pub(crate) span_id: u64,
    pub(crate) sampling: Sampling,
    pub(crate) origin: Option<&'a str>,
    pub(crate) tags: TagSource<'a>,
    pub(crate) is_remote: bool,
    pub(crate) tracestate: Option<&'a InjectTraceState>,
    pub(crate) ot_member: Option<&'a str>,
}

impl<'a> InternalInjectSpanContext<'a> {
    pub(crate) fn from_public(context: &'a InjectSpanContext<'a>) -> Self {
        Self {
            trace_id: context.trace_id,
            span_id: context.span_id,
            sampling: context.sampling,
            origin: context.origin,
            tags: TagSource::Map(context.tags),
            is_remote: context.is_remote,
            tracestate: context.tracestate.as_ref(),
            ot_member: context.ot_member,
        }
    }
}

/// Internal extracted span context using compact [`PropagationTags`] storage.
#[derive(Clone, Default, Debug)]
pub(crate) struct ExtractedSpanContext {
    pub(crate) trace_id: u128,
    pub(crate) span_id: u64,
    pub(crate) sampling: Sampling,
    pub(crate) origin: Option<String>,
    pub(crate) tags: PropagationTags,
    pub(crate) links: Vec<SpanLink>,
    pub(crate) is_remote: bool,
    pub(crate) tracestate: Option<Tracestate>,
}

impl ExtractedSpanContext {
    pub(crate) fn into_span_context(self) -> SpanContext {
        SpanContext {
            trace_id: self.trace_id,
            span_id: self.span_id,
            sampling: self.sampling,
            origin: self.origin,
            tags: self.tags.into_hash_map(),
            links: self.links,
            is_remote: self.is_remote,
            tracestate: self.tracestate,
        }
    }
}

/// Sampling information extracted from or to be injected into trace context.
#[derive(Copy, Clone, Default, Debug, PartialEq)]
pub struct Sampling {
    /// The sampling priority indicating whether the trace should be kept or rejected.
    pub priority: Option<SamplingPriority>,
    /// The mechanism that made the sampling decision.
    pub mechanism: Option<SamplingMechanism>,
}

/// A link to another span, used to represent causal relationships between spans.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct SpanLink {
    /// Lower 64 bits of the linked trace ID.
    pub trace_id: u64,
    /// Upper 64 bits of the linked trace ID (for 128-bit trace IDs).
    pub trace_id_high: Option<u64>,
    /// The linked span ID.
    pub span_id: u64,
    /// Additional attributes associated with the link.
    pub attributes: Option<HashMap<String, String>>,
    /// W3C tracestate header value from the linked context.
    pub tracestate: Option<String>,
    /// Trace flags from the linked context.
    pub flags: Option<u32>,
}

impl SpanLink {
    /// Creates a span link for a restarted context scenario.
    pub(super) fn restart(context: &ExtractedSpanContext, style: TracePropagationStyle) -> Self {
        let attributes = Some(HashMap::from([
            (
                "reason".to_string(),
                "propagation_behavior_extract".to_string(),
            ),
            ("context_headers".to_string(), style.to_string()),
        ]));

        SpanLink::new(context, style, attributes)
    }
    /// Creates a span link for a terminated context scenario.
    pub(super) fn terminated_context(
        context: &ExtractedSpanContext,
        style: TracePropagationStyle,
    ) -> Self {
        let attributes = Some(HashMap::from([
            ("reason".to_string(), "terminated_context".to_string()),
            ("context_headers".to_string(), style.to_string()),
        ]));

        SpanLink::new(context, style, attributes)
    }

    /// Creates a new span link from a span context.
    pub(super) fn new(
        context: &ExtractedSpanContext,
        style: TracePropagationStyle,
        attributes: Option<HashMap<String, String>>,
    ) -> Self {
        let (trace_id_high, trace_id) = split_trace_id(context.trace_id);

        let tracestate: Option<String> = match style {
            TracePropagationStyle::TraceContext => {
                context.tags.get(TRACESTATE_KEY).map(str::to_owned)
            }
            _ => None,
        };

        let flags = context
            .sampling
            .priority
            .map(|priority| u32::from(priority.is_keep()));

        SpanLink {
            trace_id,
            trace_id_high,
            span_id: context.span_id,
            attributes,
            tracestate,
            flags,
        }
    }
}

/// Span context data prepared for injection into outgoing requests.
///
/// This is a borrowed view of span context optimized for the injection process,
/// avoiding unnecessary clones during propagation.
#[allow(dead_code)]
pub struct InjectSpanContext<'a> {
    /// The 128-bit trace identifier.
    pub trace_id: u128,
    /// The 64-bit span identifier.
    pub span_id: u64,
    /// Sampling information for this trace.
    pub sampling: Sampling,
    /// The origin of the trace (e.g., "synthetics", "rum").
    pub origin: Option<&'a str>,
    /// Propagation tags (mutable to allow adding error metadata).
    pub tags: &'a mut HashMap<String, String>,
    /// Whether this context was received from a remote service.
    pub is_remote: bool,
    /// W3C tracestate data to inject.
    pub tracestate: Option<InjectTraceState>,
    /// The OTel consistent-probability `ot` member to emit, if any.
    pub ot_member: Option<&'a str>,
}

#[cfg(test)]
/// A helper function because creating synthetic borrowed data is a bit harder
/// than owned data
pub(crate) fn span_context_to_inject(c: &mut SpanContext) -> InjectSpanContext<'_> {
    InjectSpanContext {
        trace_id: c.trace_id,
        span_id: c.span_id,
        sampling: c.sampling,
        origin: c.origin.as_deref(),
        tags: &mut c.tags,
        is_remote: c.is_remote,
        tracestate: c.tracestate.as_ref().map(|ts| {
            InjectTraceState::from_header(ts.additional_values.as_ref().map_or(
                String::new(),
                |v| {
                    v.iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(",")
                },
            ))
        }),
        ot_member: c.tracestate.as_ref().and_then(|ts| ts.ot_member.as_deref()),
    }
}

/// Context information for a span that can be propagated across service boundaries.
///
/// Contains trace identification, sampling decisions, and propagation metadata.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct SpanContext {
    /// The 128-bit trace identifier.
    pub trace_id: u128,
    /// The 64-bit span identifier.
    pub span_id: u64,
    /// Sampling information for this trace.
    pub sampling: Sampling,
    /// The origin of the trace (e.g., "synthetics", "rum").
    pub origin: Option<String>,
    /// Propagation tags (prefixed with `_dd.p.`).
    pub tags: HashMap<String, String>,
    /// Links to related spans.
    pub links: Vec<SpanLink>,
    /// Whether this context was received from a remote service.
    pub is_remote: bool,
    /// W3C tracestate information.
    pub tracestate: Option<Tracestate>,
}

pub(crate) fn split_trace_id(trace_id: u128) -> (Option<u64>, u64) {
    let trace_id_lower_order_bits = trace_id as u64;

    let higher = (trace_id >> 64) as u64;
    let trace_id_higher_order_bits = if higher > 0 { Some(higher) } else { None };

    (trace_id_higher_order_bits, trace_id_lower_order_bits)
}

pub(crate) fn combine_trace_id(trace_id: u64, higher_bits_hex: Option<&str>) -> u128 {
    if let Some(combined_trace_id) = higher_bits_hex
        .and_then(|higher| u64::from_str_radix(higher, 16).ok())
        .map(|higher| {
            let higher = higher as u128;
            (higher << 64) + (trace_id as u128)
        })
    {
        combined_trace_id
    } else {
        trace_id as u128
    }
}

#[cfg(test)]
mod test {
    use std::str::FromStr;

    use crate::core::sampling::{mechanism, priority};

    use crate::propagation::context::{
        combine_trace_id, format_u64_hex_16, split_trace_id, CachedDatadogTags, SamplingPriority,
    };

    use super::Tracestate;

    #[test]
    fn test_combine() {
        let trace_id = u128::MAX;

        let (higher, lower) = split_trace_id(trace_id);

        let higher_hex = format!("{:016x}", higher.unwrap());

        let combined = combine_trace_id(lower, Some(higher_hex.as_str()));

        assert_eq!(trace_id, combined)
    }

    #[test]
    fn test_valid_tracestate_no_key() {
        let tracestate = Tracestate::from_str("foo=1,=2,=4").expect("parsed tracesate");

        assert_eq!(
            tracestate.additional_values,
            Some(vec![
                ("foo".to_string(), "1".to_string()),
                ("".to_string(), "2".to_string()),
                ("".to_string(), "4".to_string())
            ])
        )
    }

    #[test]
    fn test_invalid_tracestate_no_value() {
        assert!(Tracestate::from_str("foo=1,2").is_err());
    }

    #[test]
    fn test_invalid_tracestate_empty_kvp() {
        assert!(Tracestate::from_str("foo=1,,,").is_err());
    }

    #[test]
    fn test_invalid_tracestate_multiple_eq_value() {
        assert!(Tracestate::from_str("foo=1,bar=2=2").is_err());
    }

    #[test]
    fn test_valid_tracestate_non_ascii_char_in_value() {
        assert!(Tracestate::from_str("foo=öï,bar=2").is_ok())
    }

    #[test]
    fn test_invalid_tracestate_non_ascii_char_in_key() {
        assert!(Tracestate::from_str("föö=oi,bar=2").is_err())
    }

    #[test]
    fn test_invalid_tracestate_non_ascii_char_with_tabs() {
        assert!(Tracestate::from_str("foo=\t öï  \t\t ").is_ok())
    }

    #[test]
    fn test_valid_tracestate_ascii_char_with_tabs() {
        let tracestate = Tracestate::from_str("foo=\t valid  \t\t ").expect("parsed tracestate");

        assert_eq!(
            tracestate.additional_values,
            Some(vec![("foo".to_string(), "\t valid  \t\t ".to_string()),])
        )
    }

    #[test]
    fn test_valid_tracestate_dd_ascii_char_with_tabs() {
        let tracestate = Tracestate::from_str("dd=\t  o:valid  \t\t ").expect("parsed tracestate");

        assert_eq!(tracestate.origin, Some("valid".to_string()))
    }

    #[test]
    fn test_valid_tracestate_dd_non_ascii_char_with_tabs() {
        assert!(Tracestate::from_str("dd=o:välïd  \t\t ").is_ok())
    }

    #[test]
    fn test_malformed_tracestate_dd_ascii_char_with_tabs() {
        let tracestate =
            Tracestate::from_str("dd=\t  o:valid;;s:1; \t").expect("parsed tracestate");

        assert_eq!(tracestate.origin, Some("valid".to_string()))
    }

    #[test]
    fn test_sampling_priority() {
        assert_eq!(
            SamplingPriority::from_str("-5").unwrap(),
            SamplingPriority::from_i8(-5)
        );

        assert_eq!(
            SamplingPriority::from_str("-1").unwrap(),
            priority::USER_REJECT
        );

        assert_eq!(
            SamplingPriority::from_str("1").unwrap(),
            priority::AUTO_KEEP
        );

        assert!(SamplingPriority::from_str("-12345678901234567890").is_err());

        assert!(!SamplingPriority::from_i8(-42).is_keep());

        assert!(SamplingPriority::from_i8(42).is_keep());

        let prio = SamplingPriority::from_i8(42).into_i8();
        assert_eq!(prio, 42);

        let prio = priority::USER_KEEP.into_i8();
        assert_eq!(prio, 2);
    }

    #[test]
    fn test_format_u64_hex_16() {
        for value in [
            0u64,
            1,
            0x0000_0000_0000_4321,
            0x1234_5678_90ab_cdef,
            u64::MAX,
        ] {
            let bytes = format_u64_hex_16(value);
            assert_eq!(
                std::str::from_utf8(&bytes).unwrap(),
                format!("{value:016x}")
            );
        }
    }

    #[test]
    fn test_cached_datadog_tags_matches() {
        let cached = CachedDatadogTags {
            raw: "_dd.p.tid=0000000000004321,_dd.p.dm=-0".to_string(),
            tid: Some(0x4321),
            dm: Some(mechanism::DEFAULT),
        };
        assert!(cached.matches(Some(0x4321), Some(mechanism::DEFAULT)));
        assert!(cached.matches(Some(0x4321), None));
        assert!(!cached.matches(Some(0x4321), Some(mechanism::MANUAL)));
        assert!(!cached.matches(None, Some(mechanism::DEFAULT)));
        assert!(!cached.matches(Some(0x9999), Some(mechanism::DEFAULT)));
    }
}
