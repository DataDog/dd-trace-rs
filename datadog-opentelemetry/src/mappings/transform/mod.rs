// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! # Transform
//!
//! This code has been ported from the otlp receiver in the datadog agent.
//!
//! # Source
//!
//! This should be a 1:1 port of this commit
//! <https://github.com/DataDog/datadog-agent/blob/97e6db0d4130c8545ede77111a2590eb034c2f11/pkg/trace/transform/transform.go>
//!
//! It performs a mapping between otel span data and datadog spans. The conversion is done using the
//! default configuration of the datadog agent, thus compared to the original code, we have removed
//! the following features:
//! * V1 conversion. The otlp receiver has a v1 and v2 conversion. We only support v2 because we
//!   don't need backward compatibility.
//! * The `ignore_missing_datadog_fields=true` option. This is false by default in the agent anyway
//!
//! # Datastructures
//!
//! The original otlp receiver does OTLP -> agent span struct conversion.
//! Compared to it, we do Otel Span Data -> trace exporter span struct conversion.
//!
//! Code in otel_util.rs is generic over the otel span model, but the code manipulating
//! the datadog span struct is not.
//!
//! # Attribute extraction
//!
//! Compared to the original code, we read attributes from span a bit differently.
//! The go code loops through all attributes everytime it is looking for a specific one.
//! The code in attribute_keys.rs loops only once and then stores the offsets at which the
//! attributes are stored, for the set of keys we are interested in.
//!
//! # Allocations
//!
//! The converted spans have a scoped lifetime (they live until the trace chunk has been
//! sent), so all strings produced by the conversion are allocated in a [`Bump`] arena
//! passed down by the exporter. Formatted strings are stored in [`SpanStr`] as borrowed
//! `&'a str`s pointing into the arena, avoiding per-span `String` allocations through
//! the global allocator. Strings that already live long enough (span data, resource
//! attributes, config) are borrowed directly.

pub mod attribute_keys;
pub mod otel_util;
pub mod semconv_shim;

#[cfg(feature = "test-utils")]
pub mod transform_tests;

use attribute_keys::*;
use otel_util::*;

use std::borrow::{Borrow, Cow};
use std::collections::HashMap;
use std::fmt::Write;

use bumpalo::Bump;
use libdd_trace_utils::span::SpanText;
use opentelemetry::{
    trace::{Link, SpanKind},
    Key, KeyValue, Value,
};
use opentelemetry_sdk::Resource;
pub use opentelemetry_semantic_conventions as semconv;

use crate::core::constants::SAMPLING_RATE_EVENT_EXTRACTION_KEY;

use super::sdk_span::SdkSpan;

/// String type used in Datadog spans produced by the OTel→Datadog conversion.
/// Borrows from the source OpenTelemetry span whenever possible, and owns
/// an allocation otherwise.
pub type SpanStr<'a> = CowStr<'a>;
/// A Datadog span produced by converting an OpenTelemetry span, see
/// [`crate::mappings::otel_span_to_dd_span`].
pub type DdSpan<'a> = libdd_trace_utils::span::v04::Span<CowStr<'a>>;
type DdSpanEvent<'a> = libdd_trace_utils::span::v04::SpanEvent<CowStr<'a>>;
/// Bit 31 of a span link's `flags` tells the backend the W3C trace flags are set.
/// OpenTelemetry links always carry trace flags, so it is always set.
const SPAN_LINK_FLAGS_SET: u32 = 1 << 31;

type DdSpanLink<'a> = libdd_trace_utils::span::v04::SpanLink<CowStr<'a>>;
type DdAnyValue<'a> = libdd_trace_utils::span::v04::AttributeAnyValue<CowStr<'a>>;
type DdAttributeAnyValue<'a> = libdd_trace_utils::span::v04::AttributeAnyValue<CowStr<'a>>;
type DdAttributeArrayValue<'a> = libdd_trace_utils::span::v04::AttributeArrayValue<CowStr<'a>>;
type DdScalarValue<'a> = libdd_trace_utils::span::v04::AttributeArrayValue<CowStr<'a>>;

fn set_meta_otlp<'a>(k: SpanStr<'a>, v: SpanStr<'a>, dd_span: &mut DdSpan<'a>) {
    match k.borrow() {
        "operation.name" => dd_span.name = v,
        "service.name" => dd_span.service = v,
        "resource.name" => dd_span.resource = v,
        "span.type" => dd_span.r#type = v,
        "analytics.event" => {
            let parsed = if v.as_str().eq_ignore_ascii_case("true") {
                true
            } else if v.as_str().eq_ignore_ascii_case("false") {
                false
            } else {
                return;
            };
            dd_span.metrics.insert(
                SpanStr::from_static_str(SAMPLING_RATE_EVENT_EXTRACTION_KEY),
                if parsed { 1.0 } else { 0.0 },
            );
        }
        _ => {
            dd_span.meta.insert(k, v);
        }
    }
}

fn set_meta_otlp_with_semconv_mappings<'a>(
    k: &'a str,
    value: &'a opentelemetry::Value,
    dd_span: &mut DdSpan<'a>,
    alloc: &'a Bump,
    otel_semantics: bool,
) {
    let mapped_key = get_dd_key_for_otlp_attribute_in(k, alloc, otel_semantics);
    if mapped_key.is_empty() {
        return;
    }
    let mapped_key = SpanStr::from_cow(mapped_key);
    if is_meta_key(mapped_key.as_str())
        && !dd_span
            .meta
            .get(&mapped_key)
            .map(|v| v.as_str().is_empty())
            .unwrap_or(true)
    {
        return;
    }
    set_meta_otlp(
        mapped_key,
        SpanStr::from_str(otel_value_string_repr(value, alloc)),
        dd_span,
    );
}

fn set_metric_otlp<'a>(s: &mut DdSpan<'a>, k: SpanStr<'a>, v: f64) {
    match k.as_str() {
        "sampling.priority" => {
            s.metrics
                .insert(SpanStr::from_static_str("_sampling_priority_v1"), v);
        }
        _ => {
            s.metrics.insert(k, v);
        }
    }
}

fn set_metric_otlp_with_semconv_mappings<'a>(
    k: &'a str,
    value: f64,
    dd_span: &mut DdSpan<'a>,
    alloc: &'a Bump,
    otel_semantics: bool,
) {
    let mapped_key = get_dd_key_for_otlp_attribute_in(k, alloc, otel_semantics);
    let mapped_key = SpanStr::from_cow(mapped_key);

    if !mapped_key.as_str().is_empty() {
        if is_meta_key(mapped_key.as_str()) && dd_span.metrics.contains_key(&mapped_key) {
            return;
        }
        set_metric_otlp(dd_span, mapped_key, value);
    }
}

/// Flattens an array attribute to `key.0`, `key.1`, …: numbers go to metrics, and strings
/// and booleans go to meta.
fn set_array_otlp_with_semconv_mappings<'a>(
    k: &'a str,
    value: &'a opentelemetry::Value,
    array: &'a opentelemetry::Array,
    dd_span: &mut DdSpan<'a>,
    alloc: &'a Bump,
    otel_semantics: bool,
) {
    let mapped_key = get_dd_key_for_otlp_attribute_in(k, alloc, otel_semantics);
    if mapped_key.is_empty() {
        return;
    }
    let indexed_key = |i: usize| SpanStr::from_str(fmt_in(alloc, format_args!("{mapped_key}.{i}")));
    match array {
        opentelemetry::Array::Bool(v) => {
            for (i, b) in v.iter().enumerate() {
                let b = if *b { "true" } else { "false" };
                dd_span
                    .meta
                    .insert(indexed_key(i), SpanStr::from_static_str(b));
            }
        }
        opentelemetry::Array::I64(v) => {
            for (i, n) in v.iter().enumerate() {
                dd_span.metrics.insert(indexed_key(i), *n as f64);
            }
        }
        opentelemetry::Array::F64(v) => {
            for (i, f) in v.iter().enumerate() {
                dd_span.metrics.insert(indexed_key(i), *f);
            }
        }
        opentelemetry::Array::String(v) => {
            for (i, s) in v.iter().enumerate() {
                dd_span
                    .meta
                    .insert(indexed_key(i), SpanStr::from_str(s.as_str()));
            }
        }
        // Array is #[non_exhaustive]
        _ => set_meta_otlp_with_semconv_mappings(k, value, dd_span, alloc, otel_semantics),
    }
}

/// https://github.com/DataDog/datadog-agent/blob/main/pkg/trace/transform/transform.go#L69
fn otel_span_to_dd_span_minimal<'a>(
    dd_span: &mut DdSpan<'a>,
    span: &SpanExtractArgs<'a, '_>,
    is_top_level: bool,
) {
    let (trace_id_lower_half, trace_id_upper_half) =
        otel_trace_id_to_dd_id(span.span.span_context.trace_id());
    let span_id = otel_span_id_to_dd_id(span.span.span_context.span_id());
    let parent_id = otel_span_id_to_dd_id(span.span.parent_span_id);
    let start = time_as_unix_nanos(span.span.start_time);
    let end = time_as_unix_nanos(span.span.end_time);
    // duration should not be negative
    let duration = end.checked_sub(start).unwrap_or(0).max(0);

    // Fully initialize the span in place, reusing the span's collections instead of
    // allocating new ones. A span freshly taken from the pool has already been reset
    // (collections cleared with their capacity kept), but don't rely on it here.
    //
    // Note: the original agent code pre-reserved `attr_len + res_len` entries for meta
    // and 6 for metrics; `VecMap` has no `reserve`, and pooled spans already carry a
    // warm capacity, so inserts just grow the existing buffers amortized.
    // The sampler resolves service, name and resource with the same functions
    dd_span.service = SpanStr::from_str(get_otel_service(span));
    dd_span.name = SpanStr::from_str(get_otel_operation_name_v2(span));
    dd_span.resource = SpanStr::from_str(get_otel_resource_v2(span));
    dd_span.r#type = SpanStr::from_str(span.get_attr_str(DATADOG_TYPE));
    // Keep the full 128-bit ID: the OTLP mapper reads the high bits from here, while the
    // v0.4 encoder only writes the low 64 bits.
    dd_span.trace_id = (u128::from(trace_id_upper_half) << 64) | u128::from(trace_id_lower_half);
    dd_span.span_id = span_id;
    dd_span.parent_id = parent_id;
    dd_span.start = start;
    dd_span.duration = duration;
    dd_span.error = 0;
    dd_span.meta.clear();
    dd_span.metrics.clear();
    dd_span.meta_struct.clear();
    dd_span.span_links.clear();
    dd_span.span_events.clear();
    if let Some(error) = span.get_attr_num(DATADOG_ERROR) {
        dd_span.error = error;
    } else if matches!(span.span.status, opentelemetry::trace::Status::Error { .. }) {
        dd_span.error = 1;
    }

    if let Some(span_kind) = span.get_attr_str_opt(DATADOG_SPAN_KIND) {
        dd_span.meta.insert(
            SpanStr::from_static_str("span.kind"),
            SpanStr::from_str(span_kind),
        );
    } else {
        let span_kind_str: &'static str = match span.span_kind() {
            SpanKind::Client => "client",
            SpanKind::Server => "server",
            SpanKind::Producer => "producer",
            SpanKind::Consumer => "consumer",
            SpanKind::Internal => "internal",
        };
        dd_span.meta.insert(
            SpanStr::from_static_str("span.kind"),
            SpanStr::from_static_str(span_kind_str),
        );
    }

    if dd_span.r#type.as_str().is_empty() {
        dd_span.r#type = SpanStr::from_str(get_otel_span_type(span));
    }
    if let Some(status_code) = get_dd_http_status_code(span) {
        dd_span.meta.insert(
            SpanStr::from_static_str("http.status_code"),
            SpanStr::from_str(status_code),
        );
    }

    if is_top_level {
        dd_span
            .metrics
            .insert(SpanStr::from_static_str("_top_level"), 1.0);
    }
    if span.get_attr_num(DD_MEASURED) == Some(1)
        || matches!(span.span_kind(), SpanKind::Client | SpanKind::Producer)
    {
        dd_span
            .metrics
            .insert(SpanStr::from_static_str("_dd.measured"), 1.0);
    }
    // TODO(paullgdc):
    // The go code does the following thing, because the affect stats computation
    // * sets peer tags
    //
    // In our case, this is hard because tags need to be fetched from the agent /info endpoint
}

fn otel_span_id_to_dd_id(span_id: opentelemetry::SpanId) -> u64 {
    u64::from_be_bytes(span_id.to_bytes())
}

// Returns (low, high)
fn otel_trace_id_to_dd_id(trace_id: opentelemetry::TraceId) -> (u64, u64) {
    let trace_id: [u8; 16] = trace_id.to_bytes();
    // Unwrap ok, we take the lower 8 bytes and upper 8 bytes of a 16 byte array
    let lower_half = u64::from_be_bytes(trace_id[8..16].try_into().unwrap());
    let upper_half = u64::from_be_bytes(trace_id[0..8].try_into().unwrap());
    (lower_half, upper_half)
}

fn time_as_unix_nanos(time: std::time::SystemTime) -> i64 {
    time.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// https://github.com/DataDog/datadog-agent/blob/main/pkg/trace/transform/transform.go#L495
fn status_to_error<'a>(
    status: &'a opentelemetry::trace::Status,
    dd_span: &mut DdSpan<'a>,
    alloc: &'a Bump,
) -> i32 {
    if !matches!(status, opentelemetry::trace::Status::Error { .. }) {
        return 0;
    }
    for e in &dd_span.span_events {
        if !e.name.as_str().eq_ignore_ascii_case("exception") {
            continue;
        }
        for (otel_key, dd_key) in [
            (semconv::attribute::EXCEPTION_MESSAGE, "error.message"),
            (semconv::attribute::EXCEPTION_TYPE, "error.type"),
            (semconv::attribute::EXCEPTION_STACKTRACE, "error.stack"),
        ] {
            if let Some(attr) = e.attributes.get(&SpanStr::from_static_str(otel_key)) {
                dd_span.meta.insert(
                    SpanStr::from_static_str(dd_key),
                    dd_value_to_string(attr, alloc),
                );
            }
        }
    }
    let error_msg_key = SpanStr::from_static_str("error.message");
    if !dd_span.meta.contains_key(&error_msg_key) {
        match status {
            opentelemetry::trace::Status::Error { description, .. } if !description.is_empty() => {
                // The description lives in the otel span, borrow it directly
                dd_span
                    .meta
                    .insert(error_msg_key, SpanStr::from_str(description.as_ref()));
            }
            _ => {
                for key in ["http.response.status_code", "http.status_code"] {
                    let Some(code) = dd_span.meta.get(&SpanStr::from_static_str(key)) else {
                        continue;
                    };
                    if let Some(http_text) = dd_span
                        .meta
                        .get(&SpanStr::from_static_str("http.status_text"))
                    {
                        let value = SpanStr::from_str(fmt_in(
                            alloc,
                            format_args!("{} {}", code.as_str(), http_text.as_str()),
                        ));
                        dd_span.meta.insert(error_msg_key, value);
                    } else {
                        let code = code.clone();
                        dd_span.meta.insert(error_msg_key, code);
                    }
                    break;
                }
            }
        }
    }

    1
}

/// Replaces an unknown `http.request.method` by `_OTHER`, keeping it in
/// `http.request.method_original`.
fn normalize_http_method(dd_span: &mut DdSpan) {
    let key = SpanStr::from_static_str("http.request.method");
    let Some(method) = dd_span.meta.get(&key) else {
        return;
    };
    if is_known_http_method(method.as_str()) || method.as_str() == "_OTHER" {
        return;
    }
    let original = method.clone();
    dd_span.meta.insert(key, SpanStr::from_static_str("_OTHER"));
    dd_span.meta.insert(
        SpanStr::from_static_str("http.request.method_original"),
        original,
    );
}

/// https://github.com/DataDog/datadog-agent/blob/a4dea246effb49f2781b451a5b60aa2524fbef75/pkg/trace/transform/transform.go#L328
fn tag_span_if_contains_exception(dd_span: &mut DdSpan) {
    if dd_span
        .span_events
        .iter()
        .any(|e| e.name.as_str().eq_ignore_ascii_case("exception"))
    {
        dd_span.meta.insert(
            SpanStr::from_static_str("_dd.span_events.has_exception"),
            SpanStr::from_static_str("true"),
        );
    }
}

fn otel_value_to_dd_scalar<'a>(value: &'a Value, alloc: &'a Bump) -> DdAttributeAnyValue<'a> {
    fn map_vec<'a, T: 'a>(
        v: impl IntoIterator<Item = T>,
        constructor: fn(T) -> DdScalarValue<'a>,
    ) -> DdAnyValue<'a> {
        DdAnyValue::Array(v.into_iter().map(constructor).collect::<Vec<_>>())
    }
    match value {
        opentelemetry::Value::I64(i) => DdAnyValue::SingleValue(DdScalarValue::Integer(*i)),
        opentelemetry::Value::F64(f) => DdAnyValue::SingleValue(DdScalarValue::Double(*f)),
        opentelemetry::Value::Bool(b) => DdAnyValue::SingleValue(DdScalarValue::Boolean(*b)),
        opentelemetry::Value::Array(opentelemetry::Array::Bool(v)) => {
            map_vec(v.iter().copied(), DdScalarValue::Boolean)
        }
        opentelemetry::Value::Array(opentelemetry::Array::I64(v)) => {
            map_vec(v.iter().copied(), DdScalarValue::Integer)
        }
        opentelemetry::Value::Array(opentelemetry::Array::F64(v)) => {
            map_vec(v.iter().copied(), DdScalarValue::Double)
        }
        opentelemetry::Value::Array(opentelemetry::Array::String(v)) => map_vec(
            v.iter().map(|s| SpanStr::from_str(s.as_str())),
            DdScalarValue::String,
        ),
        _ => DdAnyValue::SingleValue(DdScalarValue::String(SpanStr::from_str(
            otel_value_string_repr(value, alloc),
        ))),
    }
}

/// Span link attributes are string-only, so arrays are flattened to `key.0`, `key.1`, …
fn insert_link_attribute<'a>(
    attributes: &mut HashMap<SpanStr<'a>, SpanStr<'a>>,
    key: &'a str,
    value: &'a Value,
    alloc: &'a Bump,
) {
    let Value::Array(array) = value else {
        attributes.insert(
            SpanStr::from_str(key),
            SpanStr::from_str(otel_value_string_repr(value, alloc)),
        );
        return;
    };
    let mut insert = |i: usize, v: &'a str| {
        attributes.insert(
            SpanStr::from_str(fmt_in(alloc, format_args!("{key}.{i}"))),
            SpanStr::from_str(v),
        );
    };
    match array {
        opentelemetry::Array::Bool(v) => {
            for (i, b) in v.iter().enumerate() {
                insert(i, if *b { "true" } else { "false" });
            }
        }
        opentelemetry::Array::I64(v) => {
            for (i, n) in v.iter().enumerate() {
                insert(i, fmt_in(alloc, format_args!("{n}")));
            }
        }
        opentelemetry::Array::F64(v) => {
            for (i, f) in v.iter().enumerate() {
                insert(i, fmt_in(alloc, format_args!("{f}")));
            }
        }
        opentelemetry::Array::String(v) => {
            for (i, s) in v.iter().enumerate() {
                insert(i, s.as_str());
            }
        }
        // Array is #[non_exhaustive]
        _ => {
            attributes.insert(
                SpanStr::from_str(key),
                SpanStr::from_str(otel_value_string_repr(value, alloc)),
            );
        }
    }
}

fn dd_value_to_string<'a>(value: &DdAttributeAnyValue<'a>, alloc: &'a Bump) -> SpanStr<'a> {
    fn write_scalar(value: &DdAttributeArrayValue, w: &mut bumpalo::collections::String<'_>) {
        let _ = match value {
            DdAttributeArrayValue::String(s) => write!(w, "{}", s.as_str()),
            DdAttributeArrayValue::Integer(i) => write!(w, "{i}"),
            DdAttributeArrayValue::Double(d) => write!(w, "{d}"),
            DdAttributeArrayValue::Boolean(b) => write!(w, "{b}"),
        };
    }
    fn write_vec(value: &[DdAttributeArrayValue], w: &mut bumpalo::collections::String<'_>) {
        w.push('[');
        for (i, v) in value.iter().enumerate() {
            if i != 0 {
                w.push(',');
            }
            write_scalar(v, w);
        }
        w.push(']');
    }
    match value {
        DdAttributeAnyValue::SingleValue(DdAttributeArrayValue::String(s)) => {
            // Cheap Cow clone: free when the string is borrowed, which is the case
            // for all strings produced by the conversion (span data or arena)
            s.clone()
        }
        DdAttributeAnyValue::SingleValue(attribute_array_value) => {
            let mut w = bumpalo::collections::String::new_in(alloc);
            write_scalar(attribute_array_value, &mut w);
            SpanStr::from_str(w.into_bump_str())
        }
        DdAttributeAnyValue::Array(attribute_array_values) => {
            let mut w = bumpalo::collections::String::new_in(alloc);
            write_vec(attribute_array_values, &mut w);
            SpanStr::from_str(w.into_bump_str())
        }
    }
}

/// https://github.com/DataDog/datadog-agent/blob/main/pkg/trace/transform/transform.go#L217
///
/// Without `datadog.env` and `datadog.http_status_code`, which `get_dd_env` and
/// `get_dd_http_status_code` resolve.
const DD_SEMANTICS_KEY_TO_META_KEY: &[(AttributeKey, &str)] = &[
    (DATADOG_VERSION, "version"),
    (DATADOG_ERROR_MSG, "error.message"),
    (DATADOG_ERROR_TYPE, "error.type"),
    (DATADOG_ERROR_STACK, "error.stack"),
];

/// Checks that the key is in the list of dd keys mapped from meta keys
fn is_meta_key(key: &str) -> bool {
    matches!(
        key,
        "env" | "version" | "http.status_code" | "error.message" | "error.type" | "error.stack"
    )
}

struct SpanExtractArgs<'a, 'b> {
    span: &'b SdkSpan<'a>,
    resource: &'a Resource,
    alloc: &'a Bump,
    span_attrs: AttributeIndices,
    otel_semantics: bool,
}

impl<'a, 'b> SpanExtractArgs<'a, 'b> {
    pub fn new(
        span: &'b SdkSpan<'a>,
        resource: &'a Resource,
        alloc: &'a Bump,
        otel_semantics: bool,
    ) -> Self {
        let span_attrs = AttributeIndices::from_attribute_slice(span.attributes);
        Self {
            span,
            span_attrs,
            resource,
            alloc,
            otel_semantics,
        }
    }
}

impl<'a> OtelSpan<'a> for SpanExtractArgs<'a, '_> {
    fn alloc(&self) -> &'a Bump {
        self.alloc
    }

    fn name(&self) -> &'a str {
        self.span.name
    }

    fn span_kind(&self) -> SpanKind {
        self.span.span_kind.clone()
    }

    fn has_attr(&self, attr_key: AttributeKey) -> bool {
        self.span_attrs.get(attr_key).is_some()
    }

    fn get_attr_str_opt(&self, attr_key: AttributeKey) -> Option<&'a str> {
        let idx = self.span_attrs.get(attr_key)?;
        let v = &self.span.attributes.get(idx)?.value;
        Some(otel_value_string_repr(v, self.alloc))
    }

    fn get_attr_num<T: TryFrom<i64>>(&self, attr_key: AttributeKey) -> Option<T> {
        let idx = self.span_attrs.get(attr_key)?;
        let kv = self.span.attributes.get(idx)?;
        let i = match kv.value {
            opentelemetry::Value::I64(i) => i,
            opentelemetry::Value::F64(i) if i == i.floor() && i < i64::MAX as f64 => i as i64,
            _ => return None,
        };
        T::try_from(i).ok()
    }

    fn get_res_attribute_opt(&self, attr_key: AttributeKey) -> Option<&'a Value> {
        self.resource.get_ref(&Key::from_static_str(attr_key.key()))
    }

    fn span_attributes(&self) -> &'a [KeyValue] {
        self.span.attributes
    }

    fn otel_resource(&self) -> &'a Resource {
        self.resource
    }

    fn otel_semantics(&self) -> bool {
        self.otel_semantics
    }
}

/// Formats an [`opentelemetry::Value`] as its string representation, formatting into
/// `alloc` when the repr doesn't already exist in the value.
pub fn otel_value_string_repr<'a>(v: &'a Value, alloc: &'a Bump) -> &'a str {
    match v {
        Value::Bool(true) => "true",
        Value::Bool(false) => "false",
        Value::I64(0) => "0",
        Value::I64(1) => "1",
        Value::I64(i) => fmt_in(alloc, format_args!("{i}")),
        Value::F64(0.0) => "0",
        Value::F64(1.0) => "1",
        Value::F64(i) => fmt_in(alloc, format_args!("{i}")),
        Value::String(string_value) => string_value.as_str(),
        Value::Array(a) => fmt_in(alloc, format_args!("{a}")),
        // Value is #[non_exhaustive]
        _ => fmt_in(alloc, format_args!("{v}")),
    }
}

#[derive(Clone, Default, PartialEq, Eq, Hash, serde::Serialize, Debug)]
pub struct CowStr<'a>(Cow<'a, str>);

impl<'a> CowStr<'a> {
    fn from_cow(c: Cow<'a, str>) -> Self {
        Self(c)
    }

    pub fn from_string(s: String) -> Self {
        Self(Cow::Owned(s))
    }

    pub fn from_str(s: &'a str) -> Self {
        Self(Cow::Borrowed(s))
    }

    /// Copies `s` into the arena `alloc`, producing a string that lives as long as
    /// the arena. Used for short-lived owned strings (e.g. the tracestate `header()`
    /// `String`) that must outlive the span conversion.
    pub fn from_bump(alloc: &'a Bump, s: &str) -> Self {
        Self(Cow::Borrowed(alloc.alloc_str(s)))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }
}

impl From<String> for CowStr<'_> {
    fn from(s: String) -> Self {
        Self::from_string(s)
    }
}

impl std::borrow::Borrow<str> for CowStr<'_> {
    fn borrow(&self) -> &str {
        self.0.as_ref()
    }
}

impl SpanText for CowStr<'_> {
    fn from_static_str(value: &'static str) -> Self {
        CowStr(Cow::Borrowed(value))
    }

    fn from_owned(value: String) -> Self {
        CowStr(Cow::Owned(value))
    }
}

impl libdd_trace_model::TraceText for CowStr<'_> {
    fn from_static(s: &'static str) -> Self {
        CowStr(Cow::Borrowed(s))
    }
}

impl<'a> libdd_trace_model::ValueTypes for CowStr<'a> {
    type Text = CowStr<'a>;

    type Bytes = libdd_tinybytes::Bytes;

    type Array = Vec<libdd_trace_model::AttributeValue<Self>>;

    type Map =
        libdd_trace_utils::span::v04::VecMap<CowStr<'a>, libdd_trace_model::AttributeValue<Self>>;
}

impl<'a> libdd_trace_utils::span::TraceData for CowStr<'a> {}

/// Converts an OpenTelemetry span to a Datadog span.
/// https://github.com/DataDog/datadog-agent/blob/d91c1b47da4f5f24559f49be284e547cc847d5e2/pkg/trace/transform/transform.go#L236
///
/// Here are the main differences with the original code:
/// * No tag normalization
///
/// And we don't implement the following feature flags, and instead use the default paths:
/// * `enable_otlp_compute_top_level_by_span_kind` => default to true
/// * `IgnoreMissingDatadogFields` => default to false
/// * `disable_operation_and_resource_name_logic_v2` => default to false
///
/// `alloc` is the arena backing every string formatted during the conversion; it must
/// outlive the strings stored in `dd_span`.
///
/// With `otel_semantics`, the OpenTelemetry HTTP attribute keys (`http.request.method`,
/// `http.response.status_code`, `server.address`, ...) are kept instead of being renamed to their
/// Datadog equivalents.
pub fn otel_span_to_dd_span<'a>(
    dd_span: &mut DdSpan<'a>,
    otel_span: &SdkSpan<'a>,
    otel_resource: &'a Resource,
    alloc: &'a Bump,
    otel_semantics: bool,
) {
    // There is a performance optimization possible here:
    // The otlp receiver splits span conversion into two steps
    // 1. The minimal fields used by Stats computation
    // 2. The rest of the fields
    //
    // If we use CSS we could probably do only 1. if we know the span is going to be dropped before
    // being sent...

    let span_extracted = SpanExtractArgs::new(otel_span, otel_resource, alloc, otel_semantics);

    // Top level spans are computed later
    let is_top_level = false;
    otel_span_to_dd_span_minimal(dd_span, &span_extracted, is_top_level);

    for (dd_semantics_key, meta_key) in DD_SEMANTICS_KEY_TO_META_KEY {
        let value = span_extracted.get_attr_str(*dd_semantics_key);
        if !value.is_empty() {
            dd_span
                .meta
                .insert(SpanStr::from_static_str(meta_key), SpanStr::from_str(value));
        }
    }

    if let Some(env) = get_dd_env(&span_extracted) {
        dd_span
            .meta
            .insert(SpanStr::from_static_str("env"), SpanStr::from_str(env));
    }

    for (key, value) in otel_resource.iter() {
        set_meta_otlp_with_semconv_mappings(key.as_str(), value, dd_span, alloc, otel_semantics);
    }

    for opentelemetry::KeyValue { key, value, .. } in otel_span.instrumentation_scope.attributes() {
        let key = SpanStr::from_str(key.as_str());
        let value = SpanStr::from_str(otel_value_string_repr(value, alloc));
        dd_span.meta.insert(key, value);
    }
    dd_span.meta.insert(
        SpanStr::from_static_str("otel.trace_id"),
        SpanStr::from_str(fmt_in(
            alloc,
            format_args!(
                "{:032x}",
                u128::from_be_bytes(otel_span.span_context.trace_id().to_bytes())
            ),
        )),
    );

    let version_key = SpanStr::from_static_str("version");
    if !dd_span.meta.contains_key(&version_key) {
        let version = otel_resource
            .get_ref(&Key::from_static_str(SERVICE_VERSION.key()))
            .map(|v| otel_value_string_repr(v, alloc))
            .unwrap_or_default();
        if !version.is_empty() {
            dd_span.meta.insert(version_key, SpanStr::from_str(version));
        }
    }

    for KeyValue { key, value, .. } in otel_span.attributes {
        let key = key.as_str();
        if key.starts_with("datadog.") {
            continue;
        }
        match value {
            opentelemetry::Value::I64(v) => {
                set_metric_otlp_with_semconv_mappings(
                    key,
                    *v as f64,
                    dd_span,
                    alloc,
                    otel_semantics,
                );
            }
            opentelemetry::Value::F64(v) => {
                set_metric_otlp_with_semconv_mappings(key, *v, dd_span, alloc, otel_semantics);
            }
            opentelemetry::Value::Array(array) => {
                set_array_otlp_with_semconv_mappings(
                    key,
                    value,
                    array,
                    dd_span,
                    alloc,
                    otel_semantics,
                );
            }
            _ => {
                set_meta_otlp_with_semconv_mappings(key, value, dd_span, alloc, otel_semantics);
            }
        }
    }

    if otel_semantics {
        normalize_http_method(dd_span);
    }

    // `otel_span_to_dd_span_minimal` cleared the collections above; extend reuses the
    // pooled buffers instead of replacing them with fresh allocations.
    dd_span.span_links.extend(otel_span.links.iter().map(
        |Link {
             span_context,
             attributes: otel_attributes,
             ..
         }| {
            let (trace_id, trace_id_high) = otel_trace_id_to_dd_id(span_context.trace_id());
            let span_id = otel_span_id_to_dd_id(span_context.span_id());
            // TraceState has no borrowed serialization API, so build the header
            // String and copy it into the arena
            let mut tracestate = bumpalo::collections::String::new_in(alloc);
            for (i, (k, v)) in span_context.trace_state().into_iter().enumerate() {
                if i > 0 {
                    tracestate.push(',');
                }
                let _ = write!(tracestate, "{k}={v}");
            }
            let tracestate = SpanStr::from_str(tracestate.into_bump_str());
            let flags = span_context.trace_flags().to_u8() as u32 | SPAN_LINK_FLAGS_SET;
            let mut attributes = HashMap::with_capacity(otel_attributes.len());
            for KeyValue { key, value, .. } in otel_attributes {
                insert_link_attribute(&mut attributes, key.as_str(), value, alloc);
            }
            DdSpanLink {
                trace_id,
                trace_id_high,
                span_id,
                attributes,
                tracestate,
                flags,
            }
        },
    ));
    dd_span.span_events.extend(otel_span.events.iter().map(|e| {
        let time_unix_nano = time_as_unix_nanos(e.timestamp).max(0) as u64;
        let name = SpanStr::from_str(e.name.as_ref());
        let attributes = e
            .attributes
            .iter()
            .map(|KeyValue { key, value, .. }| {
                let key = SpanStr::from_str(key.as_str());
                let value = otel_value_to_dd_scalar(value, alloc);
                (key, value)
            })
            .collect();
        DdSpanEvent {
            time_unix_nano,
            name,
            attributes,
        }
    }));
    tag_span_if_contains_exception(dd_span);

    // TraceState has no borrowed serialization API, build the header String once and
    // copy it into the arena if present
    let tracestate_header = otel_span.span_context.trace_state().header();
    if !tracestate_header.is_empty() {
        dd_span.meta.insert(
            SpanStr::from_static_str("w3c.tracestate"),
            SpanStr::from_bump(alloc, &tracestate_header),
        );
    }

    let lib_name = otel_span.instrumentation_scope.name();
    if !lib_name.is_empty() {
        dd_span.meta.insert(
            SpanStr::from_static_str(semconv::attribute::OTEL_SCOPE_NAME),
            SpanStr::from_str(lib_name),
        );
    }

    let lib_version = otel_span.instrumentation_scope.version();
    if let Some(version) = lib_version {
        if !version.is_empty() {
            dd_span.meta.insert(
                SpanStr::from_static_str(semconv::attribute::OTEL_SCOPE_VERSION),
                SpanStr::from_str(version),
            );
        }
    }

    // Code from the OTLP protocol
    // https://github.com/open-telemetry/opentelemetry-proto/blob/724e427879e3d2bae2edc0218fff06e37b9eb46e/opentelemetry/proto/trace/v1/trace.proto#L268
    dd_span.meta.insert(
        SpanStr::from_static_str(semconv::attribute::OTEL_STATUS_CODE),
        SpanStr::from_static_str(match &otel_span.status {
            opentelemetry::trace::Status::Unset => "Unset",
            opentelemetry::trace::Status::Ok => "Ok",
            opentelemetry::trace::Status::Error { .. } => "Error",
        }),
    );
    if let opentelemetry::trace::Status::Error { description } = &otel_span.status {
        if !description.is_empty() {
            dd_span.meta.insert(
                SpanStr::from_static_str(semconv::attribute::OTEL_STATUS_DESCRIPTION),
                SpanStr::from_str(description.as_ref()),
            );
        }
    }

    if ["error.message", "error.type", "error.stack"]
        .into_iter()
        .any(|k| !dd_span.meta.contains_key(&SpanStr::from_static_str(k)))
    {
        dd_span.error = status_to_error(otel_span.status, dd_span, alloc);
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, time::SystemTime};

    use bumpalo::Bump;
    use opentelemetry::{
        trace::{SpanContext, SpanKind, Status},
        InstrumentationScope, KeyValue, SpanId, StringValue, TraceId, Value,
    };
    use opentelemetry_sdk::Resource;

    use crate::mappings::transform::otel_span_id_to_dd_id;

    use super::{otel_span_to_dd_span, otel_trace_id_to_dd_id, DdSpan, SdkSpan, SpanStr};

    #[test]
    fn trace_id_conversion() {
        let (low, up) = otel_trace_id_to_dd_id(TraceId::from_bytes([1; 16]));
        assert_eq!(low, 0x0101010101010101);
        assert_eq!(up, 0x0101010101010101);
    }

    #[test]
    fn dd_span_keeps_128_bit_trace_id() {
        let trace_id = TraceId::from_bytes(0x0123456789abcdef_fedcba9876543210_u128.to_be_bytes());
        let span_context = SpanContext::new(
            trace_id,
            SpanId::from_bytes([1; 8]),
            opentelemetry::trace::TraceFlags::SAMPLED,
            false,
            Default::default(),
        );
        let status = Status::Unset;
        let scope = InstrumentationScope::builder("").build();
        let sdk_span = SdkSpan {
            span_context: &span_context,
            parent_span_id: SpanId::INVALID,
            span_kind: SpanKind::Server,
            name: "test",
            start_time: SystemTime::UNIX_EPOCH,
            end_time: SystemTime::UNIX_EPOCH,
            attributes: &[],
            dropped_attributes_count: 0,
            events: &[],
            dropped_event_count: 0,
            links: &[],
            dropped_links_count: 0,
            status: &status,
            instrumentation_scope: &scope,
        };
        let alloc = Bump::new();
        let resource = Resource::builder_empty().build();
        let mut dd_span = DdSpan::default();
        otel_span_to_dd_span(&mut dd_span, &sdk_span, &resource, &alloc, false);
        assert_eq!(dd_span.trace_id, 0x0123456789abcdef_fedcba9876543210_u128);
    }

    #[test]
    fn span_id_conversion() {
        let id = otel_span_id_to_dd_id(SpanId::from_bytes([2; 8]));
        assert_eq!(id, 0x0202020202020202);
    }

    fn kv(key: &'static str, value: impl Into<Value>) -> KeyValue {
        KeyValue::new(key, value)
    }

    /// The `key` tag of the exported span
    fn exported_tag(
        attrs: Vec<KeyValue>,
        resource_attrs: Vec<KeyValue>,
        scope_attrs: Vec<KeyValue>,
        key: &str,
    ) -> Option<String> {
        let resource = Resource::builder_empty()
            .with_attributes(resource_attrs)
            .build();
        let scope = InstrumentationScope::builder("")
            .with_attributes(scope_attrs)
            .build();
        let span_context = SpanContext::empty_context();
        let status = Status::Unset;
        let sdk_span = SdkSpan {
            span_context: &span_context,
            parent_span_id: SpanId::INVALID,
            span_kind: SpanKind::Server,
            name: "test",
            start_time: SystemTime::UNIX_EPOCH,
            end_time: SystemTime::UNIX_EPOCH,
            attributes: &attrs,
            dropped_attributes_count: 0,
            events: &[],
            dropped_event_count: 0,
            links: &[],
            dropped_links_count: 0,
            status: &status,
            instrumentation_scope: &scope,
        };
        let alloc = Bump::new();
        let mut dd_span = DdSpan::default();
        otel_span_to_dd_span(&mut dd_span, &sdk_span, &resource, &alloc, false);
        dd_span
            .meta
            .get(&SpanStr::from_str(key))
            .map(|v| v.as_str().to_owned())
    }

    #[test]
    fn exported_env() {
        for (attrs, resource_attrs, scope_attrs, env) in [
            (vec![], vec![], vec![], None),
            (
                vec![kv("datadog.env", "dev"), kv("env", "prod")],
                vec![kv("env", "staging")],
                vec![],
                Some("dev"),
            ),
            (
                vec![kv("datadog.env", "dev")],
                vec![kv("datadog.env", "prod")],
                vec![],
                Some("dev"),
            ),
            (
                vec![kv("env", "prod")],
                vec![kv("env", "staging")],
                vec![],
                Some("staging"),
            ),
            (
                vec![kv("env", "prod")],
                vec![kv("env", "")],
                vec![],
                Some("prod"),
            ),
            (
                vec![kv("env", ""), kv("env", "prod")],
                vec![],
                vec![],
                Some("prod"),
            ),
            (
                vec![kv("env", "prod"), kv("env", "qa")],
                vec![],
                vec![],
                Some("prod"),
            ),
            (vec![kv("env", true)], vec![], vec![], Some("true")),
            (
                vec![kv("env", 123), kv("env", "prod")],
                vec![],
                vec![],
                Some("prod"),
            ),
            (
                vec![kv("env", 1.5)],
                vec![kv("deployment.environment.name", "qa")],
                vec![],
                Some("qa"),
            ),
            (
                vec![kv("env", Value::Array(vec![StringValue::from("a")].into()))],
                vec![kv("deployment.environment.name", "qa")],
                vec![],
                Some("qa"),
            ),
            (
                vec![kv("env", "")],
                vec![kv("deployment.environment.name", "qa")],
                vec![],
                Some(""),
            ),
            (
                vec![],
                vec![kv("env", ""), kv("deployment.environment.name", "qa")],
                vec![],
                Some(""),
            ),
            (
                vec![],
                vec![kv("datadog.env", "prod")],
                vec![],
                Some("prod"),
            ),
            (
                vec![],
                vec![kv("deployment.environment", "qa")],
                vec![],
                Some("qa"),
            ),
            (
                vec![kv("datadog.env", "dev")],
                vec![kv("env", "staging")],
                vec![kv("env", "scope")],
                Some("scope"),
            ),
            // The span attributes fill an empty scope attribute
            (
                vec![kv("env", "prod")],
                vec![],
                vec![kv("env", "")],
                Some("prod"),
            ),
        ] {
            let case = format!("{attrs:?} {resource_attrs:?} {scope_attrs:?}");
            assert_eq!(
                exported_tag(attrs, resource_attrs, scope_attrs, "env").as_deref(),
                env,
                "{case}"
            );
        }
    }

    /// Converts a span of `kind` with `attrs`, and returns the exported meta and metrics.
    fn exported_attributes(
        kind: SpanKind,
        attrs: Vec<KeyValue>,
        otel_semantics: bool,
    ) -> (HashMap<String, String>, HashMap<String, f64>) {
        let resource = Resource::builder_empty().build();
        let scope = InstrumentationScope::builder("").build();
        let span_context = SpanContext::empty_context();
        let status = Status::Unset;
        let sdk_span = SdkSpan {
            span_context: &span_context,
            parent_span_id: SpanId::INVALID,
            span_kind: kind,
            name: "test",
            start_time: SystemTime::UNIX_EPOCH,
            end_time: SystemTime::UNIX_EPOCH,
            attributes: &attrs,
            dropped_attributes_count: 0,
            events: &[],
            dropped_event_count: 0,
            links: &[],
            dropped_links_count: 0,
            status: &status,
            instrumentation_scope: &scope,
        };
        let alloc = Bump::new();
        let mut dd_span = DdSpan::default();
        otel_span_to_dd_span(&mut dd_span, &sdk_span, &resource, &alloc, otel_semantics);
        let meta = dd_span
            .meta
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.as_str().to_owned()))
            .collect();
        let metrics = dd_span
            .metrics
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), *v))
            .collect();
        (meta, metrics)
    }

    #[test]
    fn otel_semantics_keeps_http_server_attribute_keys() {
        let attrs = || {
            vec![
                kv("http.request.method", "GET"),
                kv("http.response.status_code", 200),
                kv("server.address", "weblog"),
                kv("url.full", "http://weblog:7777/"),
                kv("user_agent.original", "curl"),
            ]
        };

        let (meta, metrics) = exported_attributes(SpanKind::Server, attrs(), true);
        for key in [
            "http.request.method",
            "server.address",
            "url.full",
            "user_agent.original",
        ] {
            assert!(meta.contains_key(key), "missing {key}: {meta:?}");
        }
        // Integers stay numeric
        assert_eq!(metrics.get("http.response.status_code"), Some(&200.0));
        // `http.status_code` is dropped later, once the error statuses are applied
        for key in [
            "http.method",
            "http.server_name",
            "http.url",
            "http.useragent",
        ] {
            assert!(!meta.contains_key(key), "unexpected {key}: {meta:?}");
        }

        // Datadog mode is unchanged
        let (meta, metrics) = exported_attributes(SpanKind::Server, attrs(), false);
        assert_eq!(meta.get("http.method").map(String::as_str), Some("GET"));
        assert_eq!(
            meta.get("http.status_code").map(String::as_str),
            Some("200")
        );
        assert_eq!(
            meta.get("http.url").map(String::as_str),
            Some("http://weblog:7777/")
        );
        assert!(!meta.contains_key("http.request.method"));
        assert!(!metrics.contains_key("http.response.status_code"));
    }

    #[test]
    fn otel_semantics_drops_datadog_http_keys() {
        let attrs = || {
            vec![
                kv("http.request.method", "GET"),
                kv("http.method", "GET"),
                kv("http.url", "http://weblog:7777/"),
                kv("http.useragent", "curl"),
                kv("http.client_ip", "203.0.113.42"),
                kv("out.host", "weblog"),
                kv("http.endpoint", "/users/{param:int}"),
            ]
        };
        let (meta, _) = exported_attributes(SpanKind::Client, attrs(), true);
        for key in [
            "http.method",
            "http.url",
            "http.useragent",
            "http.client_ip",
            "out.host",
        ] {
            assert!(!meta.contains_key(key), "unexpected {key}: {meta:?}");
        }
        // Datadog-only attributes are retained
        assert!(meta.contains_key("http.endpoint"));

        let (meta, _) = exported_attributes(SpanKind::Client, attrs(), false);
        assert!(meta.contains_key("http.url") && meta.contains_key("out.host"));
    }

    #[test]
    fn otel_semantics_normalizes_unknown_http_method() {
        let attrs = || vec![kv("http.request.method", "PROPFIND"), kv("http.route", "/")];

        let (meta, _) = exported_attributes(SpanKind::Server, attrs(), true);
        assert_eq!(
            meta.get("http.request.method").map(String::as_str),
            Some("_OTHER")
        );
        assert_eq!(
            meta.get("http.request.method_original").map(String::as_str),
            Some("PROPFIND")
        );

        let (meta, _) = exported_attributes(SpanKind::Server, attrs(), false);
        assert_eq!(
            meta.get("http.method").map(String::as_str),
            Some("PROPFIND")
        );
        assert!(!meta.contains_key("http.request.method_original"));

        let (meta, _) = exported_attributes(
            SpanKind::Server,
            vec![kv("http.request.method", "PATCH")],
            true,
        );
        assert_eq!(
            meta.get("http.request.method").map(String::as_str),
            Some("PATCH")
        );
    }

    #[test]
    fn otel_semantics_keeps_http_client_attribute_keys() {
        let attrs = vec![
            kv("http.request.method", "POST"),
            kv("http.response.status_code", 201),
            kv("server.address", "weblog"),
            kv("url.full", "http://weblog:7777/x"),
            kv("http.request.header.x-test", "1"),
        ];
        let (meta, metrics) = exported_attributes(SpanKind::Client, attrs, true);
        assert_eq!(
            meta.get("server.address").map(String::as_str),
            Some("weblog")
        );
        assert_eq!(
            meta.get("url.full").map(String::as_str),
            Some("http://weblog:7777/x")
        );
        assert_eq!(
            meta.get("http.request.method").map(String::as_str),
            Some("POST")
        );
        assert_eq!(
            meta.get("http.request.header.x-test").map(String::as_str),
            Some("1")
        );
        assert_eq!(metrics.get("http.response.status_code"), Some(&201.0));
        assert!(!meta.contains_key("http.server_name"));
        assert!(!meta.contains_key("http.request.headers.x-test"));
    }

    #[test]
    fn exported_http_status_code() {
        for (attrs, resource_attrs, scope_attrs, status_code) in [
            (vec![], vec![], vec![], None),
            (
                vec![kv("http.response.status_code", 200)],
                vec![],
                vec![],
                Some("200"),
            ),
            (
                vec![kv("http.status_code", 200.0)],
                vec![],
                vec![],
                Some("200"),
            ),
            (
                vec![
                    kv("datadog.http_status_code", 503),
                    kv("http.response.status_code", 200),
                ],
                vec![],
                vec![],
                Some("503"),
            ),
            (
                vec![
                    kv("datadog.http_status_code", "503"),
                    kv("http.response.status_code", 200),
                ],
                vec![],
                vec![],
                Some("503"),
            ),
            (
                vec![kv("datadog.http_status_code", "abc")],
                vec![],
                vec![],
                Some("abc"),
            ),
            (
                vec![kv("http.response.status_code", "503")],
                vec![],
                vec![],
                Some("503"),
            ),
            (
                vec![
                    kv("http.response.status_code", ""),
                    kv("http.status_code", "503"),
                ],
                vec![],
                vec![],
                Some("503"),
            ),
            (
                vec![],
                vec![kv("http.status_code", 503)],
                vec![],
                Some("503"),
            ),
            (
                vec![],
                vec![kv("http.response.status_code", "404")],
                vec![],
                Some("404"),
            ),
            (
                vec![kv("http.response.status_code", 200)],
                vec![kv("http.status_code", 503)],
                vec![],
                Some("200"),
            ),
            (
                vec![kv("http.response.status_code", 0)],
                vec![],
                vec![],
                None,
            ),
            (
                vec![
                    kv("http.response.status_code", 0),
                    kv("http.status_code", "503"),
                ],
                vec![],
                vec![],
                Some("503"),
            ),
            (
                vec![kv(
                    "http.status_code",
                    Value::Array(vec![StringValue::from("500")].into()),
                )],
                vec![],
                vec![],
                None,
            ),
            (
                vec![kv("http.response.status_code", 200)],
                vec![],
                vec![kv("http.status_code", "418")],
                Some("418"),
            ),
            // The span attributes fill an empty scope attribute
            (
                vec![kv("http.response.status_code", "404")],
                vec![],
                vec![kv("http.status_code", "")],
                Some("404"),
            ),
        ] {
            let case = format!("{attrs:?} {resource_attrs:?} {scope_attrs:?}");
            assert_eq!(
                exported_tag(attrs, resource_attrs, scope_attrs, "http.status_code").as_deref(),
                status_code,
                "{case}"
            );
        }
    }
}
