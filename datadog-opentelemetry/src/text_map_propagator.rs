// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::{collections::HashMap, sync::Arc};

use crate::{
    catch_panic,
    core::{configuration::Config, sampling::priority},
    propagation::{
        baggage::extract_baggage,
        config::{get_extractors, get_injectors},
        context::{InjectSpanContext, InjectTraceState, Sampling, SpanContext, SpanLink},
        tracecontext::ot_sanitize,
        DatadogCompositePropagator, ExtractResult, TracePropagationStyle,
    },
};
use opentelemetry::{
    baggage::BaggageExt as _,
    propagation::{text_map_propagator::FieldIter, TextMapPropagator},
    trace::TraceContextExt,
};
use opentelemetry_sdk::propagation::BaggagePropagator;

use crate::TraceRegistry;

pub(crate) const TRACE_FLAG_DEFERRED: opentelemetry::TraceFlags =
    opentelemetry::TraceFlags::new(0x02);

#[derive(Clone, Default, Debug)]
pub struct DatadogExtractData {
    pub links: Vec<SpanLink>,
    pub origin: Option<String>,
    pub internal_tags: HashMap<String, String>,
    pub sampling: Sampling,
    pub ot: Option<String>,
}

impl DatadogExtractData {
    fn from_span_context(
        SpanContext {
            origin,
            tags,
            links,
            sampling,
            tracestate,
            ..
        }: SpanContext,
    ) -> Self {
        let internal_tags = tags
            .iter()
            .filter_map(|tag| {
                if tag.0.starts_with("_dd.") {
                    Some((tag.0.clone(), tag.1.clone()))
                } else {
                    None
                }
            })
            .collect();

        DatadogExtractData {
            links,
            origin,
            internal_tags,
            sampling,
            ot: tracestate.and_then(|ts| ts.ot_member),
        }
    }
}

/// OpenTelemetry text map propagator for the Datadog-configured propagation styles and baggage.
#[derive(Debug)]
pub struct DatadogPropagator {
    inner: DatadogCompositePropagator<Config>,
    registry: TraceRegistry,
    cfg: Arc<Config>,
    baggage_propagator: BaggagePropagator,
    baggage_extract: bool,
    baggage_inject: bool,
}

impl DatadogPropagator {
    /// Returns a reference to the [`TraceRegistry`] this propagator was built with.
    #[cfg(all(target_os = "linux", feature = "otel-thread-ctx"))]
    pub(crate) fn registry(&self) -> &TraceRegistry {
        &self.registry
    }

    pub(crate) fn new(config: Arc<Config>, registry: TraceRegistry) -> Self {
        let baggage_extract =
            get_extractors(config.as_ref()).contains(&TracePropagationStyle::Baggage);
        let baggage_inject =
            get_injectors(config.as_ref()).contains(&TracePropagationStyle::Baggage);
        let inner = DatadogCompositePropagator::new(config.clone());
        DatadogPropagator {
            inner,
            registry,
            cfg: config,
            baggage_propagator: BaggagePropagator::new(),
            baggage_extract,
            baggage_inject,
        }
    }

    /// Extracts context like [`TextMapPropagator::extract_with_context`], using `fallback` when
    /// no configured trace extractor finds a context in `extractor`.
    ///
    /// Instrumentations use this for context derived from the event itself, such as AWS Step
    /// Functions or an SQS `AWSTraceHeader`. Passing it directly preserves metadata such as an
    /// undecided sampling priority without encoding it as W3C headers. Continue, restart,
    /// ignore, and disabled extraction settings still apply. Restart links for the fallback use
    /// the Datadog style.
    #[cfg(any(test, feature = "test-utils", feature = "_unstable_propagation"))]
    pub fn extract_with_fallback(
        &self,
        cx: &opentelemetry::Context,
        extractor: &dyn opentelemetry::propagation::Extractor,
        fallback: Option<&SpanContext>,
    ) -> opentelemetry::Context {
        if !self.cfg.enabled() {
            return cx.clone();
        }
        catch_panic!(self.extract_context(cx, extractor, fallback), cx.clone())
    }

    /// Injects otel context delegating into [`DatadogCompositePropagator`]
    /// Before delegating, it converts otel SpanContext into a DD SpanContext obtaining propagation
    /// data from [`TraceRegistry`]
    fn inject_context(
        &self,
        cx: &opentelemetry::Context,
        mut injector: &mut dyn opentelemetry::propagation::Injector,
    ) {
        if self.baggage_inject {
            self.baggage_propagator.inject_context(cx, injector);
        }

        let span = cx.span();
        let otel_span_context = span.span_context();

        if !otel_span_context.is_valid() {
            return;
        }

        let trace_id = otel_span_context.trace_id().to_bytes();
        let trace_propagation_data = self.registry.get_trace_propagation_data(trace_id);
        let is_trace_registered = trace_propagation_data.is_some();
        let mut propagation_data = trace_propagation_data.unwrap_or_default();

        // get Trace's sampling decision and if it is not present obtain it from otel's SpanContext
        // flags
        let sampling = if let Some(priority) = propagation_data.sampling_decision.priority {
            Sampling {
                priority: Some(priority),
                mechanism: propagation_data.sampling_decision.mechanism,
            }
        } else {
            Sampling {
                priority: Some(if otel_span_context.trace_flags().is_sampled() {
                    priority::AUTO_KEEP
                } else {
                    priority::AUTO_REJECT
                }),
                mechanism: None,
            }
        };

        // otel tracestate only contains 'additional_values'
        // TODO: optimize Tracestate conversion
        let otel_tracestate = otel_span_context.trace_state();
        let tracestate = if *otel_tracestate == opentelemetry::trace::TraceState::NONE {
            None
        } else {
            Some(InjectTraceState::from_header(otel_tracestate.header()))
        };

        // If the trace is not registered yet, fall back to the `ot` value that was
        // extracted from the incoming context (if any).
        let ot = match propagation_data.ot.take() {
            Some(ot) => Some(ot),
            None if !is_trace_registered => cx
                .get::<DatadogExtractData>()
                .and_then(|data| data.ot.clone()),
            None => None,
        };
        let ot = ot.as_deref().and_then(ot_sanitize);

        let tags = if let Some(propagation_tags) = &mut propagation_data.tags {
            propagation_tags
        } else {
            &mut HashMap::new()
        };

        let dd_span_context = &mut InjectSpanContext {
            trace_id: u128::from_be_bytes(trace_id),
            span_id: u64::from_be_bytes(otel_span_context.span_id().to_bytes()),
            is_remote: otel_span_context.is_remote(),
            sampling,
            origin: propagation_data.origin.as_deref(),
            tags,
            tracestate,
            ot_member: ot.as_deref(),
        };

        self.inner.inject(dd_span_context, &mut injector)
    }

    /// Extracts otel remote context delegating into [`DatadogCompositePropagator`]
    /// Specific DD's propagation data is stored as a [`DatadogExtractData`] value in the otel
    /// Context to be later used by [`DatadogSpanProcessor`] at the start of the root span
    ///
    /// [`DatadogCompositePropagator`]: dd_trace_propagation::DatadogCompositePropagator
    /// [`DatadogSpanProcessor`]: crate::span_processor::DatadogSpanProcessor
    fn extract_context(
        &self,
        cx: &opentelemetry::Context,
        extractor: &dyn opentelemetry::propagation::Extractor,
        fallback: Option<&SpanContext>,
    ) -> opentelemetry::Context {
        let extracted = self.inner.extract_with_fallback(&extractor, fallback);
        let cx = match extracted {
            ExtractResult::Continue(dd_span_context) => {
                let trace_flags = extract_trace_flags(&dd_span_context);
                let trace_state = extract_trace_state_from_context(&dd_span_context);

                let otel_span_context = opentelemetry::trace::SpanContext::new(
                    opentelemetry::TraceId::from(dd_span_context.trace_id),
                    opentelemetry::SpanId::from(dd_span_context.span_id),
                    trace_flags,
                    dd_span_context.is_remote,
                    trace_state,
                );

                cx.with_remote_span_context(otel_span_context)
                    .with_value(DatadogExtractData::from_span_context(dd_span_context))
            }
            // restart: start a new trace with a fresh trace ID and sampling decision. Incoming
            // context is referenced via a span link with reason=propagation_behavior_extract and
            // baggage is propagated.
            ExtractResult::Restart(span_link) => cx.with_value(DatadogExtractData {
                links: vec![span_link],
                origin: None,
                internal_tags: HashMap::new(),
                sampling: Sampling::default(),
                ot: None,
            }),
            ExtractResult::Passthrough => cx.clone(),
            ExtractResult::Ignore => return cx.clone(),
        };
        // Propagate baggage for continue and restart modes
        if self.baggage_extract {
            match extract_baggage(&extractor) {
                Some(baggage) => cx.with_baggage(baggage),
                None => cx,
            }
        } else {
            cx
        }
    }
}

impl Clone for DatadogPropagator {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            registry: self.registry.clone(),
            cfg: Arc::clone(&self.cfg),
            // `BaggagePropagator` is stateless but does not implement `Clone`.
            baggage_propagator: BaggagePropagator::new(),
            baggage_extract: self.baggage_extract,
            baggage_inject: self.baggage_inject,
        }
    }
}

impl TextMapPropagator for DatadogPropagator {
    fn inject_context(
        &self,
        cx: &opentelemetry::Context,
        injector: &mut dyn opentelemetry::propagation::Injector,
    ) {
        if !self.cfg.enabled() {
            return;
        }
        catch_panic!(DatadogPropagator::inject_context(self, cx, injector));
    }

    fn extract_with_context(
        &self,
        cx: &opentelemetry::Context,
        extractor: &dyn opentelemetry::propagation::Extractor,
    ) -> opentelemetry::Context {
        if !self.cfg.enabled() {
            return cx.clone();
        }

        catch_panic!(self.extract_context(cx, extractor, None), cx.clone())
    }

    fn fields(&self) -> opentelemetry::propagation::text_map_propagator::FieldIter<'_> {
        let fields: &[String] = if self.cfg.enabled() {
            self.inner.fields()
        } else {
            &[]
        };
        FieldIter::new(fields)
    }
}

fn extract_trace_flags(sc: &SpanContext) -> opentelemetry::TraceFlags {
    match sc.sampling.priority {
        Some(priority) => {
            if priority.is_keep() {
                opentelemetry::TraceFlags::SAMPLED
            } else {
                opentelemetry::TraceFlags::default()
            }
        }
        None => TRACE_FLAG_DEFERRED,
    }
}

fn extract_trace_state_from_context(sc: &SpanContext) -> opentelemetry::trace::TraceState {
    let tracestate = match &sc.tracestate {
        Some(tracestate) => match &tracestate.additional_values {
            Some(additional) => {
                opentelemetry::trace::TraceState::from_key_value(additional.clone()).ok()
            }
            None => None,
        },
        None => None,
    };

    tracestate.unwrap_or_default()
}

#[cfg(test)]
pub mod tests {
    use std::{borrow::Cow, collections::HashMap, str::FromStr, sync::Arc};

    use crate::core::{
        configuration::{Config, TracePropagationBehaviorExtract, TracePropagationStyle},
        sampling::{mechanism, priority, SamplingDecision},
    };
    use assert_unordered::assert_eq_unordered;
    use opentelemetry::{
        baggage::BaggageExt,
        propagation::{Extractor, TextMapPropagator},
        trace::{Span, SpanContext as OtelSpanContext, Status, TraceContextExt, TraceState},
        Context, KeyValue, SpanId, TraceFlags, TraceId,
    };

    use crate::propagation::{
        context::Tracestate,
        tracecontext::{TRACEPARENT_KEY, TRACESTATE_KEY},
    };

    use crate::{
        span_processor::TracePropagationData, text_map_propagator::DatadogExtractData,
        TraceRegistry,
    };

    use super::{DatadogPropagator, SpanContext, TRACE_FLAG_DEFERRED};

    const DATADOG_TRACE_ID_KEY: &str = "x-datadog-trace-id";
    const DATADOG_PARENT_ID_KEY: &str = "x-datadog-parent-id";

    fn get_propagator(styles: Option<Vec<TracePropagationStyle>>) -> DatadogPropagator {
        let config = if let Some(ref styles) = styles {
            Config::builder()
                .set_trace_propagation_style(styles.to_vec())
                .build()
        } else {
            Config::builder()
                .set_trace_propagation_style_extract(vec![
                    TracePropagationStyle::Datadog,
                    TracePropagationStyle::TraceContext,
                ])
                .build()
        };
        let config = Arc::new(config);

        DatadogPropagator::new(config.clone(), TraceRegistry::new(config))
    }

    fn fallback_context() -> SpanContext {
        SpanContext {
            trace_id: 42,
            span_id: 43,
            is_remote: true,
            origin: Some("states".into()),
            tags: HashMap::from([("_dd.p.test".into(), "value".into())]),
            ..Default::default()
        }
    }

    #[test]
    fn fallback_preserves_undecided_sampling_and_metadata() {
        let propagator = get_propagator(Some(vec![TracePropagationStyle::TraceContext]));
        let cx = propagator.extract_with_fallback(
            &Context::new(),
            &HashMap::<String, String>::new(),
            Some(&fallback_context()),
        );
        assert_eq!(cx.span().span_context().trace_id(), TraceId::from(42));
        assert_eq!(cx.span().span_context().span_id(), SpanId::from(43));
        assert_eq!(cx.span().span_context().trace_flags(), TRACE_FLAG_DEFERRED);
        assert!(cx.span().span_context().is_remote());
        let data = cx.get::<DatadogExtractData>().unwrap();
        assert_eq!(data.sampling.priority, None);
        assert_eq!(data.origin.as_deref(), Some("states"));
        assert_eq!(data.internal_tags["_dd.p.test"], "value");
    }

    #[test]
    fn restart_prefers_carrier_over_fallback_and_preserves_baggage() {
        let config = Arc::new(
            Config::builder()
                .set_trace_propagation_style_extract(vec![
                    TracePropagationStyle::Datadog,
                    TracePropagationStyle::Baggage,
                ])
                .set_trace_propagation_behavior_extract(TracePropagationBehaviorExtract::Restart)
                .build(),
        );
        let propagator = DatadogPropagator::new(Arc::clone(&config), TraceRegistry::new(config));
        let mut carrier = HashMap::from([
            ("x-datadog-trace-id".into(), "123".into()),
            ("x-datadog-parent-id".into(), "456".into()),
            ("baggage".into(), "user=alice".into()),
        ]);
        for (trace_id, span_id) in [(123, 456), (42, 43)] {
            let cx = propagator.extract_with_fallback(
                &Context::new(),
                &carrier,
                Some(&fallback_context()),
            );
            assert!(!cx.span().span_context().is_valid());
            let data = cx.get::<DatadogExtractData>().unwrap();
            assert_eq!(data.links.len(), 1);
            assert_eq!(data.links[0].trace_id, trace_id);
            assert_eq!(data.links[0].span_id, span_id);
            assert_eq!(data.sampling.priority, None);
            assert_eq!(cx.baggage().get("user").unwrap().as_str(), "alice");
            carrier.remove("x-datadog-trace-id");
            carrier.remove("x-datadog-parent-id");
        }
    }

    #[test]
    fn fallback_respects_ignored_and_disabled_extraction() {
        for (behavior, style) in [
            (
                TracePropagationBehaviorExtract::Ignore,
                TracePropagationStyle::Datadog,
            ),
            (
                TracePropagationBehaviorExtract::Continue,
                TracePropagationStyle::None,
            ),
            (
                TracePropagationBehaviorExtract::Continue,
                TracePropagationStyle::Baggage,
            ),
        ] {
            let config = Arc::new(
                Config::builder()
                    .set_trace_propagation_style_extract(vec![style])
                    .set_trace_propagation_behavior_extract(behavior)
                    .build(),
            );
            let propagator =
                DatadogPropagator::new(Arc::clone(&config), TraceRegistry::new(config));
            let cx = propagator.extract_with_fallback(
                &Context::new(),
                &HashMap::<String, String>::new(),
                Some(&fallback_context()),
            );
            assert!(!cx.span().span_context().is_valid());
            assert!(cx.get::<DatadogExtractData>().is_none());
        }
    }

    #[derive(Debug)]
    pub struct TestSpan(pub OtelSpanContext);

    impl Span for TestSpan {
        fn add_event_with_timestamp<T>(
            &mut self,
            _name: T,
            _timestamp: std::time::SystemTime,
            _attributes: Vec<KeyValue>,
        ) where
            T: Into<Cow<'static, str>>,
        {
        }
        fn span_context(&self) -> &OtelSpanContext {
            &self.0
        }
        fn is_recording(&self) -> bool {
            false
        }
        fn set_attribute(&mut self, _attribute: KeyValue) {}
        fn set_status(&mut self, _status: Status) {}
        fn update_name<T>(&mut self, _new_name: T)
        where
            T: Into<Cow<'static, str>>,
        {
        }

        fn add_link(&mut self, _span_context: OtelSpanContext, _attributes: Vec<KeyValue>) {}
        fn end_with_timestamp(&mut self, _timestamp: std::time::SystemTime) {}
    }

    #[rustfmt::skip]
    fn extract_data() -> Vec<(&'static str, &'static str, OtelSpanContext)> {
        vec![
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::default(), true, TraceState::from_str("foo=bar").unwrap())),
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("02-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("02-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("02-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-08", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::default(), true, TraceState::from_str("foo=bar").unwrap())),
            ("02-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09-XYZxsf09", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09-", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            (" 01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09 ", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("\t01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09\t", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("\t 01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-09\t", "foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
        ]
    }

    #[rustfmt::skip]
    fn extract_data_invalid() -> Vec<(&'static str, &'static str)> {
        vec![
            ("0000-00000000000000000000000000000000-0000000000000000-01", "wrong version length"),
            ("00-ab00000000000000000000000000000000-cd00000000000000-01", "wrong trace ID length"),
            ("00-ab000000000000000000000000000000-cd0000000000000000-01", "wrong span ID length"),
            ("00-ab000000000000000000000000000000-cd00000000000000-0100", "wrong trace flag length"),
            ("qw-00000000000000000000000000000000-0000000000000000-01",   "bogus version"),
            ("00-qw000000000000000000000000000000-cd00000000000000-01",   "bogus trace ID"),
            ("00-ab000000000000000000000000000000-qw00000000000000-01",   "bogus span ID"),
            ("00-ab000000000000000000000000000000-cd00000000000000-qw",   "bogus trace flag"),
            ("A0-00000000000000000000000000000000-0000000000000000-01",   "upper case version"),
            ("00-AB000000000000000000000000000000-cd00000000000000-01",   "upper case trace ID"),
            ("00-ab000000000000000000000000000000-CD00000000000000-01",   "upper case span ID"),
            ("00-ab000000000000000000000000000000-cd00000000000000-A1",   "upper case trace flag"),
            ("00-00000000000000000000000000000000-0000000000000000-01",   "zero trace ID and span ID"),
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",      "missing options"),
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-",     "empty options"),
        ]
    }

    #[rustfmt::skip]
    fn inject_data() -> Vec<(&'static str, &'static str, OtelSpanContext)> {
        vec![
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "dd=s:1;p:00f067aa0ba902b7;t.tid:4bf92f3577b34da6,foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::SAMPLED, true, TraceState::from_str("foo=bar").unwrap())),
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00", "dd=s:0;p:00f067aa0ba902b7;t.tid:4bf92f3577b34da6,foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::default(), true, TraceState::from_str("foo=bar").unwrap())),
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "dd=s:1;p:00f067aa0ba902b7;t.tid:4bf92f3577b34da6,foo=bar", OtelSpanContext::new(TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736), SpanId::from(0x00f0_67aa_0ba9_02b7), TraceFlags::new(0xff), true, TraceState::from_str("foo=bar").unwrap())),
            ("", "", OtelSpanContext::empty_context()),
        ]
    }

    #[rustfmt::skip]
    fn extract_inject_data() -> Vec<(&'static str, &'static str, TraceState)> {
        vec![
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "foo=bar", TraceState::from_str("dd=s:1;p:00f067aa0ba902b7;t.dm:-0;t.tid:4bf92f3577b34da6,foo=bar").unwrap()),
            ("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "foo=bar,dd=o:rum;t.pfoo:bar", TraceState::from_str("dd=s:1;o:rum;p:00f067aa0ba902b7;t.pfoo:bar;t.dm:-0;t.tid:4bf92f3577b34da6,foo=bar").unwrap()),
        ]
    }

    #[rustfmt::skip]
    fn tracestate() -> Vec<(&'static str, bool)> {
        vec![
            ("foo=1,=2,=4", true),
            ("foo=1,2", false),
            ("foo=1,,,", false),
            ("foo=1,bar=2=2", false),
            ("foo=öï,bar=2", true),
            ("föö=oi,bar=2", false),
            ("foo=\t öï  \t\t ", true),
            ("foo=\t valid  \t\t ", true),
            ("\t\t  foo=valid", false),
            ("   foo=valid", false),
            ("dd=\t  o:valid  \t\t ", true),
            ("dd=o:välïd  \t\t ", true),
            ("dd=\t  o:valid;;s:1; \t", true),
            ("dd=\t  o:valid;;s:1; \t,foo=1", true),
        ]
    }

    #[test]
    fn extract_w3c() {
        let propagator = get_propagator(None);

        for (trace_parent, trace_state, expected_context) in extract_data() {
            let mut extractor = HashMap::new();
            extractor.insert(TRACEPARENT_KEY.to_string(), trace_parent.to_string());
            extractor.insert(TRACESTATE_KEY.to_string(), trace_state.to_string());

            assert_eq!(
                propagator.extract(&extractor).span().span_context(),
                &expected_context,
                "Error with traceparent: {trace_parent}, tracestate: {trace_state}",
            )
        }
    }

    #[test]
    fn extract_w3c_tracestate() {
        let propagator = get_propagator(None);
        let state = "foo=bar".to_string();
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00".to_string();

        let mut extractor = HashMap::new();
        extractor.insert(TRACEPARENT_KEY.to_string(), parent);
        extractor.insert(TRACESTATE_KEY.to_string(), state.clone());

        assert_eq!(
            propagator
                .extract(&extractor)
                .span()
                .span_context()
                .trace_state()
                .header(),
            state
        )
    }

    #[test]
    fn extract_w3c_reject_invalid() {
        let propagator = get_propagator(None);

        for (invalid_header, reason) in extract_data_invalid() {
            let mut extractor = HashMap::new();
            extractor.insert(TRACEPARENT_KEY.to_string(), invalid_header.to_string());

            assert_eq!(
                propagator.extract(&extractor).span().span_context(),
                &opentelemetry::trace::SpanContext::empty_context(),
                "{reason}",
            )
        }
    }

    #[test]
    fn extract_w3c_but_hide_dd_part_to_otel() {
        let propagator = get_propagator(None);

        let state = "foo=1,dd=s:1;o:rum,bar=2".to_string();
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00".to_string();

        let mut extractor = HashMap::new();
        extractor.insert(TRACEPARENT_KEY.to_string(), parent);
        extractor.insert(TRACESTATE_KEY.to_string(), state.clone());

        let context = propagator.extract(&extractor);

        let span = context.span();
        let trace_state = span.span_context().trace_state();

        assert_eq!(trace_state.get("dd"), None);
        assert_eq!(trace_state.get("foo").unwrap(), "1");
        assert_eq!(trace_state.get("bar").unwrap(), "2");
    }

    #[test]
    fn extract_w3c_but_hide_dd_part_with_no_additional_to_otel() {
        let propagator = get_propagator(None);

        let state = "dd=s:1;o:rum".to_string();
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00".to_string();

        let mut extractor = HashMap::new();
        extractor.insert(TRACEPARENT_KEY.to_string(), parent);
        extractor.insert(TRACESTATE_KEY.to_string(), state.clone());

        let context = propagator.extract(&extractor);

        let span = context.span();
        let trace_state = span.span_context().trace_state();

        assert_eq!(*trace_state, opentelemetry::trace::TraceState::default());
    }

    #[test]
    fn extract_w3c_but_hide_invalid_dd_part_to_otel() {
        let propagator = get_propagator(None);

        let state = "foo=1,dd=s:1;o:rüm,bar=2".to_string();
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00".to_string();

        let mut extractor = HashMap::new();
        extractor.insert(TRACEPARENT_KEY.to_string(), parent);
        extractor.insert(TRACESTATE_KEY.to_string(), state.clone());

        let context = propagator.extract(&extractor);

        let span = context.span();
        let trace_state = span.span_context().trace_state();

        assert_eq!(trace_state.get("dd"), None);
        assert_eq!(trace_state.get("foo").unwrap(), "1");
        assert_eq!(trace_state.get("bar").unwrap(), "2");
    }

    #[test]
    fn extract_w3c_adds_dd_propagation_tags() {
        let propagator = get_propagator(None);

        let parent = "00-12345678901234567890123456789012-1234567890123456-01".to_string();
        let state = "dd=s:2;o:rum;p:0123456789abcdef;t.dm:-4;".to_string();

        let mut extractor = HashMap::new();
        extractor.insert(TRACEPARENT_KEY.to_string(), parent);
        extractor.insert(TRACESTATE_KEY.to_string(), state.clone());

        let context = propagator.extract(&extractor);

        let extract_data = context.get::<DatadogExtractData>().unwrap();

        assert!(extract_data.internal_tags.contains_key("_dd.parent_id"));
        assert!(extract_data.internal_tags.contains_key("_dd.p.dm"));
        assert!(!extract_data.internal_tags.contains_key("tracestate"));
    }

    #[test]
    fn extract_datadog_does_not_propagate_tracecontext_data_to_otel() {
        let propagator = get_propagator(Some(vec![TracePropagationStyle::Datadog]));

        let state = "foo=1,dd=s:1;o:rüm,bar=2".to_string();
        let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00".to_string();

        let mut extractor = HashMap::new();
        extractor.insert(DATADOG_TRACE_ID_KEY.to_string(), "1234".to_string());
        extractor.insert(DATADOG_PARENT_ID_KEY.to_string(), "5678".to_string());
        extractor.insert(TRACEPARENT_KEY.to_string(), parent);
        extractor.insert(TRACESTATE_KEY.to_string(), state.clone());

        let context = propagator.extract(&extractor);

        let span = context.span();
        let trace_state = span.span_context().trace_state();

        assert_eq!(*trace_state, opentelemetry::trace::TraceState::default());
    }

    #[test]
    fn inject_w3c() {
        let propagator = get_propagator(None);

        for (expected_trace_parent, expected_trace_state, context) in inject_data() {
            let mut injector = HashMap::new();
            propagator.inject_context(
                &Context::current_with_span(TestSpan(context)),
                &mut injector,
            );

            assert_eq!(
                Extractor::get(&injector, TRACEPARENT_KEY).unwrap_or(""),
                expected_trace_parent
            );

            assert_eq!(
                Extractor::get(&injector, TRACESTATE_KEY).unwrap_or(""),
                expected_trace_state
            );
        }
    }

    #[test]
    fn extract_inject_w3c() {
        for (trace_parent, trace_state, expected_trace_state) in extract_inject_data() {
            let builder = Config::builder();
            let config = Arc::new(builder.build());
            let registry = TraceRegistry::new(config.clone());
            let propagator = DatadogPropagator::new(config, registry.clone());

            let mut extractor = HashMap::new();
            extractor.insert(TRACEPARENT_KEY.to_string(), trace_parent.to_string());
            extractor.insert(TRACESTATE_KEY.to_string(), trace_state.to_string());

            let extracted_context = propagator.extract(&extractor);

            let span = extracted_context.span();
            let span_context = span.span_context();
            let trace_id = span_context.trace_id().to_bytes();
            let span_id = span_context.span_id().to_bytes();

            let mut origin = None;
            let mut tags = HashMap::from([("_dd.p.dm".to_string(), "-0".to_string())]);

            if trace_state.contains("dd=") {
                origin = Some("rum".to_string());
                tags.insert("_dd.p.pfoo".to_string(), "bar".to_string());
            }

            // fake span register
            registry.register_span(
                trace_id,
                span_id,
                TracePropagationData {
                    origin,
                    sampling_decision: SamplingDecision {
                        priority: None,
                        mechanism: None,
                    },
                    tags: Some(tags),
                    ot: None,
                    inherited_ot: false,
                },
            );

            let mut injector = HashMap::new();
            propagator.inject_context(&extracted_context, &mut injector);

            let injected_trace_state =
                TraceState::from_str(Extractor::get(&injector, TRACESTATE_KEY).unwrap_or(""))
                    .unwrap();

            assert_eq_unordered!(
                expected_trace_state
                    .get("dd")
                    .unwrap_or_default()
                    .split(';')
                    .collect::<Vec<_>>(),
                injected_trace_state
                    .get("dd")
                    .unwrap_or_default()
                    .split(';')
                    .collect::<Vec<_>>()
            );

            assert_eq!(
                expected_trace_state.get("foo").unwrap_or_default(),
                injected_trace_state.get("foo").unwrap_or_default()
            )
        }
    }

    #[test]
    fn extract_inject_w3c_passthrough_preserves_unchanged_ot_member_order() {
        let builder = Config::builder();
        let config = Arc::new(builder.build());
        let registry = TraceRegistry::new(config.clone());
        let propagator = DatadogPropagator::new(config, registry);

        let mut extractor = HashMap::new();
        extractor.insert(
            TRACEPARENT_KEY.to_string(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
        );
        extractor.insert(
            TRACESTATE_KEY.to_string(),
            "dd=s:1,foo=bar,ot=rv:6e6d1a75832a2f,something=else".to_string(),
        );

        let extracted_context = propagator.extract(&extractor);

        let mut injector = HashMap::new();
        propagator.inject_context(&extracted_context, &mut injector);

        assert_eq!(
            Extractor::get(&injector, TRACESTATE_KEY).unwrap_or(""),
            "dd=s:1;p:00f067aa0ba902b7;t.tid:4bf92f3577b34da6,foo=bar,\
             ot=rv:6e6d1a75832a2f,something=else"
        );
    }

    #[test]
    fn extract_inject_w3c_does_not_restore_erased_ot() {
        let config = Arc::new(Config::builder().build());
        let registry = TraceRegistry::new(config.clone());
        let propagator = DatadogPropagator::new(config, registry.clone());
        let extractor = HashMap::from([
            (
                TRACEPARENT_KEY.to_string(),
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
            ),
            (
                TRACESTATE_KEY.to_string(),
                "dd=s:2,ot=rv:ef284ace7a91e1;th:e6666666666666,congo=xyz".to_string(),
            ),
        ]);
        let extracted_context = propagator.extract(&extractor);
        let span = extracted_context.span();
        let span_context = span.span_context();

        registry.register_span(
            span_context.trace_id().to_bytes(),
            span_context.span_id().to_bytes(),
            TracePropagationData {
                sampling_decision: SamplingDecision {
                    priority: None,
                    mechanism: None,
                },
                origin: None,
                tags: None,
                ot: None,
                inherited_ot: false,
            },
        );

        let mut injector = HashMap::new();
        propagator.inject_context(&extracted_context, &mut injector);

        let injected_trace_state = Extractor::get(&injector, TRACESTATE_KEY).unwrap_or("");
        assert!(
            !injected_trace_state.contains("ot="),
            "expected the erased `ot` to remain absent, got {injected_trace_state}"
        );
        assert!(
            injected_trace_state.contains("congo=xyz"),
            "expected unrelated vendor member to still pass through, got {injected_trace_state}"
        );
    }

    #[test]
    fn extract_inject_w3c_set_sampling_decision_updates_outbound_headers() {
        let config = Arc::new(Config::builder().build());
        let registry = TraceRegistry::new(config.clone());
        let propagator = DatadogPropagator::new(config, registry.clone());
        let extractor = HashMap::from([
            (
                TRACEPARENT_KEY.to_string(),
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
            ),
            (
                TRACESTATE_KEY.to_string(),
                "dd=s:-1;o:rum;t.dm:-0,ot=rv:65cd67504a538e;th:e6666666666666,congo=xyz"
                    .to_string(),
            ),
        ]);
        let extracted_context = propagator.extract(&extractor);
        let span_context = extracted_context.span().span_context().clone();

        // The sampler registered the trace with its own initial decision: a decision-maker tag
        // for the sampler's mechanism and the threshold that rejected the trace in `ot`.
        registry.register_span(
            span_context.trace_id().to_bytes(),
            span_context.span_id().to_bytes(),
            TracePropagationData {
                sampling_decision: SamplingDecision {
                    priority: Some(priority::AUTO_REJECT),
                    mechanism: Some(mechanism::DEFAULT),
                },
                origin: Some("rum".to_string()),
                tags: Some(HashMap::from([("_dd.p.dm".to_string(), "-0".to_string())])),
                ot: Some("rv:65cd67504a538e;th:e6666666666666".to_string()),
                // The rv was inherited from the extracted `ot` member of the upstream context.
                inherited_ot: true,
            },
        );

        // A manual Keep overrides the sampler's decision
        registry.set_sampling_decision(
            span_context.trace_id().to_bytes(),
            SamplingDecision {
                priority: Some(priority::USER_KEEP),
                mechanism: Some(mechanism::MANUAL),
            },
        );

        let mut injector = HashMap::new();
        propagator.inject_context(&extracted_context, &mut injector);

        let injected_trace_state = Extractor::get(&injector, TRACESTATE_KEY).unwrap_or("");
        assert!(
            injected_trace_state.contains("s:2"),
            "expected the manual keep to propagate as USER_KEEP, got {injected_trace_state}"
        );
        assert!(
            injected_trace_state.contains("t.dm:-4"),
            "expected the manual decision-maker to propagate as t.dm:-4, got {injected_trace_state}"
        );
        assert!(
            injected_trace_state.contains("ot=rv:65cd67504a538e"),
            "expected the inherited rv to be preserved, got {injected_trace_state}"
        );
        assert!(
            !injected_trace_state.contains("th:"),
            "expected the probability threshold that rejected the trace to be dropped, got {injected_trace_state}"
        );
        assert!(
            injected_trace_state.contains("congo=xyz"),
            "expected unrelated vendor member to still pass through, got {injected_trace_state}"
        );
    }

    #[test]
    fn extract_inject_w3c_passthrough_drops_malformed_ot_subkeys() {
        let config = Arc::new(Config::builder().build());
        let propagator = DatadogPropagator::new(config.clone(), TraceRegistry::new(config));
        let extractor = HashMap::from([
            (
                TRACEPARENT_KEY.to_string(),
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
            ),
            (
                TRACESTATE_KEY.to_string(),
                "dd=s:2,ot=rv:not-hex;th:invalid;future:value,congo=xyz".to_string(),
            ),
        ]);

        let extracted_context = propagator.extract(&extractor);
        let mut injector = HashMap::new();
        propagator.inject_context(&extracted_context, &mut injector);

        let injected_trace_state = Extractor::get(&injector, TRACESTATE_KEY).unwrap_or("");
        assert!(
            injected_trace_state.contains("ot=future:value"),
            "expected malformed subkeys to be removed, got {injected_trace_state}"
        );
        assert!(
            injected_trace_state.contains("congo=xyz"),
            "expected unrelated vendor member to still pass through, got {injected_trace_state}"
        );
    }

    #[test]
    fn tracestate_parse_check() {
        for (tracestate, success) in tracestate() {
            let otel_trace_state = TraceState::from_str(tracestate);
            let dd_trace_state = Tracestate::from_str(tracestate);
            if success {
                assert!(
                    otel_trace_state.is_ok(),
                    "otel `{tracestate}` should be correct"
                );
                assert!(
                    dd_trace_state.is_ok(),
                    "dd `{tracestate}` should be correct"
                );

                let otel = otel_trace_state.unwrap();
                let dd = dd_trace_state.unwrap();

                if let Some(additional_values) = dd.additional_values {
                    let dd_header = additional_values
                        .into_iter()
                        .map(|(key, value)| format!("{key}={value}"))
                        .collect::<Vec<String>>()
                        .join(",");

                    assert!(otel.header().to_string().contains(&dd_header));
                }
            } else {
                assert!(
                    otel_trace_state.is_err(),
                    "otel `{tracestate}` should be incorrect"
                );
                assert!(
                    dd_trace_state.is_err(),
                    "dd `{tracestate}` should be incorrect"
                );
            }
        }
    }

    use crate::propagation::baggage::BAGGAGE_KEY;

    fn get_propagator_with_separate_styles(
        extract: Vec<TracePropagationStyle>,
        inject: Vec<TracePropagationStyle>,
    ) -> DatadogPropagator {
        let config = Arc::new(
            Config::builder()
                .set_trace_propagation_style_extract(extract)
                .set_trace_propagation_style_inject(inject)
                .build(),
        );
        DatadogPropagator::new(config.clone(), TraceRegistry::new(config))
    }

    #[test]
    fn baggage_extract_only_when_not_in_inject_styles() {
        // Extract has baggage, inject does not.
        let propagator = get_propagator_with_separate_styles(
            vec![
                TracePropagationStyle::Baggage,
                TracePropagationStyle::Datadog,
            ],
            vec![TracePropagationStyle::TraceContext],
        );

        // Extraction: baggage header present → lands in OTel Context.
        let mut carrier = HashMap::new();
        carrier.insert(BAGGAGE_KEY.to_string(), "user=alice".to_string());
        let cx = propagator.extract(&carrier);
        assert!(
            cx.baggage().get("user").is_some(),
            "baggage should be extracted when Baggage is in extract styles"
        );

        // Injection: same Context → baggage header must NOT be written.
        let mut injector: HashMap<String, String> = HashMap::new();
        propagator.inject_context(&cx, &mut injector);
        assert!(
            !injector.contains_key(BAGGAGE_KEY),
            "baggage header must not be injected when Baggage is absent from inject styles"
        );
    }

    #[test]
    fn baggage_inject_only_when_not_in_extract_styles() {
        // Inject has baggage, extract does not.
        let propagator = get_propagator_with_separate_styles(
            vec![TracePropagationStyle::Datadog],
            vec![
                TracePropagationStyle::Baggage,
                TracePropagationStyle::TraceContext,
            ],
        );

        // Extraction: baggage header present → must NOT land in OTel Context.
        let mut carrier = HashMap::new();
        carrier.insert(BAGGAGE_KEY.to_string(), "user=alice".to_string());
        let cx = propagator.extract(&carrier);
        assert!(
            cx.baggage().get("user").is_none(),
            "baggage must not be extracted when Baggage is absent from extract styles"
        );

        // Injection: context carrying baggage → header must be written.
        let cx_with_baggage = Context::current_with_baggage(vec![KeyValue::new("server", "42")]);
        let span_cx = OtelSpanContext::new(
            TraceId::from(0x4bf9_2f35_77b3_4da6_a3ce_929d_0e0e_4736_u128),
            SpanId::from(0x00f0_67aa_0ba9_02b7_u64),
            TraceFlags::SAMPLED,
            true,
            TraceState::NONE,
        );
        let cx_with_both = cx_with_baggage.with_remote_span_context(span_cx);

        let mut injector: HashMap<String, String> = HashMap::new();
        propagator.inject_context(&cx_with_both, &mut injector);
        let header = injector
            .get(BAGGAGE_KEY)
            .expect("baggage header must be injected");
        assert!(
            header.contains("server=42"),
            "injected baggage header should contain the baggage entry"
        );
    }

    // ── Helper: build a propagator from a single combined style list ──────────

    fn get_propagator_with_combined_style(styles: Vec<TracePropagationStyle>) -> DatadogPropagator {
        let config = Arc::new(
            Config::builder()
                .set_trace_propagation_style(styles)
                .build(),
        );
        DatadogPropagator::new(config.clone(), TraceRegistry::new(config))
    }

    // ── Unit: composite propagator inclusion/exclusion ────────────────────────

    #[test]
    fn baggage_included_in_fields_when_configured() {
        let propagator = get_propagator_with_combined_style(vec![TracePropagationStyle::Baggage]);
        let fields: Vec<&str> = propagator.fields().collect();
        assert!(
            fields.contains(&BAGGAGE_KEY),
            "fields() must include 'baggage' when Baggage style is configured; got {fields:?}"
        );
    }

    #[test]
    fn baggage_excluded_from_fields_when_not_configured() {
        let propagator = get_propagator_with_combined_style(vec![
            TracePropagationStyle::Datadog,
            TracePropagationStyle::TraceContext,
        ]);
        let fields: Vec<&str> = propagator.fields().collect();
        assert!(
            !fields.contains(&BAGGAGE_KEY),
            "fields() must not include 'baggage' when Baggage style is absent; got {fields:?}"
        );
    }

    #[test]
    fn baggage_included_in_fields_when_only_in_inject_styles() {
        let propagator = get_propagator_with_separate_styles(
            vec![TracePropagationStyle::Datadog],
            vec![
                TracePropagationStyle::Baggage,
                TracePropagationStyle::TraceContext,
            ],
        );
        let fields: Vec<&str> = propagator.fields().collect();
        assert!(
            fields.contains(&BAGGAGE_KEY),
            "fields() must include 'baggage' when Baggage is only in inject styles; got {fields:?}"
        );
    }

    #[test]
    fn baggage_excluded_from_fields_when_only_in_extract_styles() {
        // fields() represents what the propagator *writes* (injection only, per OTel spec).
        // When Baggage is only in the extract list it should not appear in fields().
        let propagator = get_propagator_with_separate_styles(
            vec![
                TracePropagationStyle::Baggage,
                TracePropagationStyle::TraceContext,
            ],
            vec![TracePropagationStyle::Datadog],
        );
        let fields: Vec<&str> = propagator.fields().collect();
        assert!(
            !fields.contains(&BAGGAGE_KEY),
            "fields() must not include 'baggage' when Baggage is only in extract styles; got {fields:?}"
        );
    }

    #[test]
    fn baggage_not_injected_when_only_in_extract_styles() {
        let propagator = get_propagator_with_separate_styles(
            vec![
                TracePropagationStyle::Baggage,
                TracePropagationStyle::TraceContext,
            ],
            vec![TracePropagationStyle::Datadog],
        );

        let cx = Context::current_with_baggage(vec![KeyValue::new("user", "alice")]);
        let mut carrier: HashMap<String, String> = HashMap::new();
        propagator.inject_context(&cx, &mut carrier);

        assert!(
            !carrier.contains_key(BAGGAGE_KEY),
            "baggage header must not be injected when Baggage is only in extract styles; got {carrier:?}"
        );
    }

    // ── Integration: inject / extract / round-trip ────────────────────────────

    #[test]
    fn baggage_inject_encodes_multiple_entries() {
        let propagator = get_propagator_with_combined_style(vec![TracePropagationStyle::Baggage]);

        let cx = Context::current_with_baggage(vec![
            KeyValue::new("user", "alice"),
            KeyValue::new("tenant", "acme"),
        ]);

        let mut carrier: HashMap<String, String> = HashMap::new();
        propagator.inject_context(&cx, &mut carrier);

        let header = carrier
            .get(BAGGAGE_KEY)
            .expect("baggage header must be present");
        assert!(
            header.contains("user=alice"),
            "header must contain user=alice; got {header}"
        );
        assert!(
            header.contains("tenant=acme"),
            "header must contain tenant=acme; got {header}"
        );
    }

    #[test]
    fn baggage_extract_populates_context() {
        let propagator = get_propagator_with_combined_style(vec![TracePropagationStyle::Baggage]);

        let mut carrier: HashMap<String, String> = HashMap::new();
        carrier.insert(
            BAGGAGE_KEY.to_string(),
            "user=alice,tenant=acme".to_string(),
        );

        let cx = propagator.extract(&carrier);

        let baggage = cx.baggage();
        assert_eq!(
            baggage.get("user").map(|v| v.as_str()),
            Some("alice"),
            "extracted baggage must contain user=alice"
        );
        assert_eq!(
            baggage.get("tenant").map(|v| v.as_str()),
            Some("acme"),
            "extracted baggage must contain tenant=acme"
        );
    }

    #[test]
    fn baggage_round_trip() {
        let propagator = get_propagator_with_combined_style(vec![TracePropagationStyle::Baggage]);

        // Inject
        let original_cx = Context::current_with_baggage(vec![
            KeyValue::new("request-id", "xyz-123"),
            KeyValue::new("region", "us-east-1"),
        ]);
        let mut carrier: HashMap<String, String> = HashMap::new();
        propagator.inject_context(&original_cx, &mut carrier);

        // Extract into a fresh context
        let extracted_cx = propagator.extract(&carrier);
        let baggage = extracted_cx.baggage();

        assert_eq!(
            baggage.get("request-id").map(|v| v.as_str()),
            Some("xyz-123"),
            "round-trip must preserve request-id"
        );
        assert_eq!(
            baggage.get("region").map(|v| v.as_str()),
            Some("us-east-1"),
            "round-trip must preserve region"
        );
    }

    // ── Env-var style scenarios ───────────────────────────────────────────────

    #[test]
    fn baggage_not_injected_when_style_is_datadog_tracecontext() {
        // DD_TRACE_PROPAGATION_STYLE=datadog,tracecontext — no Baggage variant.
        let propagator = get_propagator_with_combined_style(vec![
            TracePropagationStyle::Datadog,
            TracePropagationStyle::TraceContext,
        ]);

        let cx = Context::current_with_baggage(vec![KeyValue::new("user", "alice")]);
        let mut carrier: HashMap<String, String> = HashMap::new();
        propagator.inject_context(&cx, &mut carrier);

        assert!(
            !carrier.contains_key(BAGGAGE_KEY),
            "baggage header must NOT be present when Baggage is not in propagation style"
        );
    }

    #[test]
    fn baggage_only_style_injects_only_baggage_header() {
        // DD_TRACE_PROPAGATION_STYLE=baggage — no Datadog or TraceContext headers.
        let propagator = get_propagator_with_combined_style(vec![TracePropagationStyle::Baggage]);

        let cx = Context::current_with_baggage(vec![KeyValue::new("user", "alice")]);
        let mut carrier: HashMap<String, String> = HashMap::new();
        propagator.inject_context(&cx, &mut carrier);

        assert!(
            carrier.contains_key(BAGGAGE_KEY),
            "baggage header must be present"
        );
        assert!(
            !carrier.contains_key("traceparent"),
            "traceparent must NOT be present when TraceContext is not in propagation style"
        );
        assert!(
            !carrier.contains_key("x-datadog-trace-id"),
            "x-datadog-trace-id must NOT be present when Datadog is not in propagation style"
        );
    }

    #[test]
    fn baggage_injected_by_default_config() {
        // Default config (no explicit style set) includes Baggage.
        let config = Arc::new(Config::builder().build());
        let propagator = DatadogPropagator::new(config.clone(), TraceRegistry::new(config));

        // Verify via fields()
        let fields: Vec<&str> = propagator.fields().collect();
        assert!(
            fields.contains(&BAGGAGE_KEY),
            "fields() must include 'baggage' with default config; got {fields:?}"
        );

        // Verify via actual injection
        let cx = Context::current_with_baggage(vec![KeyValue::new("env", "prod")]);
        let mut carrier: HashMap<String, String> = HashMap::new();
        propagator.inject_context(&cx, &mut carrier);
        assert!(
            carrier.contains_key(BAGGAGE_KEY),
            "baggage header must be injected with default config"
        );
    }

    fn get_propagator_with_behavior(
        behavior: crate::core::configuration::TracePropagationBehaviorExtract,
    ) -> DatadogPropagator {
        let config = Arc::new(
            Config::builder()
                .set_trace_propagation_style_extract(vec![
                    TracePropagationStyle::Datadog,
                    TracePropagationStyle::TraceContext,
                ])
                .set_trace_propagation_behavior_extract(behavior)
                .build(),
        );
        DatadogPropagator::new(config.clone(), TraceRegistry::new(config))
    }

    #[test]
    fn behavior_ignore_returns_unmodified_context() {
        use crate::core::configuration::TracePropagationBehaviorExtract;

        let propagator = get_propagator_with_behavior(TracePropagationBehaviorExtract::Ignore);

        // Incoming headers with a valid trace and baggage.
        let mut carrier = HashMap::new();
        carrier.insert(
            TRACEPARENT_KEY.to_string(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
        );
        carrier.insert(BAGGAGE_KEY.to_string(), "user=alice".to_string());

        let parent_cx = Context::current();
        let cx = propagator.extract_with_context(&parent_cx, &carrier);

        // Context must be identical to the input — no span, no extract data, no baggage.
        assert!(
            !cx.span().span_context().is_valid(),
            "Ignore must not populate a remote span context"
        );
        assert!(
            cx.get::<DatadogExtractData>().is_none(),
            "Ignore must not attach DatadogExtractData"
        );
        assert!(
            cx.baggage().get("user").is_none(),
            "Ignore must not extract baggage even when headers are present"
        );
    }

    #[test]
    fn behavior_restart_with_headers_produces_span_link() {
        use crate::core::configuration::TracePropagationBehaviorExtract;

        let propagator = get_propagator_with_behavior(TracePropagationBehaviorExtract::Restart);

        let mut carrier = HashMap::new();
        carrier.insert(
            TRACEPARENT_KEY.to_string(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
        );
        let cx = propagator.extract_with_context(&Context::current(), &carrier);

        // Must not propagate a remote span context — a new trace will be started.
        assert!(
            !cx.span().span_context().is_valid(),
            "Restart must not populate a remote span context"
        );

        // Must attach DatadogExtractData with exactly one span link.
        let extract_data = cx
            .get::<DatadogExtractData>()
            .expect("Restart must attach DatadogExtractData");
        assert_eq!(
            extract_data.links.len(),
            1,
            "Restart must produce exactly one span link"
        );
        let link = &extract_data.links[0];
        assert_eq!(
            link.attributes
                .as_ref()
                .and_then(|a| a.get("reason"))
                .map(String::as_str),
            Some("propagation_behavior_extract"),
            "span link reason must be propagation_behavior_extract"
        );
    }

    #[test]
    fn behavior_restart_rebuilds_128bit_trace_id_from_primary_context() {
        use crate::core::configuration::TracePropagationBehaviorExtract;

        // Datadog and TraceContext headers carry different trace IDs. In Restart mode the span
        // link references the primary context (Datadog, first in the extract order), and its
        // 128-bit trace ID is reconstructed from the low bits plus _dd.p.tid.
        let propagator = get_propagator_with_behavior(TracePropagationBehaviorExtract::Restart);

        let mut carrier = HashMap::new();
        carrier.insert("x-datadog-trace-id".to_string(), "1".to_string());
        carrier.insert("x-datadog-parent-id".to_string(), "1".to_string());
        carrier.insert("x-datadog-sampling-priority".to_string(), "2".to_string());
        carrier.insert(
            "x-datadog-tags".to_string(),
            "_dd.p.tid=1111111111111111,_dd.p.dm=-4".to_string(),
        );
        carrier.insert(
            TRACEPARENT_KEY.to_string(),
            "00-12345678901234567890123456789012-1234567890123456-01".to_string(),
        );

        let cx = propagator.extract_with_context(&Context::current(), &carrier);

        let extract_data = cx
            .get::<DatadogExtractData>()
            .expect("Restart must attach DatadogExtractData");

        // Restart references the single primary context via one span link.
        assert_eq!(
            extract_data.links.len(),
            1,
            "Restart must produce exactly one span link"
        );

        let link = &extract_data.links[0];
        // Lower 64 bits of the Datadog trace ID ("1")
        assert_eq!(
            link.trace_id, 1,
            "Span link must carry the lower 64 bits of the incoming Datadog trace ID"
        );
        // Upper 64 bits from _dd.p.tid=1111111111111111 (hex)
        assert_eq!(
            link.trace_id_high,
            Some(0x1111111111111111),
            "Span link must carry the upper 64 bits of the incoming Datadog trace ID"
        );
        assert_eq!(
            link.attributes
                .as_ref()
                .and_then(|a| a.get("reason"))
                .map(String::as_str),
            Some("propagation_behavior_extract"),
            "Span link reason must be propagation_behavior_extract"
        );
        assert_eq!(
            link.attributes
                .as_ref()
                .and_then(|a| a.get("context_headers"))
                .map(String::as_str),
            Some("datadog"),
            "Span link context_headers must identify the primary Datadog propagator"
        );
    }

    #[test]
    fn behavior_restart_without_headers_returns_unmodified_context() {
        use crate::core::configuration::TracePropagationBehaviorExtract;

        let propagator = get_propagator_with_behavior(TracePropagationBehaviorExtract::Restart);

        // No incoming trace headers at all.
        let carrier: HashMap<String, String> = HashMap::new();
        let parent_cx = Context::current();
        let cx = propagator.extract_with_context(&parent_cx, &carrier);

        assert!(
            !cx.span().span_context().is_valid(),
            "Restart with no headers must not populate a remote span context"
        );
        assert!(
            cx.get::<DatadogExtractData>().is_none(),
            "Restart with no headers must not attach DatadogExtractData"
        );
    }
}
