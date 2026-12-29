// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Datadog OTel SpanProcessor

use hashbrown::{hash_map, HashMap as BHashMap};
use std::{
    collections::HashMap,
    fmt::Debug,
    str::FromStr,
    sync::{Arc, Mutex, RwLock},
};

use crate::{
    core::{
        configuration::{remote_config::RemoteConfigClientWorker, BaggageTagKeyFilter, Config},
        constants::{
            RL_EFFECTIVE_RATE, SAMPLING_AGENT_RATE_TAG_KEY, SAMPLING_DECISION_MAKER_TAG_KEY,
            SAMPLING_KNUTH_RATE_TAG_KEY, SAMPLING_RULE_RATE_TAG_KEY,
        },
        sampling::{mechanism, SamplingDecision},
        telemetry::{init_telemetry, wait_telemetry_stopped, TelemetryUser},
    },
    create_dd_resource, dd_debug, dd_error,
    otlp_utils::traces,
    propagation::{
        context::InjectSpanContext,
        datadog::apply_inject_tag_rules,
        tracecontext::{build_tracestate, ot_extract_rv, ot_sanitize, ot_set_rv_th},
    },
    resolve_service_name,
    span_exporter::{DatadogExporter, DatadogExporterError, DatadogExporterInitError},
    spans_metrics::TelemetryMetricsCollector,
    text_map_propagator::{inject_sampling_for, inject_trace_state_for, DatadogExtractData},
};
use opentelemetry::{
    baggage::BaggageExt as _,
    global::ObjectSafeSpan,
    trace::{SpanContext, TraceContextExt, TraceState},
    Key, KeyValue, SpanId, TraceFlags, TraceId,
};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::{error::OTelSdkError, trace::SpanData};

#[derive(Debug)]
struct Trace {
    local_root_span_id: [u8; 8],
    /// Root span will always be the first span in this vector if it is present
    finished_spans: Vec<SpanData>,
    open_span_count: usize,

    propagation_data: TracePropagationData,
}

#[derive(Debug, Clone)]
pub(crate) struct TracePropagationData {
    pub sampling_decision: SamplingDecision,
    pub origin: Option<String>,
    pub tags: Option<HashMap<String, String>>,
    pub ot: Option<String>,
    /// If the `ot` field was were inherited from the upstream context
    pub inherited_ot: bool,
}

const EMPTY_PROPAGATION_DATA: TracePropagationData = TracePropagationData {
    origin: None,
    sampling_decision: SamplingDecision {
        priority: None,
        mechanism: None,
    },
    tags: None,
    ot: None,
    inherited_ot: false,
};

impl Default for TracePropagationData {
    fn default() -> Self {
        EMPTY_PROPAGATION_DATA
    }
}

#[derive(Debug)]
struct InnerTraceRegistry {
    registry: BHashMap<[u8; 16], Trace>,
    metrics: TraceRegistryMetrics,
    config: Arc<Config>,
}

pub(crate) enum RegisterTracePropagationResult {
    Existing(SamplingDecision),
    New,
}

impl InnerTraceRegistry {
    fn register_local_root_trace_propagation_data(
        &mut self,
        trace_id: [u8; 16],
        propagation_data: TracePropagationData,
    ) -> RegisterTracePropagationResult {
        match self.registry.entry(trace_id) {
            hash_map::Entry::Occupied(mut occupied_entry) => {
                if occupied_entry
                    .get()
                    .propagation_data
                    .sampling_decision
                    .priority
                    .is_some()
                {
                    RegisterTracePropagationResult::Existing(
                        occupied_entry.get().propagation_data.sampling_decision,
                    )
                } else {
                    let trace = occupied_entry.get_mut();
                    trace.propagation_data = propagation_data;
                    RegisterTracePropagationResult::New
                }
            }
            hash_map::Entry::Vacant(vacant_entry) => {
                vacant_entry.insert(Trace {
                    local_root_span_id: [0; 8], /* This will be set when the first span is
                                                 * registered */
                    finished_spans: Vec::new(),
                    // We set the open span count to 1 to take into account the local root span
                    // then once we register it, we don't actually increment the open span count
                    // We have to do this because the tracing-otel bridge doesn't actually
                    // materialize spans until they are closed.
                    // Which means that if we don't consider the local root span as "opened" when we
                    // register it's propagation data, then child spans might be
                    // sent flushed prematurely
                    open_span_count: 1,
                    propagation_data,
                });
                self.metrics.trace_segments_created += 1;
                self.metrics.spans_created += 1;
                RegisterTracePropagationResult::New
            }
        }
    }

    /// Set the root span ID for a given trace ID.
    ///
    /// This should be paired, after a call to `register_local_root_trace_propagation_data`
    ///
    /// If the trace already has another local root, e.g. a service that receives a request
    /// it sent itself, the new span is a nested local root of the same trace: it is counted as
    /// an open span of the trace, so the trace is only flushed once both roots are finished.
    fn register_local_root_span(&mut self, trace_id: [u8; 16], root_span_id: [u8; 8]) {
        let trace = self.registry.entry(trace_id).or_insert_with(|| Trace {
            local_root_span_id: [0; 8], // This will be set when the first span is registered
            finished_spans: Vec::new(),
            open_span_count: 1,
            propagation_data: EMPTY_PROPAGATION_DATA,
        });
        if trace.local_root_span_id == [0; 8] {
            trace.local_root_span_id = root_span_id;
        } else if trace.local_root_span_id != root_span_id {
            trace.open_span_count += 1;
            self.metrics.spans_created += 1;
            dd_debug!(
                "TraceRegistry.register_local_root_span: trace with trace_id={:?} already has a root span registered with root_span_id={:?}. Registering root_span_id={:?} as a nested local root",
                trace_id,
                trace.local_root_span_id,
                root_span_id
            );
        }
    }

    /// Look up the local root span ID for a given trace ID, if it has been registered.
    ///
    /// Returns `None` if the trace is unknown or its root span ID has not been set yet (the
    /// sentinel `[0; 8]` value).
    #[cfg(all(target_os = "linux", feature = "otel-thread-ctx"))]
    fn get_local_root_span_id(&self, trace_id: &[u8; 16]) -> Option<[u8; 8]> {
        let trace = self.registry.get(trace_id)?;
        (trace.local_root_span_id != [0u8; 8]).then_some(trace.local_root_span_id)
    }

    /// Register a new trace with the given trace ID and span ID.
    /// If the trace is already registered, increment the open span count.
    /// If the trace is not registered, create a new entry with the given trace ID
    fn register_span(
        &mut self,
        trace_id: [u8; 16],
        span_id: [u8; 8],
        propagation_data: TracePropagationData,
    ) {
        self.registry
            .entry(trace_id)
            .or_insert_with(|| {
                self.metrics.trace_segments_created += 1;
                Trace {
                    local_root_span_id: span_id,
                    finished_spans: Vec::new(),
                    open_span_count: 0,
                    propagation_data,
                }
            })
            .open_span_count += 1;
        self.metrics.spans_created += 1;
    }

    /// Finish a span with the given trace ID and span data.
    /// If the trace is finished (i.e., all spans are finished), return the full trace chunk.
    /// Otherwise, return None.
    ///
    /// This function tries to maintain the invariant that the first span of the trace chunk should
    /// be the local root span, since it makes processing latter easier.
    /// If the root span is not the first span, it will be swapped with the first span.
    ///
    /// # Bounding memory usage
    ///
    /// If partial flushing in not enabled traces with unfinished spans are kept forever in memory.
    /// This lead to unbounded memory usage, if new spans keep getting added to the trace.
    ///
    /// Otherwise we flush partial trace chunks when then contain more than the configured minimum
    /// count of spans
    fn finish_span(&mut self, trace_id: [u8; 16], span_data: SpanData) -> Option<Trace> {
        self.metrics.spans_finished += 1;
        if let hash_map::Entry::Occupied(mut slot) = self.registry.entry(trace_id) {
            let trace = slot.get_mut();
            let span = if !trace.finished_spans.is_empty()
                && span_data.span_context.span_id().to_bytes() == trace.local_root_span_id
            {
                std::mem::replace(&mut trace.finished_spans[0], span_data)
            } else {
                span_data
            };

            // Reserve enough space to store all currently open spans in the chunk,
            trace.finished_spans.reserve(trace.open_span_count);
            trace.finished_spans.push(span);

            trace.open_span_count = trace.open_span_count.saturating_sub(1);
            let partial_flush = self.config.trace_partial_flush_enabled()
                && trace.finished_spans.len() >= self.config.trace_partial_flush_min_spans();
            if partial_flush {
                self.metrics.trace_partial_flush_count += 1;
                let trace = Trace {
                    local_root_span_id: trace.local_root_span_id,
                    finished_spans: std::mem::take(&mut trace.finished_spans),
                    open_span_count: trace.open_span_count,
                    propagation_data: trace.propagation_data.clone(),
                };
                Some(trace)
            } else if trace.open_span_count == 0 {
                let trace = slot.remove();
                self.metrics.trace_segments_closed += 1;
                Some(trace)
            } else {
                None
            }
        } else {
            // if we somehow don't have the trace registered, we just flush the span...
            self.metrics.trace_segments_created += 1;
            self.metrics.trace_segments_closed += 1;

            dd_debug!(
                "TraceRegistry.finish_span: trace with trace_id={:?} has a finished span span_id={:?}, but hasn't been registered first. This is probably a bug.",
                u128::from_be_bytes(trace_id),
                u64::from_be_bytes(span_data.span_context.span_id().to_bytes())

            );
            Some(Trace {
                local_root_span_id: span_data.span_context.span_id().to_bytes(),
                finished_spans: vec![span_data],
                open_span_count: 0,
                propagation_data: EMPTY_PROPAGATION_DATA,
            })
        }
    }

    fn get_trace_propagation_data(&self, trace_id: [u8; 16]) -> Option<&TracePropagationData> {
        self.registry
            .get(&trace_id)
            .map(|trace| &trace.propagation_data)
    }

    fn get_metrics(&mut self) -> TraceRegistryMetrics {
        std::mem::take(&mut self.metrics)
    }
}

const TRACE_REGISTRY_SHARDS: usize = 64;

#[repr(align(128))]
#[derive(Debug, Clone)]
struct CachePadded<T>(T);

#[derive(Clone, Debug)]
/// A registry of traces that are currently running
///
/// This registry maintains the following information:
/// - The root span ID of the trace
/// - The finished spans of the trace
/// - The number of open spans in the trace
/// - The sampling decision of the trace
pub struct TraceRegistry {
    // Example:
    // inner: Arc<[CacheAligned<RwLock<InnerTraceRegistry>>; N]>;
    // to access a trace we do inner[hash(trace_id) % N].read()
    inner: Arc<[CachePadded<RwLock<InnerTraceRegistry>>; TRACE_REGISTRY_SHARDS]>,
    hasher: foldhash::fast::RandomState,
}

impl TraceRegistry {
    /// Creates a new trace registry.
    ///
    /// The registry uses sharding to minimize lock contention when multiple threads
    /// are creating and finishing spans concurrently.
    pub fn new(config: Arc<Config>) -> Self {
        Self {
            inner: Arc::new(std::array::from_fn(|_| {
                CachePadded(RwLock::new(InnerTraceRegistry {
                    registry: BHashMap::new(),
                    metrics: TraceRegistryMetrics::default(),
                    config: config.clone(),
                }))
            })),
            hasher: foldhash::fast::RandomState::default(),
        }
    }

    fn get_shard(&self, trace_id: [u8; 16]) -> &RwLock<InnerTraceRegistry> {
        use std::hash::BuildHasher;
        let hash = self.hasher.hash_one(u128::from_ne_bytes(trace_id));
        let shard = hash as usize % TRACE_REGISTRY_SHARDS;
        &self.inner[shard].0
    }

    /// Register the trace propagation data for a given trace ID
    /// This increases the open span count for the trace by 1, but does not set the root span ID.
    /// You will then need to call `register_local_root_span` to set the root span ID
    ///
    /// If the trace is already registered with a non None sampling decision,
    /// it will return the existing sampling decision instead
    #[allow(private_interfaces)]
    pub fn register_local_root_trace_propagation_data(
        &self,
        trace_id: [u8; 16],
        propagation_data: TracePropagationData,
    ) -> RegisterTracePropagationResult {
        let mut inner = self
            .get_shard(trace_id)
            .write()
            .expect("Failed to acquire lock on trace registry");
        inner.register_local_root_trace_propagation_data(trace_id, propagation_data)
    }

    /// Set the root span ID for a given trace ID.
    /// This will also increment the open span count for the trace.
    /// If the trace is already registered, it will ignore the new root span ID and log a warning.
    pub fn register_local_root_span(&self, trace_id: [u8; 16], root_span_id: [u8; 8]) {
        let mut inner = self
            .get_shard(trace_id)
            .write()
            .expect("Failed to acquire lock on trace registry");
        inner.register_local_root_span(trace_id, root_span_id);
    }

    /// Look up the local root span ID for a given trace ID.
    ///
    /// Returns `None` if the trace is unknown or its root span ID has not been set yet.
    #[cfg(all(target_os = "linux", feature = "otel-thread-ctx"))]
    pub(crate) fn get_local_root_span_id(&self, trace_id: [u8; 16]) -> Option<[u8; 8]> {
        self.get_shard(trace_id)
            .read()
            .expect("Failed to acquire lock on trace registry")
            .get_local_root_span_id(&trace_id)
    }

    /// Register a new span with the given trace ID and span ID.
    #[allow(private_interfaces)]
    pub fn register_span(
        &self,
        trace_id: [u8; 16],
        span_id: [u8; 8],
        propagation_data: TracePropagationData,
    ) {
        let mut inner = self
            .get_shard(trace_id)
            .write()
            .expect("Failed to acquire lock on trace registry");
        inner.register_span(trace_id, span_id, propagation_data);
    }

    /// Finish a span with the given trace ID and span data.
    /// If the trace is finished (i.e., all spans are finished), return the full trace chunk to
    /// flush
    fn finish_span(&self, trace_id: [u8; 16], span_data: SpanData) -> Option<Trace> {
        let mut inner = self
            .get_shard(trace_id)
            .write()
            .expect("Failed to acquire lock on trace registry");
        inner.finish_span(trace_id, span_data)
    }

    /// Retrieves the trace propagation data for a given trace ID.
    ///
    /// Returns the sampling decision, origin, and internal tags when the trace is registered.
    #[allow(private_interfaces)]
    pub fn get_trace_propagation_data(&self, trace_id: [u8; 16]) -> Option<TracePropagationData> {
        let inner = self
            .get_shard(trace_id)
            .read()
            .expect("Failed to acquire lock on trace registry");

        inner.get_trace_propagation_data(trace_id).cloned()
    }

    /// Aggregates and returns metrics from all registry shards.
    ///
    /// Collects counters for spans created/finished, trace segments, and partial flushes
    /// across all shards in the registry.
    pub fn get_metrics(&self) -> TraceRegistryMetrics {
        let mut stats = TraceRegistryMetrics::default();
        for shard_idx in 0..TRACE_REGISTRY_SHARDS {
            let mut shard = self.inner[shard_idx].0.write().unwrap();
            let shard_stats = shard.get_metrics();
            stats.spans_created += shard_stats.spans_created;
            stats.spans_finished += shard_stats.spans_finished;
            stats.trace_segments_created += shard_stats.trace_segments_created;
            stats.trace_segments_closed += shard_stats.trace_segments_closed;
            stats.trace_partial_flush_count += shard_stats.trace_partial_flush_count;
        }
        stats
    }

    /// Sets the sampling decision of the trace with the given trace ID.
    /// If the trace isn't registered, the decision is ignored.
    ///
    /// The propagation state is synchronized with the manual decision, mirroring what the
    /// sampler does for non-probability decisions: reset the different propagation tags
    pub fn set_sampling_decision(&self, trace_id: [u8; 16], decision: SamplingDecision) {
        let mut inner = self
            .get_shard(trace_id)
            .write()
            .expect("Failed to acquire lock on trace registry");
        let Some(trace) = inner.registry.get_mut(&trace_id) else {
            dd_debug!(
                "TraceRegistry.set_sampling_decision: trace with trace_id={:?} isn't registered. The sampling decision will be ignored.",
                u128::from_be_bytes(trace_id)
            );
            return;
        };
        if let Some(mechanism) = decision.mechanism {
            trace.propagation_data.tags.get_or_insert_default().insert(
                SAMPLING_DECISION_MAKER_TAG_KEY.to_string(),
                mechanism.to_cow().into_owned(),
            );
        }
        // See system-tests `test_force_keep_clears_inherited_th`, and
        // `test_force_keep_forwards_inherited_rv`.
        // When the `ot` member was inherited, its rv is forwarded
        //
        // the rv/th locally computed by a probability decision are dropped,
        // nothing was inherited to forward.
        if decision.priority.is_some() {
            if trace.propagation_data.inherited_ot {
                trace.propagation_data.ot = trace
                    .propagation_data
                    .ot
                    .take()
                    .and_then(|ot| ot_set_rv_th(Some(&ot), ot_extract_rv(&ot), None));
            } else {
                trace.propagation_data.ot =
                    ot_set_rv_th(trace.propagation_data.ot.as_deref(), None, None);
            }
        }
        trace.propagation_data.sampling_decision = decision;
    }
}

/// Metrics collected by the trace registry.
///
/// Tracks the lifecycle of spans and traces through the registry, useful for
/// monitoring and debugging trace collection behavior.
#[derive(Default, Debug)]
pub struct TraceRegistryMetrics {
    /// Number of spans created and registered in the registry.
    pub spans_created: usize,
    /// Number of spans that have finished processing.
    pub spans_finished: usize,
    /// Number of trace segments created (complete or partial traces).
    pub trace_segments_created: usize,
    /// Number of trace segments closed and sent to the exporter.
    pub trace_segments_closed: usize,
    /// Number of times traces were partially flushed before completion.
    pub trace_partial_flush_count: usize,
}

pub(crate) struct DatadogSpanProcessor {
    registry: TraceRegistry,
    span_exporter: DatadogExporter,
    resource: Arc<RwLock<Resource>>,
    config: Arc<Config>,
    otlp_traces: bool,
    telemetry_user: Mutex<Option<TelemetryUser<'static>>>,
}

impl std::fmt::Debug for DatadogSpanProcessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatadogSpanProcessor").finish()
    }
}

impl DatadogSpanProcessor {
    #[allow(clippy::type_complexity)]
    pub(crate) fn new(
        config: Arc<Config>,
        registry: TraceRegistry,
        resource: Arc<RwLock<Resource>>,
        agent_response_handler: Option<Box<dyn for<'a> Fn(&'a str) + Send + Sync>>,
    ) -> Result<Self, DatadogExporterInitError> {
        // The exporter owns the shared runtime and builds it on its own dedicated
        // thread (never on this caller's thread), so a failed init can't drop a
        // tokio runtime inline here — which would panic when `new` runs inside an
        // existing runtime
        let span_exporter = DatadogExporter::new(config.clone(), agent_response_handler)?;

        if config.remote_config_enabled() && config.enabled() {
            if let Err(e) =
                RemoteConfigClientWorker::start(config.clone(), span_exporter.shared_runtime())
            {
                dd_error!(
                    "RemoteConfigClientWorker.start: Failed to start remote config client: {}",
                    e
                );
            }
        }
        if config.telemetry_enabled() {
            if let Err(e) = TelemetryMetricsCollector::start(
                registry.clone(),
                span_exporter.queue_metrics(),
                span_exporter.shared_runtime(),
            ) {
                dd_error!(
                    "TelemetryMetricsCollector.start: Failed to start telemetry metrics collector: {}",
                    e
                );
            }
        }
        let telemetry_user = Mutex::new(TelemetryUser::register(&config));

        let otlp_traces = traces::enabled(&config);

        Ok(Self {
            registry,
            span_exporter,
            resource,
            config,
            otlp_traces,
            telemetry_user,
        })
    }

    /// Adds the span links recorded in the parent context's [`DatadogExtractData`] to `span`.
    /// No-op if there is no [`DatadogExtractData`] associated.
    ///
    /// These links are produced during extraction — `terminated_context` links for conflicting
    /// contexts (continue), or the `propagation_behavior_extract` link (restart). The full 128-bit
    /// linked trace ID is reconstructed from `trace_id_high` (high 64) + `trace_id` (low 64).
    ///
    /// Sampling decision, origin and propagation tags from `DatadogExtractData` are handled
    /// separately by the sampler, not here.
    fn add_remote_links(
        &self,
        span: &mut opentelemetry_sdk::trace::Span,
        parent_ctx: &opentelemetry::Context,
    ) {
        let Some(DatadogExtractData { links, .. }) = parent_ctx.get::<DatadogExtractData>() else {
            return;
        };
        for link in links {
            // Reconstruct the full 128-bit trace ID: `link.trace_id` holds the low 64 bits and
            // `link.trace_id_high` the upper 64. Casting the low bits alone would zero-extend
            // and silently drop the high bits (e.g. an incoming `_dd.p.tid`).
            let trace_id = (link.trace_id_high.unwrap_or(0) as u128) << 64 | link.trace_id as u128;
            let link_ctx = SpanContext::new(
                TraceId::from(trace_id),
                SpanId::from(link.span_id),
                TraceFlags::new(link.flags.unwrap_or_default() as u8),
                false, // TODO: dd SpanLink doesn't have the remote field...
                link.tracestate
                    .as_ref()
                    .map(|ts| TraceState::from_str(ts).unwrap_or_default())
                    .unwrap_or_default(),
            );

            let attributes = match &link.attributes {
                Some(attributes) => attributes
                    .iter()
                    .map(|(key, value)| KeyValue::new(key.clone(), value.clone()))
                    .collect(),
                None => vec![],
            };

            span.add_link(link_ctx, attributes);
        }
    }

    /// If [`Trace`] contains origin, tags or sampling_decision add them as attributes of the root
    /// span
    fn add_trace_propagation_data(&self, mut trace: Trace) -> Vec<SpanData> {
        let propagation_data = trace.propagation_data;
        if self.otlp_traces {
            replace_otlp_tracestate(&propagation_data, &mut trace.finished_spans);
        }
        let origin = propagation_data.origin.unwrap_or_default();

        for span in trace.finished_spans.iter_mut() {
            if span.span_context.span_id().to_bytes() == trace.local_root_span_id {
                if let Some(ref tags) = propagation_data.tags {
                    tags.iter().for_each(|(key, value)| {
                        span.attributes
                            .push(KeyValue::new(key.clone(), value.clone()))
                    });
                }

                // A manual decision overrides the sampler. The probability sampling rates
                // attached to the root span no longer describe how the trace was sampled, so
                // remove them
                if propagation_data.sampling_decision.mechanism == Some(mechanism::MANUAL) {
                    span.attributes.retain(|attribute| {
                        !matches!(
                            attribute.key.as_str(),
                            SAMPLING_RULE_RATE_TAG_KEY
                                | SAMPLING_AGENT_RATE_TAG_KEY
                                | RL_EFFECTIVE_RATE
                                | SAMPLING_KNUTH_RATE_TAG_KEY
                        )
                    });
                }
            }

            if !origin.is_empty() {
                span.attributes
                    .push(KeyValue::new("_dd.origin", origin.clone()));
            }

            // TODO: is this correct? What if _sampling_priority_v1 or _dd.p.dm were extracted?
            // they shouldn't be overridden
            if let Some(priority) = propagation_data.sampling_decision.priority {
                span.attributes.push(KeyValue::new(
                    "_sampling_priority_v1",
                    priority.into_i8() as i64,
                ));
            }

            if let Some(mechanism) = propagation_data.sampling_decision.mechanism {
                span.attributes.push(KeyValue::new(
                    SAMPLING_DECISION_MAKER_TAG_KEY,
                    mechanism.to_cow(),
                ));
            }
        }

        trace.finished_spans
    }
}

/// Replaces the tracestate of each span context with the full W3C tracestate that the propagator
/// injects for that span, so that OTLP export carries `dd=`, `ot=` and the other vendors.
fn replace_otlp_tracestate(propagation_data: &TracePropagationData, spans: &mut [SpanData]) {
    let Some(first_span) = spans.first() else {
        return;
    };
    let trace_id = u128::from_be_bytes(first_span.span_context.trace_id().to_bytes());
    let mut tags = propagation_data.tags.clone().unwrap_or_default();
    apply_inject_tag_rules(
        trace_id,
        inject_sampling_for(propagation_data, &first_span.span_context),
        &mut tags,
    );
    let ot = propagation_data.ot.as_deref().and_then(ot_sanitize);

    for span in spans {
        let tracestate = build_tracestate(&InjectSpanContext {
            trace_id,
            span_id: u64::from_be_bytes(span.span_context.span_id().to_bytes()),
            sampling: inject_sampling_for(propagation_data, &span.span_context),
            origin: propagation_data.origin.as_deref(),
            tags: &mut tags,
            is_remote: false,
            tracestate: inject_trace_state_for(&span.span_context),
            ot_member: ot.as_deref(),
        });
        match with_trace_state(&span.span_context, &tracestate) {
            Some(span_context) => span.span_context = span_context,
            None => dd_debug!("DatadogSpanProcessor: invalid tracestate '{tracestate}'"),
        }
    }
}

fn with_trace_state(span_context: &SpanContext, tracestate: &str) -> Option<SpanContext> {
    let trace_state = TraceState::from_str(tracestate).ok()?;
    Some(SpanContext::new(
        span_context.trace_id(),
        span_context.span_id(),
        span_context.trace_flags(),
        span_context.is_remote(),
        trace_state,
    ))
}

fn baggage_span_tags(
    baggage: &opentelemetry::baggage::Baggage,
    filter: &BaggageTagKeyFilter,
) -> Vec<KeyValue> {
    match filter {
        BaggageTagKeyFilter::Disabled => vec![],
        BaggageTagKeyFilter::All => baggage
            .iter()
            .map(|(k, (v, _))| KeyValue::new(format!("baggage.{}", k.as_str()), v.clone()))
            .collect(),
        BaggageTagKeyFilter::Keys(keys) => keys
            .iter()
            .filter_map(|key: &String| {
                let otel_key = Key::from(key.clone());
                baggage
                    .get(&otel_key)
                    .map(|value| KeyValue::new(format!("baggage.{key}"), value.clone()))
            })
            .collect(),
    }
}

impl opentelemetry_sdk::trace::SpanProcessor for DatadogSpanProcessor {
    fn on_start(
        &self,
        span: &mut opentelemetry_sdk::trace::Span,
        parent_ctx: &opentelemetry::Context,
    ) {
        // Don't check `config.enabled()` here: remote config can disable tracing after the sampler
        // made this span recording. Its `on_end` still finishes it in the registry, so registering
        // it keeps the trace's open span count balanced. Spans started while tracing is disabled
        // are dropped by the sampler and never recording.
        if !span.is_recording() || !span.span_context().is_valid() {
            return;
        }

        let trace_id = span.span_context().trace_id().to_bytes();
        let span_id = span.span_context().span_id().to_bytes();

        // If the parent context has no active span, or the active span is remote, this is the
        // local root of a trace. Register it as the local root span. Remote links from extract data
        // are applied here if present.
        // If the parent context has an active local span, we are continuing an existing trace, so
        // we register the span normally.
        let is_local_root =
            if parent_ctx.span().span_context().is_remote() || !parent_ctx.has_active_span() {
                self.add_remote_links(span, parent_ctx);
                self.registry.register_local_root_span(trace_id, span_id);
                true
            } else {
                self.registry
                    .register_span(trace_id, span_id, EMPTY_PROPAGATION_DATA);
                false
            };

        // Apply baggage tags to any root span
        if is_local_root {
            for kv in baggage_span_tags(parent_ctx.baggage(), self.config.trace_baggage_tag_keys())
            {
                span.set_attribute(kv);
            }
        }
    }

    fn on_end(&self, span: SpanData) {
        let trace_id = span.span_context.trace_id().to_bytes();

        let Some(mut trace) = self.registry.finish_span(trace_id, span) else {
            return;
        };

        if !self.config.enabled() {
            return;
        }

        if self.config.trace_partial_flush_enabled() {
            // TODO(paullgdc):
            // This is wrong, we should go over all span to find who has a different service name
            // than their parent yet this is complex to implement as there are cases
            // where we can't read the parent before finishing the child...
            // This tags only the local root as top level which is good enough in a lot of cases
            // though To make partial flushing enabled by default we should fix this
            // behaviour.
            let root_span = trace
                .finished_spans
                .iter_mut()
                .find(|s| s.span_context.span_id().to_bytes() == trace.local_root_span_id);
            if let Some(root_span) = root_span {
                root_span.attributes.push(KeyValue::new("_top_level", 1.0));
            }
        }

        // Add propagation data before exporting the trace
        let trace_chunk = self.add_trace_propagation_data(trace);
        if let Err(e) = self.span_exporter.send_chunk(trace_chunk) {
            dd_debug!(
                "DatadogSpanProcessor.on_end message='Failed to export trace chunk' error='{}'",
                exporter_error_to_otel(&e, "export_chunk_no_wait")
            );
        }
    }

    fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
        // Previously this called `DatadogExporter::force_flush`, which only notified the
        // background worker and could return while a chunk was still queued. Drain pending
        // spans (bounded by the force-flush timeout) so the export completes before returning.
        // See APMSP-3915.
        let timeout = self.config.trace_writer_force_flush_timeout();
        self.span_exporter
            .flush_and_wait(timeout)
            .map_err(|e| exporter_error_to_otel(&e, "force_flush"))
    }

    fn shutdown_with_timeout(
        &self,
        timeout: std::time::Duration,
    ) -> opentelemetry_sdk::error::OTelSdkResult {
        let deadline = std::time::Instant::now() + timeout;

        // Drain in-flight traces before triggering the runtime teardown. libdatadog's
        // `force_flush` only notifies the worker; the subsequent `shutdown_async` cancels the
        // worker biased-first, dropping any chunk it hadn't yet picked up. Waiting here is the
        // only place that can ensure the export actually completes before cancellation.
        let drain_left = deadline.saturating_duration_since(std::time::Instant::now());
        let _ = self.span_exporter.flush_and_wait(drain_left);

        // Trigger the runtime teardown. The Remote Config and telemetry-metrics
        // workers are torn down as part of the exporter's runtime shutdown
        // (`shutdown_async` stops every worker on the shared runtime), so they
        // need no separate trigger/wait.
        self.span_exporter.trigger_shutdown();
        let telemetry_last_user = self
            .telemetry_user
            .lock()
            .ok()
            .and_then(|mut user| user.take())
            .is_some_and(TelemetryUser::trigger_stop);

        // Wait for the runtime shutdown to finish, keeping in mind how much time
        // is left since the beginning of the call.
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        self.span_exporter.wait_for_shutdown(left).map_err(|e| {
            let e = match e {
                DatadogExporterError::TimedOut(_) => DatadogExporterError::TimedOut(timeout),
                _ => e,
            };
            exporter_error_to_otel(&e, "wait_for_shutdown")
        })?;

        if telemetry_last_user {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(opentelemetry_sdk::error::OTelSdkError::Timeout(timeout));
            }
            wait_telemetry_stopped(left).map_err(|e| {
                dd_debug!("DatadogSpanProcessor.shutdown_with_timeout: telemetry did not stop in time: {e}");
                opentelemetry_sdk::error::OTelSdkError::Timeout(timeout)
            })?;
        }
        Ok(())
    }

    fn set_resource(&mut self, resource: &opentelemetry_sdk::Resource) {
        let dd_resource = create_dd_resource(resource.clone(), &self.config);
        self.span_exporter.set_resource(dd_resource.clone());
        // set the shared resource in the DatadogSpanProcessor
        *self.resource.write().unwrap() = dd_resource.clone();

        // update config's service name and init telemetry once service name has been resolved
        resolve_service_name(&self.config, &dd_resource);
        init_telemetry(&self.config);
    }
}

fn exporter_error_to_otel(e: &DatadogExporterError, operation: &str) -> OTelSdkError {
    match e {
        DatadogExporterError::AlreadyClosed => OTelSdkError::AlreadyShutdown,
        DatadogExporterError::TimedOut(duration) => OTelSdkError::Timeout(*duration),
        DatadogExporterError::MutexPoisoned => OTelSdkError::InternalFailure(format!(
            "DatadogExporter.{operation}: the sender mutex was poisonned"
        )),
        DatadogExporterError::BatchFull(_) => {
            OTelSdkError::InternalFailure(format!("DatadogExporter.{operation}: unexpected error"))
        }
        DatadogExporterError::TraceExporter(e) => OTelSdkError::InternalFailure(format!(
            "DatadogExporter.{operation}: trace exporter error: {e}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        borrow::Cow,
        collections::HashMap,
        hint::black_box,
        sync::{Arc, RwLock},
        thread,
        time::Duration,
    };

    use crate::core::{
        configuration::Config,
        constants::SAMPLING_DECISION_MAKER_TAG_KEY,
        sampling::{mechanism, priority, SamplingDecision},
    };
    use opentelemetry::{
        trace::{SpanContext, TraceFlags},
        SpanId, TraceId, {Key, KeyValue, Value},
    };
    use opentelemetry_sdk::{
        trace::{SpanData, SpanEvents, SpanLinks, SpanProcessor},
        Resource,
    };

    use crate::span_processor::{
        DatadogSpanProcessor, TracePropagationData, TraceRegistry, EMPTY_PROPAGATION_DATA,
    };

    #[test]
    fn test_set_resource_from_empty_dd_config() {
        let config = Config::builder().build();

        let registry = TraceRegistry::new(Arc::new(config.clone()));
        let resource = Arc::new(RwLock::new(Resource::builder_empty().build()));

        let mut processor =
            DatadogSpanProcessor::new(Arc::new(config), registry, resource.clone(), None).unwrap();

        let otel_resource = Resource::builder()
            // .with_service_name("otel-service")
            .with_attribute(KeyValue::new("key1", "value1"))
            .build();

        processor.set_resource(&otel_resource);

        let dd_resource = resource.read().unwrap();
        assert_eq!(
            dd_resource.get(&Key::from_static_str("service.name")),
            Some(Value::String("unnamed-rust-service".into()))
        );
        assert_eq!(
            dd_resource.get(&Key::from_static_str("key1")),
            Some(Value::String("value1".into()))
        );
    }

    #[test]
    fn test_set_resource_from_dd_config() {
        let mut builder = Config::builder();
        builder.set_service("test-service".to_string());
        let config = builder.build();

        let registry = TraceRegistry::new(Arc::new(config.clone()));
        let resource = Arc::new(RwLock::new(Resource::builder_empty().build()));

        let mut processor =
            DatadogSpanProcessor::new(Arc::new(config), registry, resource.clone(), None).unwrap();

        let attributes = [KeyValue::new("key_schema", "value_schema")];

        let otel_resource = Resource::builder_empty()
            //.with_service_name("otel-service")
            .with_attribute(KeyValue::new("key1", "value1"))
            .with_schema_url(attributes, "schema_url")
            .build();

        processor.set_resource(&otel_resource);

        let dd_resource = resource.read().unwrap();
        assert_eq!(
            dd_resource.get(&Key::from_static_str("service.name")),
            Some(Value::String("test-service".into()))
        );
        assert_eq!(
            dd_resource.get(&Key::from_static_str("key1")),
            Some(Value::String("value1".into()))
        );
        assert_eq!(
            dd_resource.get(&Key::from_static_str("key_schema")),
            Some(Value::String("value_schema".into()))
        );

        assert_eq!(dd_resource.schema_url(), Some("schema_url"));
    }

    #[test]
    fn test_set_resource_empty_builder_from_dd_config() {
        let mut builder = Config::builder();
        builder.set_service("test-service".to_string());
        let config = builder.build();

        let registry = TraceRegistry::new(Arc::new(config.clone()));
        let resource = Arc::new(RwLock::new(Resource::builder_empty().build()));

        let mut processor =
            DatadogSpanProcessor::new(Arc::new(config), registry, resource.clone(), None).unwrap();

        let otel_resource = Resource::builder_empty()
            .with_attribute(KeyValue::new("key1", "value1"))
            .build();

        processor.set_resource(&otel_resource);

        let dd_resource = resource.read().unwrap();
        assert_eq!(
            dd_resource.get(&Key::from_static_str("service.name")),
            Some(Value::String("test-service".into()))
        );
        assert_eq!(
            dd_resource.get(&Key::from_static_str("key1")),
            Some(Value::String("value1".into()))
        );
    }

    #[test]
    fn test_dd_config_non_default_service() {
        let mut builder = Config::builder();
        builder.set_service("test-service".to_string());
        let config = builder.build();

        let registry = TraceRegistry::new(Arc::new(config.clone()));
        let resource = Arc::new(RwLock::new(Resource::builder_empty().build()));

        let mut processor =
            DatadogSpanProcessor::new(Arc::new(config), registry, resource.clone(), None).unwrap();

        let otel_resource = Resource::builder()
            .with_service_name("otel-service")
            .build();

        processor.set_resource(&otel_resource);

        let dd_resource = resource.read().unwrap();
        assert_eq!(
            dd_resource.get(&Key::from_static_str("service.name")),
            Some(Value::String("test-service".into()))
        );
    }

    #[test]
    fn test_dd_config_default_service() {
        let config = Config::builder().build();

        let registry = TraceRegistry::new(Arc::new(config.clone()));
        let resource = Arc::new(RwLock::new(Resource::builder_empty().build()));

        let mut processor =
            DatadogSpanProcessor::new(Arc::new(config), registry, resource.clone(), None).unwrap();

        let otel_resource = Resource::builder()
            .with_service_name("otel-service")
            .build();

        processor.set_resource(&otel_resource);

        let dd_resource = resource.read().unwrap();
        assert_eq!(
            dd_resource.get(&Key::from_static_str("service.name")),
            Some(Value::String("otel-service".into()))
        );
    }

    fn bench_trace_registry(c: &mut criterion::Criterion) {
        const ITERATIONS: u32 = 10000;
        const NUM_TRACES: usize = ITERATIONS as usize / 20;
        let mut group = c.benchmark_group("trace_registry_concurrent_access_threads");
        group
            .warm_up_time(Duration::from_millis(100))
            .measurement_time(Duration::from_millis(1000));

        for concurrency in [1, 2, 4, 8, 16, 32] {
            group
                .throughput(criterion::Throughput::Elements(
                    ITERATIONS as u64 * concurrency,
                ))
                .bench_function(
                    criterion::BenchmarkId::from_parameter(concurrency),
                    move |g| {
                        let trace_ids: Vec<_> = (0..concurrency)
                            .map(|thread| {
                                std::array::from_fn::<_, NUM_TRACES, _>(|i| {
                                    ((thread << 16 | i as u64) as u128).to_be_bytes()
                                })
                            })
                            .collect();
                        g.iter_batched_ref(
                            {
                                let trace_ids = trace_ids.clone();
                                move || {
                                    let tr: TraceRegistry =
                                        TraceRegistry::new(Arc::new(Config::builder().build()));
                                    for trace_id in trace_ids.iter().flatten() {
                                        tr.register_local_root_trace_propagation_data(
                                            *trace_id,
                                            TracePropagationData {
                                                sampling_decision: SamplingDecision {
                                                    priority: Some(priority::AUTO_KEEP),
                                                    mechanism: Some(mechanism::DEFAULT),
                                                },
                                                origin: Some("rum".to_string()),
                                                tags: Some(HashMap::from_iter([(
                                                    "dd.p.tid".to_string(),
                                                    "foobar".to_string(),
                                                )])),
                                                ot: None,
                                                inherited_ot: false,
                                            },
                                        );
                                    }
                                    tr
                                }
                            },
                            move |tr| {
                                let tr = &*tr;
                                let trace_ids = &trace_ids;
                                thread::scope(move |s| {
                                    for trace_id in trace_ids {
                                        s.spawn(move || {
                                            for _ in 0..(ITERATIONS as usize / NUM_TRACES) {
                                                for trace_id in trace_id {
                                                    black_box(tr.get_trace_propagation_data(
                                                        black_box(*trace_id),
                                                    ));
                                                }
                                            }
                                        });
                                    }
                                })
                            },
                            criterion::BatchSize::LargeInput,
                        );
                    },
                );
        }
    }

    #[test]
    fn bench() {
        // Run with
        // `cargo test --profile bench -- --nocapture bench -- <benchmark_filter>
        // Collect cli arguments

        // Interpret sequence of args `[ "...bench", "--", "[filter]" ]` as a trigger and extract
        // `filter`
        let filter = std::env::args()
            .collect::<Vec<_>>()
            .windows(3)
            .filter(|p| p.len() >= 2 && p[0].ends_with("bench") && p[1] == "--")
            .map(|s| s.get(2).unwrap_or(&"".to_string()).clone())
            .next();

        let filter = match filter {
            None => return,
            Some(f) => f,
        };

        let mut criterion = criterion::Criterion::default()
            .with_output_color(true)
            .with_filter(&filter);
        bench_trace_registry(&mut criterion);

        criterion.final_summary();
    }

    #[test]
    fn test_span_started_while_remotely_disabled_keeps_parent_trace_open() {
        use opentelemetry::trace::{Span, TraceContextExt, Tracer, TracerProvider};

        let config = Arc::new(Config::builder().build());
        let registry = TraceRegistry::new(config.clone());
        let resource = Arc::new(RwLock::new(Resource::builder_empty().build()));
        let processor =
            DatadogSpanProcessor::new(config.clone(), registry.clone(), resource, None).unwrap();
        // The SDK's default sampler keeps the child recording, as if it was sampled just before
        // remote config disabled tracing
        let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
            .with_span_processor(processor)
            .build();
        let tracer = provider.tracer("test");

        let parent = tracer.start("parent");
        let trace_id = parent.span_context().trace_id().to_bytes();
        let parent_cx = opentelemetry::Context::current_with_span(parent);

        config.set_tracing_enabled_from_remote(false, Some("rc-disable".to_string()));
        let mut child = tracer.start_with_context("child", &parent_cx);
        child.end();
        config.set_tracing_enabled_from_remote(true, Some("rc-enable".to_string()));

        assert!(
            registry.get_trace_propagation_data(trace_id).is_some(),
            "The parent's trace should still be registered after the child ends"
        );
        let stats = registry.get_metrics();
        assert_eq!(stats.spans_finished, 1);
        assert_eq!(stats.trace_segments_closed, 0);
    }

    #[test]
    fn test_set_sampling_decision_syncs_propagation_state() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));
        let trace_id = [42u8; 16];

        // Simulate a local root whose initial decision came from the sampler: a decision-maker
        // tag for the sampler's mechanism and a probability rv/th pair in the `ot` member.
        // Nothing was inherited from an upstream context.
        registry.register_local_root_trace_propagation_data(
            trace_id,
            TracePropagationData {
                sampling_decision: SamplingDecision {
                    priority: Some(priority::AUTO_REJECT),
                    mechanism: Some(mechanism::DEFAULT),
                },
                origin: None,
                tags: Some(HashMap::from([(
                    SAMPLING_DECISION_MAKER_TAG_KEY.to_string(),
                    mechanism::DEFAULT.to_cow().into_owned(),
                )])),
                ot: Some("rv:65cd67504a538e;th:e6666666666666".to_string()),
                inherited_ot: false,
            },
        );

        registry.set_sampling_decision(
            trace_id,
            SamplingDecision {
                priority: Some(priority::USER_KEEP),
                mechanism: Some(mechanism::MANUAL),
            },
        );

        let propagation_data = registry
            .get_trace_propagation_data(trace_id)
            .expect("the trace should still be registered");
        assert_eq!(
            propagation_data.sampling_decision.priority,
            Some(priority::USER_KEEP)
        );
        assert_eq!(
            propagation_data
                .tags
                .as_ref()
                .and_then(|tags| tags.get(SAMPLING_DECISION_MAKER_TAG_KEY)),
            Some(&"-4".to_string()),
            "the decision-maker tag must be updated with the manual mechanism"
        );
        assert_eq!(
            propagation_data.ot, None,
            "a manual decision must not forward the rv/th locally computed by the sampler's \
             probability decision: nothing was inherited from an upstream context"
        );

        // A manual drop on a trace with an inherited rv forwards that rv: the local probability
        // rv/th are replaced by the inherited rv, and th is cleared (the decision no longer
        // depends on `th`).
        let dropped_trace_id = [43u8; 16];
        registry.register_local_root_trace_propagation_data(
            dropped_trace_id,
            TracePropagationData {
                sampling_decision: SamplingDecision {
                    priority: Some(priority::AUTO_KEEP),
                    mechanism: Some(mechanism::DEFAULT),
                },
                origin: None,
                tags: Some(HashMap::from([(
                    SAMPLING_DECISION_MAKER_TAG_KEY.to_string(),
                    mechanism::DEFAULT.to_cow().into_owned(),
                )])),
                ot: Some("rv:65cd67504a538e;th:e6666666666666".to_string()),
                // The rv comes from the upstream `ot` member, not from a local probability
                // decision: it must be forwarded by the manual decision.
                inherited_ot: true,
            },
        );
        registry.set_sampling_decision(
            dropped_trace_id,
            SamplingDecision {
                priority: Some(priority::USER_REJECT),
                mechanism: Some(mechanism::MANUAL),
            },
        );
        let dropped_ot = registry
            .get_trace_propagation_data(dropped_trace_id)
            .expect("the dropped trace should still be registered")
            .ot
            .unwrap_or_default();
        assert_eq!(
            dropped_ot, "rv:65cd67504a538e",
            "the inherited rv must be preserved on drop, got: {dropped_ot}"
        );
    }

    fn create_test_span_data(trace_id: [u8; 16], span_id: [u8; 8]) -> SpanData {
        SpanData {
            span_context: SpanContext::new(
                TraceId::from_bytes(trace_id),
                SpanId::from_bytes(span_id),
                TraceFlags::default(),
                false,
                Default::default(),
            ),
            parent_span_id: SpanId::INVALID,
            span_kind: opentelemetry::trace::SpanKind::Internal,
            name: Cow::Borrowed("test_span"),
            start_time: std::time::SystemTime::now(),
            end_time: std::time::SystemTime::now(),
            attributes: Vec::new(),
            dropped_attributes_count: 0,
            events: SpanEvents::default(),
            links: SpanLinks::default(),
            status: opentelemetry::trace::Status::Unset,
            instrumentation_scope: Default::default(),
            parent_span_is_remote: false,
        }
    }

    #[test]
    fn test_stats_single_span_trace() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));
        let trace_id = [1u8; 16];
        let span_id = [1u8; 8];

        // Register and finish a single span
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, span_id);

        let span_data = create_test_span_data(trace_id, span_id);
        registry.finish_span(trace_id, span_data);

        let stats = registry.get_metrics();
        assert_eq!(stats.spans_created, 1);
        assert_eq!(stats.spans_finished, 1);
        assert_eq!(stats.trace_segments_created, 1);
        assert_eq!(stats.trace_segments_closed, 1);
    }

    #[test]
    fn test_nested_local_root_keeps_trace_open() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));
        let trace_id = [4u8; 16];
        let root_span_id = [1u8; 8];
        let client_span_id = [2u8; 8];
        let nested_root_span_id = [3u8; 8];

        // A server span that calls its own service: the incoming request has a remote parent
        // from the same, still open, trace.
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, root_span_id);
        // Registering the same local root again doesn't count it twice
        registry.register_local_root_span(trace_id, root_span_id);
        registry.register_span(trace_id, client_span_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, nested_root_span_id);

        for span_id in [nested_root_span_id, client_span_id] {
            assert!(
                registry
                    .finish_span(trace_id, create_test_span_data(trace_id, span_id))
                    .is_none(),
                "Should not flush while the first local root is open"
            );
        }
        let trace = registry
            .finish_span(trace_id, create_test_span_data(trace_id, root_span_id))
            .expect("Should flush complete trace");

        assert_eq!(trace.finished_spans.len(), 3);
        assert_eq!(
            trace.finished_spans[0].span_context.span_id().to_bytes(),
            root_span_id
        );
        let stats = registry.get_metrics();
        assert_eq!(stats.spans_created, 3);
        assert_eq!(stats.trace_segments_created, 1);
        assert_eq!(stats.trace_segments_closed, 1);
    }

    #[test]
    fn test_stats_multiple_spans_single_trace() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));
        let trace_id = [2u8; 16];
        let root_span_id = [1u8; 8];
        let child1_span_id = [2u8; 8];
        let child2_span_id = [3u8; 8];

        // Register root span
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, root_span_id);

        // Register child spans
        registry.register_span(trace_id, child1_span_id, EMPTY_PROPAGATION_DATA);
        registry.register_span(trace_id, child2_span_id, EMPTY_PROPAGATION_DATA);

        // Finish all spans
        let root_span = create_test_span_data(trace_id, root_span_id);
        let child1_span = create_test_span_data(trace_id, child1_span_id);
        let child2_span = create_test_span_data(trace_id, child2_span_id);

        assert!(
            registry.finish_span(trace_id, child1_span).is_none(),
            "Should not flush incomplete trace"
        );
        assert!(
            registry.finish_span(trace_id, child2_span).is_none(),
            "Should not flush incomplete trace"
        );
        assert!(
            registry.finish_span(trace_id, root_span).is_some(),
            "Should flush complete trace"
        );

        let stats = registry.get_metrics();
        assert_eq!(stats.spans_created, 3);
        assert_eq!(stats.spans_finished, 3);
        assert_eq!(stats.trace_segments_created, 1);
        assert_eq!(stats.trace_segments_closed, 1);
    }

    #[test]
    fn test_stats_multiple_independent_traces() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));

        // Create 3 independent traces
        for i in 1..=3 {
            let trace_id = [i; 16];
            let span_id = [i; 8];

            registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
            registry.register_local_root_span(trace_id, span_id);

            let span_data = create_test_span_data(trace_id, span_id);
            registry.finish_span(trace_id, span_data);
        }

        let stats = registry.get_metrics();
        assert_eq!(stats.spans_created, 3, "Expected 3 spans created");
        assert_eq!(stats.spans_finished, 3, "Expected 3 spans finished");
        assert_eq!(
            stats.trace_segments_created, 3,
            "Expected 3 trace segments created"
        );
        assert_eq!(
            stats.trace_segments_closed, 3,
            "Expected 3 trace segments closed"
        );
    }

    #[test]
    fn test_stats_unfinished_trace() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));
        let trace_id = [4u8; 16];
        let root_span_id = [1u8; 8];
        let child_span_id = [2u8; 8];

        // Register root and child spans
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, root_span_id);
        registry.register_span(trace_id, child_span_id, EMPTY_PROPAGATION_DATA);

        // Only finish the root span
        let root_span = create_test_span_data(trace_id, root_span_id);
        assert!(
            registry.finish_span(trace_id, root_span).is_none(),
            "Should not flush incomplete trace"
        );

        let stats = registry.get_metrics();
        assert_eq!(stats.spans_created, 2);
        assert_eq!(stats.spans_finished, 1);
        assert_eq!(stats.trace_segments_created, 1);
        assert_eq!(stats.trace_segments_closed, 0);
    }

    #[test]
    fn test_stats_orphaned_span() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));
        let trace_id = [5u8; 16];
        let span_id = [1u8; 8];

        // Finish a span without registering it first
        let span_data = create_test_span_data(trace_id, span_id);
        assert!(
            registry.finish_span(trace_id, span_data).is_some(),
            "Should flush orphaned span immediately"
        );

        let stats = registry.get_metrics();
        assert_eq!(stats.spans_created, 0);
        assert_eq!(stats.spans_finished, 1);
        assert_eq!(stats.trace_segments_created, 1);
        assert_eq!(stats.trace_segments_closed, 1);
    }

    #[test]
    fn test_stats_reset_after_get() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));
        let trace_id = [6u8; 16];
        let span_id = [1u8; 8];

        // Create and finish a trace
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, span_id);
        let span_data = create_test_span_data(trace_id, span_id);
        registry.finish_span(trace_id, span_data);

        // Get stats (should reset them)
        let stats1 = registry.get_metrics();
        assert_eq!(stats1.spans_created, 1);

        // Get stats again (should be zero)
        let stats2 = registry.get_metrics();
        assert_eq!(stats2.spans_created, 0);
        assert_eq!(stats2.spans_finished, 0);
        assert_eq!(stats2.trace_segments_created, 0);
        assert_eq!(stats2.trace_segments_closed, 0);
    }

    #[test]
    fn test_stats_across_multiple_shards() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));

        // Create traces that will likely hit different shards
        let num_traces = 100;
        for i in 0..num_traces {
            let trace_id = (i as u128).to_be_bytes();
            let span_id = [i as u8; 8];

            registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
            registry.register_local_root_span(trace_id, span_id);

            let span_data = create_test_span_data(trace_id, span_id);
            registry.finish_span(trace_id, span_data);
        }

        let stats = registry.get_metrics();
        assert_eq!(stats.spans_created, num_traces);
        assert_eq!(stats.spans_finished, num_traces);
        assert_eq!(stats.trace_segments_created, num_traces);
        assert_eq!(stats.trace_segments_closed, num_traces);
    }

    #[test]
    fn test_stats_complex_trace_hierarchy() {
        let registry = TraceRegistry::new(Arc::new(Config::builder().build()));
        let trace_id = [7u8; 16];
        let root_span_id = [1u8; 8];

        // Register root
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, root_span_id);

        // Register 5 child spans
        for i in 2..=6 {
            let child_span_id = [i; 8];
            registry.register_span(trace_id, child_span_id, EMPTY_PROPAGATION_DATA);
        }

        // Finish all spans
        for i in 1..=6 {
            let span_id = [i; 8];
            let span_data = create_test_span_data(trace_id, span_id);
            let result = registry.finish_span(trace_id, span_data);
            if i == 6 {
                assert!(result.is_some(), "Should flush after last span");
            } else {
                assert!(
                    result.is_none(),
                    "Should not flush before all spans complete"
                );
            }
        }

        let stats = registry.get_metrics();
        assert_eq!(stats.spans_created, 6);
        assert_eq!(stats.spans_finished, 6);
        assert_eq!(stats.trace_segments_created, 1)
    }

    #[test]
    fn test_partial_flush_disabled_by_default() {
        let config = Config::builder().build();
        let registry = TraceRegistry::new(Arc::new(config));
        let trace_id = [8u8; 16];
        let root_span_id = [1u8; 8];

        // Register root span
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, root_span_id);

        // Register and finish more than default min_spans
        for i in 2..=400 {
            let child_span_id = [0, 0, 0, 0, 0, 0, (i / 256) as u8, i as u8];
            registry.register_span(trace_id, child_span_id, EMPTY_PROPAGATION_DATA);
            let span_data = create_test_span_data(trace_id, child_span_id);

            // With partial flushing disabled, no trace should be flushed until all spans are done
            let result = registry.finish_span(trace_id, span_data);
            assert!(
                result.is_none(),
                "Should not flush until all spans are done (disabled by default)"
            );
        }

        // Finish root span - now it should flush
        let root_span = create_test_span_data(trace_id, root_span_id);
        let result = registry.finish_span(trace_id, root_span);
        assert!(result.is_some(), "Should flush after all spans are done");
        let trace = result.unwrap();
        assert_eq!(trace.finished_spans.len(), 400);
        let metrics = registry.get_metrics();
        assert_eq!(metrics.trace_partial_flush_count, 0);
        assert_eq!(metrics.trace_segments_closed, 1);
    }

    #[test]
    fn test_partial_flush_enabled_min_spans() {
        let config = Config::builder()
            .set_trace_partial_flush_enabled(true)
            .set_trace_partial_flush_min_spans(10)
            .build();
        let registry = TraceRegistry::new(Arc::new(config));
        let trace_id = [9u8; 16];
        let root_span_id = [1u8; 8];

        // Register root span
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, root_span_id);

        // Register 15 child spans
        for i in 2..=16 {
            let child_span_id = [i; 8];
            registry.register_span(trace_id, child_span_id, EMPTY_PROPAGATION_DATA);
        }

        // Finish 9 spans (below threshold)
        for i in 2..=10 {
            let span_data = create_test_span_data(trace_id, [i; 8]);
            let result = registry.finish_span(trace_id, span_data);
            assert!(
                result.is_none(),
                "Should not flush until min_spans threshold is reached"
            );
        }

        // Finish the 10th span (reaches threshold)
        let span_data = create_test_span_data(trace_id, [11; 8]);
        let result = registry.finish_span(trace_id, span_data);
        assert!(
            result.is_some(),
            "Should flush when min_spans threshold is reached"
        );
        let trace = result.unwrap();
        let metrics = registry.get_metrics();
        assert_eq!(metrics.trace_partial_flush_count, 1);
        assert_eq!(metrics.trace_segments_closed, 0);

        assert_eq!(trace.finished_spans.len(), 10);
        assert_eq!(
            trace.open_span_count, 6,
            "Should have 6 open spans remaining (root + 5 children)"
        );
    }

    #[test]
    fn test_partial_flush_multiple_flushes() {
        let config = Config::builder()
            .set_trace_partial_flush_enabled(true)
            .set_trace_partial_flush_min_spans(5)
            .build();
        let registry = TraceRegistry::new(Arc::new(config));
        let trace_id = [10u8; 16];
        let root_span_id = [1u8; 8];

        // Register root span
        registry.register_local_root_trace_propagation_data(trace_id, EMPTY_PROPAGATION_DATA);
        registry.register_local_root_span(trace_id, root_span_id);

        // Register 20 child spans
        for i in 2..=21 {
            let child_span_id = [i; 8];
            registry.register_span(trace_id, child_span_id, EMPTY_PROPAGATION_DATA);
        }

        let mut total_flushed = 0;
        let mut flush_count = 0;

        // Finish all child spans
        for i in 2..=21 {
            let span_data = create_test_span_data(trace_id, [i; 8]);
            if let Some(trace) = registry.finish_span(trace_id, span_data) {
                total_flushed += trace.finished_spans.len();
                flush_count += 1;
            }
        }

        // Should have multiple partial flushes
        assert_eq!(flush_count, 4, "Should have 4 partial flushes");
        assert_eq!(total_flushed, 20, "Should have flushed all 20 child spans");
        let metrics = registry.get_metrics();
        assert_eq!(metrics.trace_partial_flush_count, 4);
        assert_eq!(metrics.trace_segments_closed, 0);

        // Finish root span - final flush
        let root_span = create_test_span_data(trace_id, root_span_id);
        let result = registry.finish_span(trace_id, root_span);
        assert!(result.is_some(), "Should flush root span");
        let trace = result.unwrap();
        assert_eq!(trace.finished_spans.len(), 1);
        assert_eq!(trace.open_span_count, 0);
        let metrics = registry.get_metrics();
        assert_eq!(
            metrics.trace_partial_flush_count, 0,
            "Last flush is a complete one"
        );
        assert_eq!(metrics.trace_segments_closed, 1);
    }

    mod otlp_tracestate_tests {
        use std::{collections::HashMap, str::FromStr, sync::Arc};

        use opentelemetry::{
            propagation::TextMapPropagator,
            trace::{SpanContext, TraceContextExt, TraceFlags, TraceState},
            Context, SpanId, TraceId,
        };
        use opentelemetry_sdk::trace::SpanData;

        use crate::{
            core::{
                configuration::Config,
                constants::SAMPLING_DECISION_MAKER_TAG_KEY,
                sampling::{mechanism, priority, SamplingDecision},
            },
            propagation::TracePropagationStyle,
            span_processor::{
                replace_otlp_tracestate, with_trace_state, DatadogSpanProcessor,
                RegisterTracePropagationResult, TracePropagationData, TraceRegistry,
                EMPTY_PROPAGATION_DATA,
            },
            text_map_propagator::DatadogPropagator,
        };

        const TRACE_ID_128: u128 = 0x0123456789abcdef_fedcba9876543210;
        const TRACE_ID_64: u128 = 0xfedcba9876543210;
        const ROOT_SPAN_ID: u64 = 0x1111;
        const CHILD_SPAN_ID: u64 = 0x2222;
        const OT_RV_TH: &str = "rv:65cd67504a538e;th:e6666666666666";
        const OT_RV: &str = "rv:65cd67504a538e";
        const TRACESTATE_KEY: &str = "tracestate";

        fn span(trace_id: u128, span_id: u64, trace_state: &str) -> SpanData {
            let mut span =
                super::create_test_span_data(trace_id.to_be_bytes(), span_id.to_be_bytes());
            span.span_context = SpanContext::new(
                TraceId::from(trace_id),
                SpanId::from(span_id),
                TraceFlags::SAMPLED,
                false,
                TraceState::from_str(trace_state).unwrap(),
            );
            span
        }

        fn propagation_data(
            priority: crate::core::sampling::SamplingPriority,
            mechanism: crate::core::sampling::SamplingMechanism,
            ot: Option<&str>,
            inherited_ot: bool,
        ) -> TracePropagationData {
            TracePropagationData {
                sampling_decision: SamplingDecision {
                    priority: Some(priority),
                    mechanism: Some(mechanism),
                },
                origin: None,
                tags: Some(HashMap::from([(
                    SAMPLING_DECISION_MAKER_TAG_KEY.to_string(),
                    mechanism.to_cow().into_owned(),
                )])),
                ot: ot.map(str::to_string),
                inherited_ot,
            }
        }

        fn replaced_trace_states(
            propagation_data: &TracePropagationData,
            mut spans: Vec<SpanData>,
        ) -> Vec<String> {
            replace_otlp_tracestate(propagation_data, &mut spans);
            spans
                .iter()
                .map(|span| span.span_context.trace_state().header())
                .collect()
        }

        /// The order of the `t.*` tags inside `dd=` follows a `HashMap` iteration order, so each
        /// member is compared as a sorted list of its `;` separated parts.
        fn normalized(tracestate: &str) -> Vec<Vec<&str>> {
            tracestate
                .split(',')
                .map(|member| {
                    let mut parts: Vec<_> = member.split(';').collect();
                    parts.sort_unstable();
                    parts
                })
                .collect()
        }

        fn header_tracestate(
            config: &Arc<Config>,
            registry: &TraceRegistry,
            span_context: &SpanContext,
        ) -> String {
            let propagator = DatadogPropagator::new(config.clone(), registry.clone());
            let cx = Context::new().with_remote_span_context(span_context.clone());
            let mut carrier = HashMap::new();
            propagator.inject_context(&cx, &mut carrier);
            carrier.remove(TRACESTATE_KEY).unwrap_or_default()
        }

        #[test]
        fn local_probability_decision_carries_rv_and_th() {
            let data = propagation_data(
                priority::AUTO_KEEP,
                mechanism::DEFAULT,
                Some(OT_RV_TH),
                false,
            );

            let states = replaced_trace_states(
                &data,
                vec![
                    span(TRACE_ID_64, ROOT_SPAN_ID, ""),
                    span(TRACE_ID_64, CHILD_SPAN_ID, ""),
                ],
            );

            assert_eq!(
                states,
                [
                    "dd=s:1;p:0000000000001111;t.dm:-0,ot=rv:65cd67504a538e;th:e6666666666666",
                    "dd=s:1;p:0000000000002222;t.dm:-0,ot=rv:65cd67504a538e;th:e6666666666666",
                ]
            );
        }

        #[test]
        fn inherited_ot_is_forwarded_with_other_vendors() {
            let data = propagation_data(
                priority::AUTO_KEEP,
                mechanism::DEFAULT,
                Some(OT_RV_TH),
                true,
            );
            let inherited = format!("dd=s:2,ot={OT_RV_TH},vendor=value,other=state");

            let state_128 =
                replaced_trace_states(&data, vec![span(TRACE_ID_128, ROOT_SPAN_ID, &inherited)]);
            let state_64 =
                replaced_trace_states(&data, vec![span(TRACE_ID_64, ROOT_SPAN_ID, &inherited)]);

            assert_eq!(
                normalized(&state_128[0]),
                normalized(&format!(
                    "dd=s:1;p:0000000000001111;t.dm:-0;t.tid:0123456789abcdef,ot={OT_RV_TH},vendor=value,other=state"
                ))
            );
            assert_eq!(
                state_64[0],
                format!("dd=s:1;p:0000000000001111;t.dm:-0,ot={OT_RV_TH},vendor=value,other=state")
            );
        }

        #[test]
        fn non_probability_decision_keeps_rv_and_drops_th() {
            let data = propagation_data(priority::AUTO_KEEP, mechanism::DEFAULT, Some(OT_RV), true);
            let inherited = format!("vendor=a,ot={OT_RV_TH},vendor2=b");

            let states =
                replaced_trace_states(&data, vec![span(TRACE_ID_64, ROOT_SPAN_ID, &inherited)]);

            assert_eq!(
                states,
                [format!(
                    "dd=s:1;p:0000000000001111;t.dm:-0,ot={OT_RV},vendor=a,vendor2=b"
                )]
            );
        }

        #[test]
        fn manual_decision_drops_th_and_local_ot() {
            for manual_priority in [priority::USER_KEEP, priority::USER_REJECT] {
                let registry = TraceRegistry::new(Arc::new(Config::builder().build()));
                let inherited_trace_id = [1u8; 16];
                let local_trace_id = [2u8; 16];
                for (trace_id, inherited_ot) in
                    [(inherited_trace_id, true), (local_trace_id, false)]
                {
                    registry.register_local_root_trace_propagation_data(
                        trace_id,
                        propagation_data(
                            priority::AUTO_KEEP,
                            mechanism::DEFAULT,
                            Some(OT_RV_TH),
                            inherited_ot,
                        ),
                    );
                    registry.set_sampling_decision(
                        trace_id,
                        SamplingDecision {
                            priority: Some(manual_priority),
                            mechanism: Some(mechanism::MANUAL),
                        },
                    );
                }

                let inherited_states = replaced_trace_states(
                    &registry
                        .get_trace_propagation_data(inherited_trace_id)
                        .unwrap(),
                    vec![span(
                        u128::from_be_bytes(inherited_trace_id),
                        ROOT_SPAN_ID,
                        &format!("ot={OT_RV_TH}"),
                    )],
                );
                let local_states = replaced_trace_states(
                    &registry.get_trace_propagation_data(local_trace_id).unwrap(),
                    vec![span(u128::from_be_bytes(local_trace_id), ROOT_SPAN_ID, "")],
                );

                assert!(
                    inherited_states[0].ends_with(&format!(",ot={OT_RV}")),
                    "{}",
                    inherited_states[0]
                );
                assert!(!local_states[0].contains("ot="), "{}", local_states[0]);
            }
        }

        #[test]
        fn every_partial_flush_chunk_is_replaced() {
            let config = Config::builder()
                .set_trace_partial_flush_enabled(true)
                .set_trace_partial_flush_min_spans(2)
                .build();
            let registry = TraceRegistry::new(Arc::new(config));
            let trace_id = TRACE_ID_64.to_be_bytes();
            let data = propagation_data(
                priority::AUTO_KEEP,
                mechanism::DEFAULT,
                Some(OT_RV_TH),
                false,
            );
            registry.register_local_root_trace_propagation_data(trace_id, data);
            registry.register_local_root_span(trace_id, ROOT_SPAN_ID.to_be_bytes());
            for span_id in 2..=5u64 {
                registry.register_span(trace_id, span_id.to_be_bytes(), EMPTY_PROPAGATION_DATA);
            }

            let mut chunks = (2..=5u64)
                .filter_map(|span_id| {
                    registry.finish_span(trace_id, span(TRACE_ID_64, span_id, ""))
                })
                .collect::<Vec<_>>();
            chunks.extend(registry.finish_span(trace_id, span(TRACE_ID_64, ROOT_SPAN_ID, "")));

            assert!(chunks.len() >= 2, "expected several chunks");
            for mut chunk in chunks {
                replace_otlp_tracestate(&chunk.propagation_data, &mut chunk.finished_spans);
                for span in &chunk.finished_spans {
                    let state = span.span_context.trace_state().header();
                    assert!(state.starts_with("dd=s:1;p:"), "{state}");
                    assert!(state.ends_with(&format!(",ot={OT_RV_TH}")), "{state}");
                }
            }
        }

        #[test]
        fn replaced_tracestate_equals_the_default_style_header() {
            let config = Arc::new(Config::builder().build());
            let manual_keep = SamplingDecision {
                priority: Some(priority::USER_KEEP),
                mechanism: Some(mechanism::MANUAL),
            };
            let cases = [
                (TRACE_ID_128, "", false, None),
                (TRACE_ID_64, "", false, None),
                (TRACE_ID_128, "vendor=value,other=state", false, None),
                (
                    TRACE_ID_64,
                    &format!("ot={OT_RV_TH},vendor=value"),
                    true,
                    None,
                ),
                (TRACE_ID_128, "vendor=value", false, Some(manual_keep)),
            ];

            for (index, (trace_id, trace_state, inherited_ot, manual)) in cases.iter().enumerate() {
                let bytes = trace_id.to_be_bytes();
                let data = propagation_data(
                    priority::AUTO_KEEP,
                    mechanism::DEFAULT,
                    Some(OT_RV_TH),
                    *inherited_ot,
                );
                let registry = TraceRegistry::new(config.clone());
                assert!(matches!(
                    registry.register_local_root_trace_propagation_data(bytes, data),
                    RegisterTracePropagationResult::New
                ));
                if let Some(manual) = manual {
                    registry.set_sampling_decision(bytes, *manual);
                }
                let span_id = 0x1000 + index as u64;
                let mut spans = vec![span(*trace_id, span_id, trace_state)];
                let header = header_tracestate(&config, &registry, &spans[0].span_context);

                replace_otlp_tracestate(
                    &registry.get_trace_propagation_data(bytes).unwrap(),
                    &mut spans,
                );

                assert_eq!(
                    normalized(&spans[0].span_context.trace_state().header()),
                    normalized(&header),
                    "case {index}"
                );
                assert_eq!(
                    spans[0].span_context.span_id(),
                    SpanId::from(span_id),
                    "case {index}"
                );
            }
        }

        #[test]
        fn invalid_tracestate_is_rejected() {
            let span_context = span(TRACE_ID_64, ROOT_SPAN_ID, "").span_context;

            assert!(with_trace_state(&span_context, "invalid").is_none());
            assert!(with_trace_state(&span_context, "dd=s:1").is_some());
        }

        #[test]
        fn replacement_keeps_ids_and_flags() {
            let data = propagation_data(priority::AUTO_KEEP, mechanism::DEFAULT, None, false);
            let mut spans = vec![span(TRACE_ID_128, ROOT_SPAN_ID, "")];

            replace_otlp_tracestate(&data, &mut spans);

            let span_context = &spans[0].span_context;
            assert_eq!(span_context.trace_id(), TraceId::from(TRACE_ID_128));
            assert_eq!(span_context.span_id(), SpanId::from(ROOT_SPAN_ID));
            assert_eq!(span_context.trace_flags(), TraceFlags::SAMPLED);
            assert!(!span_context.is_remote());
        }

        #[test]
        fn otlp_mode_tracestate_is_independent_of_inject_styles() {
            const SPAN_ID: u64 = 0x1000;
            let trace_state = "vendor=value";
            let default_config = Arc::new(Config::builder().build());
            let registry = TraceRegistry::new(default_config.clone());
            let data = propagation_data(
                priority::AUTO_KEEP,
                mechanism::DEFAULT,
                Some(OT_RV_TH),
                false,
            );
            registry.register_local_root_trace_propagation_data(
                TRACE_ID_128.to_be_bytes(),
                data.clone(),
            );
            let header = header_tracestate(
                &default_config,
                &registry,
                &span(TRACE_ID_128, SPAN_ID, trace_state).span_context,
            );

            for styles in [
                vec![TracePropagationStyle::Datadog],
                vec![TracePropagationStyle::TraceContext],
            ] {
                let config = Config::builder()
                    .set_otel_traces_exporter("otlp".to_string())
                    .set_trace_propagation_style_inject(styles.clone())
                    .build();
                let processor = DatadogSpanProcessor::new(
                    Arc::new(config.clone()),
                    TraceRegistry::new(Arc::new(config)),
                    Arc::new(std::sync::RwLock::new(
                        opentelemetry_sdk::Resource::builder_empty().build(),
                    )),
                    None,
                )
                .unwrap();
                let trace = super::super::Trace {
                    local_root_span_id: SPAN_ID.to_be_bytes(),
                    finished_spans: vec![span(TRACE_ID_128, SPAN_ID, trace_state)],
                    open_span_count: 0,
                    propagation_data: data.clone(),
                };

                let spans = processor.add_trace_propagation_data(trace);

                assert_eq!(
                    normalized(&spans[0].span_context.trace_state().header()),
                    normalized(&header),
                    "{styles:?}"
                );
            }
        }

        #[test]
        fn native_mode_leaves_span_contexts_unchanged() {
            let config = Config::builder().build();
            let registry = TraceRegistry::new(Arc::new(config.clone()));
            let resource = Arc::new(std::sync::RwLock::new(
                opentelemetry_sdk::Resource::builder_empty().build(),
            ));
            let processor =
                DatadogSpanProcessor::new(Arc::new(config), registry, resource, None).unwrap();
            let original = span(TRACE_ID_64, ROOT_SPAN_ID, "vendor=value");
            let trace = super::super::Trace {
                local_root_span_id: ROOT_SPAN_ID.to_be_bytes(),
                finished_spans: vec![original.clone()],
                open_span_count: 0,
                propagation_data: propagation_data(
                    priority::AUTO_KEEP,
                    mechanism::DEFAULT,
                    Some(OT_RV_TH),
                    false,
                ),
            };

            let spans = processor.add_trace_propagation_data(trace);

            assert_eq!(spans[0].span_context, original.span_context);
            assert!(!spans[0]
                .attributes
                .iter()
                .any(|attribute| attribute.key.as_str() == TRACESTATE_KEY));
        }
    }

    mod baggage_span_tags_tests {
        use opentelemetry::{baggage::Baggage, KeyValue, Value};

        use crate::{core::configuration::BaggageTagKeyFilter, span_processor::baggage_span_tags};

        fn make_baggage(pairs: &[(&str, &str)]) -> Baggage {
            pairs
                .iter()
                .map(|(k, v)| {
                    opentelemetry::baggage::KeyValueMetadata::new(
                        k.to_string(),
                        v.to_string(),
                        opentelemetry::baggage::BaggageMetadata::default(),
                    )
                })
                .collect::<Baggage>()
        }

        fn attr(key: &str, val: &str) -> KeyValue {
            KeyValue::new(key.to_string(), val.to_string())
        }

        #[test]
        fn disabled_returns_empty() {
            let baggage = make_baggage(&[("user.id", "123"), ("session.id", "abc")]);
            let tags = baggage_span_tags(&baggage, &BaggageTagKeyFilter::Disabled);
            assert!(tags.is_empty());
        }

        #[test]
        fn wildcard_returns_all_keys() {
            let baggage = make_baggage(&[("user.id", "123"), ("region", "us-east")]);
            let mut tags = baggage_span_tags(&baggage, &BaggageTagKeyFilter::All);
            tags.sort_by(|a, b| a.key.as_str().cmp(b.key.as_str()));
            assert_eq!(tags.len(), 2);
            assert!(tags.iter().any(|kv| kv.key.as_str() == "baggage.user.id"
                && kv.value == Value::String("123".into())));
            assert!(tags.iter().any(|kv| kv.key.as_str() == "baggage.region"
                && kv.value == Value::String("us-east".into())));
        }

        #[test]
        fn specific_keys_only_matches_listed() {
            let baggage = make_baggage(&[
                ("user.id", "42"),
                ("session.id", "sess"),
                ("region", "eu-west"),
            ]);
            let filter =
                BaggageTagKeyFilter::Keys(vec!["user.id".to_string(), "session.id".to_string()]);
            let mut tags = baggage_span_tags(&baggage, &filter);
            tags.sort_by(|a, b| a.key.as_str().cmp(b.key.as_str()));
            assert_eq!(tags.len(), 2);
            assert_eq!(tags[0], attr("baggage.session.id", "sess"));
            assert_eq!(tags[1], attr("baggage.user.id", "42"));
        }

        #[test]
        fn specific_keys_missing_from_baggage_skipped() {
            let baggage = make_baggage(&[("user.id", "99")]);
            let filter =
                BaggageTagKeyFilter::Keys(vec!["user.id".to_string(), "account.id".to_string()]);
            let tags = baggage_span_tags(&baggage, &filter);
            assert_eq!(tags.len(), 1);
            assert_eq!(tags[0], attr("baggage.user.id", "99"));
        }

        #[test]
        fn keys_are_case_sensitive() {
            let baggage = make_baggage(&[("user.id", "1"), ("User.Id", "2")]);
            let filter = BaggageTagKeyFilter::Keys(vec!["user.id".to_string()]);
            let tags = baggage_span_tags(&baggage, &filter);
            assert_eq!(tags.len(), 1);
            assert_eq!(tags[0], attr("baggage.user.id", "1"));
        }

        #[test]
        fn default_filter_tags_expected_keys() {
            let baggage = make_baggage(&[
                ("user.id", "u1"),
                ("session.id", "s1"),
                ("account.id", "a1"),
                ("correlation_id", "c1"),
            ]);
            let filter = BaggageTagKeyFilter::Keys(vec![
                "user.id".to_string(),
                "session.id".to_string(),
                "account.id".to_string(),
            ]);
            let mut tags = baggage_span_tags(&baggage, &filter);
            tags.sort_by(|a, b| a.key.as_str().cmp(b.key.as_str()));
            assert_eq!(tags.len(), 3);
            assert!(tags.iter().any(|kv| kv.key.as_str() == "baggage.user.id"));
            assert!(tags
                .iter()
                .any(|kv| kv.key.as_str() == "baggage.session.id"));
            assert!(tags
                .iter()
                .any(|kv| kv.key.as_str() == "baggage.account.id"));
            assert!(!tags
                .iter()
                .any(|kv| kv.key.as_str() == "baggage.correlation_id"));
        }
    }

    mod baggage_tag_key_filter_parse_tests {
        use crate::{configuration::ConfigParser, core::configuration::BaggageTagKeyFilter};

        #[test]
        fn empty_string_is_disabled() {
            assert_eq!(
                BaggageTagKeyFilter::parse("").unwrap(),
                BaggageTagKeyFilter::Disabled
            );
        }

        #[test]
        fn whitespace_only_is_disabled() {
            assert_eq!(
                BaggageTagKeyFilter::parse("   ").unwrap(),
                BaggageTagKeyFilter::Disabled
            );
        }

        #[test]
        fn star_is_all() {
            assert_eq!(
                BaggageTagKeyFilter::parse("*").unwrap(),
                BaggageTagKeyFilter::All
            );
        }

        #[test]
        fn comma_separated_list_parsed() {
            assert_eq!(
                BaggageTagKeyFilter::parse("user.id,session.id,account.id").unwrap(),
                BaggageTagKeyFilter::Keys(vec![
                    "user.id".to_string(),
                    "session.id".to_string(),
                    "account.id".to_string(),
                ])
            );
        }

        #[test]
        fn whitespace_around_keys_trimmed() {
            assert_eq!(
                BaggageTagKeyFilter::parse(" user.id , session.id ").unwrap(),
                BaggageTagKeyFilter::Keys(vec!["user.id".to_string(), "session.id".to_string(),])
            );
        }

        #[test]
        fn comma_only_is_disabled() {
            assert_eq!(
                BaggageTagKeyFilter::parse(",").unwrap(),
                BaggageTagKeyFilter::Disabled
            );
        }

        #[test]
        fn all_commas_and_spaces_is_disabled() {
            assert_eq!(
                BaggageTagKeyFilter::parse(", ,").unwrap(),
                BaggageTagKeyFilter::Disabled
            );
        }
    }
}
