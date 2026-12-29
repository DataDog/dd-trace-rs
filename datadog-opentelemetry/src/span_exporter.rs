// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{mpsc, Arc, Mutex},
    thread,
    time::Duration,
};

use arc_swap::ArcSwap;
use libdd_capabilities_impl::NativeCapabilities;
use libdd_data_pipeline::trace_buffer::{
    BufferSpan, Export, ResponseHandler, TraceBuffer, TraceBufferConfig, TraceBufferError,
};
use libdd_data_pipeline::trace_exporter::{
    agent_response::AgentResponse, error::TraceExporterError, stats::CardinalityLimitConfig,
    TelemetryConfig, TraceExporter, TraceExporterBuilder, TraceExporterOutputFormat,
};
use libdd_data_pipeline::OtlpProtocol as LibddOtlpProtocol;
use libdd_shared_runtime::{BasicRuntime, BlockingRuntime, SharedRuntime, SharedRuntimeError};
use libdd_trace_utils::span::{span_pool::SpanPool, SpanText};
use opentelemetry::Context;
use opentelemetry_sdk::{trace::SpanData, Resource};

use crate::{
    configuration::{Config, OtlpProtocol},
    core::telemetry_session,
    ddtrace_transform,
    mappings::{CachedConfig, DdSpan, SpanStr, W3C_TRACESTATE_KEY},
    otlp_utils::traces,
};

pub use libdd_data_pipeline::trace_buffer::TraceBufferError as DatadogExporterError;

pub type QueueMetricsFetcher =
    libdd_data_pipeline::trace_buffer::QueueMetricsFetcher<Vec<BufferedSpan>>;

/// `SpanData` wrapper that approximates its in-memory size so it can be stored
/// in libdatadog's [`TraceBuffer`].
#[repr(transparent)]
#[derive(Debug)]
pub struct BufferedSpan(SpanData);

// Rough byte-size constants used to convert a `SpanData` into a value the buffer
// can sum to enforce its byte-based capacity. They do not need to be exact — they
// only feed into the buffer's drop / flush thresholds.
const FIXED_SPAN_OVERHEAD: usize = 96;
const ATTRIBUTE_ENTRY_OVERHEAD: usize = 24;
const EVENT_OVERHEAD: usize = 16;
const LINK_OVERHEAD: usize = 32;

fn attr_value_bytes(v: &opentelemetry::Value) -> usize {
    use opentelemetry::{Array, Value};
    match v {
        Value::Bool(_) => 1,
        Value::I64(_) | Value::F64(_) => 8,
        Value::String(s) => s.as_str().len(),
        Value::Array(Array::Bool(a)) => a.len(),
        Value::Array(Array::I64(a)) => a.len() * 8,
        Value::Array(Array::F64(a)) => a.len() * 8,
        Value::Array(Array::String(a)) => a.iter().map(|s| s.as_str().len()).sum(),
        _ => 0,
    }
}

/// Reinterprets a `Vec<SpanData>` as a `Vec<BufferedSpan>` without allocating or
/// moving elements, relying on `BufferedSpan` being `#[repr(transparent)]` over
/// `SpanData`.
fn wrap_span_vec(spans: Vec<SpanData>) -> Vec<BufferedSpan> {
    // SAFETY: `BufferedSpan` is `#[repr(transparent)]` over `SpanData`, so the two
    // types have identical layout, size, and alignment. `Vec` stores its elements
    // in a single contiguous allocation, so reinterpreting the buffer pointer and
    // length/capacity preserves all invariants. We must `mem::forget` the original
    // `Vec` to avoid a double-free of the underlying allocation.
    unsafe {
        let mut spans = std::mem::ManuallyDrop::new(spans);
        Vec::from_raw_parts(
            spans.as_mut_ptr() as *mut BufferedSpan,
            spans.len(),
            spans.capacity(),
        )
    }
}

impl BufferSpan for BufferedSpan {
    fn byte_size(&self) -> usize {
        let s = &self.0;
        let mut size: usize = FIXED_SPAN_OVERHEAD;
        size += s.name.len();
        for kv in &s.attributes {
            size += ATTRIBUTE_ENTRY_OVERHEAD + kv.key.as_str().len() + attr_value_bytes(&kv.value);
        }
        for event in s.events.iter() {
            size += EVENT_OVERHEAD + event.name.len();
            for kv in &event.attributes {
                size +=
                    ATTRIBUTE_ENTRY_OVERHEAD + kv.key.as_str().len() + attr_value_bytes(&kv.value);
            }
        }
        for link in s.links.iter() {
            size += LINK_OVERHEAD;
            for kv in &link.attributes {
                size +=
                    ATTRIBUTE_ENTRY_OVERHEAD + kv.key.as_str().len() + attr_value_bytes(&kv.value);
            }
        }
        size
    }
}

pub struct DatadogExporter {
    // Wrapped in `Option` so `Drop` can move them onto a dedicated std thread —
    // their drop transitively drops a `tokio::runtime::Runtime`, which panics when
    // run from inside an async context. See `Drop for DatadogExporter`.
    trace_buffer: Option<TraceBuffer<Vec<BufferedSpan>>>,
    shared_runtime: Option<Arc<BasicRuntime>>,
    otel_resource: Arc<ArcSwap<Resource>>,
    shutdown_rx: Mutex<Option<mpsc::Receiver<Result<(), SharedRuntimeError>>>>,
}

impl Drop for DatadogExporter {
    fn drop(&mut self) {
        // `tokio::runtime::Runtime::drop` calls `BlockingPool::shutdown`, which performs a
        // blocking wait. That panics when invoked from inside an async context (e.g. when a
        // `DatadogExporter` is dropped at the end of a `#[tokio::test]`). Move all owners of
        // the runtime onto a dedicated std thread so the drop runs outside any tokio context.
        let trace_buffer = self.trace_buffer.take();
        let shared_runtime = self.shared_runtime.take();
        let _ = thread::Builder::new()
            .name("datadog-trace-drop".into())
            .spawn(move || {
                drop(trace_buffer);
                drop(shared_runtime);
            });
    }
}

#[derive(Debug)]
pub enum DatadogExporterInitError {
    Runtime(SharedRuntimeError),
    TraceExporter(TraceExporterError),
    /// Failed to spawn the std thread used to drive trace-exporter construction off the caller's
    /// tokio context.
    BuildThread(std::io::Error),
}

impl std::fmt::Display for DatadogExporterInitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Runtime(e) => write!(f, "shared runtime init failed: {e}"),
            Self::TraceExporter(e) => write!(f, "trace exporter build failed: {e}"),
            Self::BuildThread(e) => write!(f, "failed to spawn builder thread: {e}"),
        }
    }
}

impl std::error::Error for DatadogExporterInitError {}

type AgentResponseHandler = Box<dyn for<'a> Fn(&'a str) + Send + Sync>;

impl DatadogExporter {
    pub fn new(
        config: Arc<Config>,
        agent_response_handler: Option<AgentResponseHandler>,
    ) -> Result<Self, DatadogExporterInitError> {
        let response_handler = build_response_handler(agent_response_handler);

        // `TraceExporterBuilder::build` drives async setup via `tokio::runtime::Runtime::block_on`,
        // which panics when called from inside an existing tokio runtime (e.g. a `#[tokio::test]`).
        // Run construction on a dedicated std thread so the builder is outside any caller context.
        //
        // The shared runtime is also built *inside* this thread (not on the caller's), so it never
        // exists on the caller's thread: neither a build failure (dropped here) nor a spawn failure
        // (no runtime created) can drop a tokio runtime inline on the caller — which would panic
        // when `new` runs inside an existing runtime.
        let (tx, rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("datadog-trace-init".into())
            .spawn(move || {
                let _ = tx.send(build_on_dedicated_thread(config, response_handler));
            })
            .map_err(DatadogExporterInitError::BuildThread)?;
        rx.recv().map_err(|_| {
            DatadogExporterInitError::Runtime(SharedRuntimeError::RuntimeUnavailable)
        })?
    }

    fn trace_buffer(&self) -> &TraceBuffer<Vec<BufferedSpan>> {
        self.trace_buffer
            .as_ref()
            .expect("trace_buffer accessed after DatadogExporter::drop")
    }

    pub(crate) fn shared_runtime(&self) -> &Arc<BasicRuntime> {
        self.shared_runtime
            .as_ref()
            .expect("shared_runtime accessed after DatadogExporter::drop")
    }

    pub fn queue_metrics(&self) -> QueueMetricsFetcher {
        self.trace_buffer().queue_metrics()
    }

    pub fn send_chunk(&self, span_data: Vec<SpanData>) -> Result<(), TraceBufferError> {
        if span_data.is_empty() {
            return Ok(());
        }
        let buffered = wrap_span_vec(span_data);
        self.trace_buffer().send_chunk(buffered)
    }

    /// Triggers a flush and blocks until every span accepted by `send_chunk` before this call
    /// has been exported (or the timeout elapses).
    pub fn flush_and_wait(&self, timeout: Duration) -> Result<(), TraceBufferError> {
        self.trace_buffer().flush_and_wait(Some(timeout))
    }

    pub fn trigger_shutdown(&self) {
        // Kick the worker to drain anything pending while the caller continues shutting other
        // subsystems down in parallel.
        let _ = self.trace_buffer().force_flush();

        let mut slot = match self.shutdown_rx.lock() {
            Ok(slot) => slot,
            Err(_) => return,
        };
        if slot.is_some() {
            return;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let rt = Arc::clone(self.shared_runtime());
        if thread::Builder::new()
            .name("datadog-trace-shutdown".into())
            .spawn(move || {
                let _ = tx.send(shutdown_basic_runtime(&rt));
            })
            .is_ok()
        {
            *slot = Some(rx);
        }
    }

    pub fn wait_for_shutdown(&self, timeout: Duration) -> Result<(), TraceBufferError> {
        let rx = self
            .shutdown_rx
            .lock()
            .map_err(|_| TraceBufferError::MutexPoisoned)?
            .take()
            .ok_or(TraceBufferError::AlreadyClosed)?;
        let runtime_result = match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(TraceBufferError::TimedOut(timeout)),
            // Shutdown thread vanished before sending — treat as an internal worker error.
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(TraceBufferError::TraceExporter(TraceExporterError::Internal(
                    libdd_data_pipeline::trace_exporter::error::InternalErrorKind::InvalidWorkerState(
                        "shutdown thread terminated unexpectedly".to_string(),
                    ),
                )))
            }
        };
        match runtime_result {
            Ok(()) => Ok(()),
            Err(SharedRuntimeError::ShutdownTimedOut(d)) => Err(TraceBufferError::TimedOut(d)),
            Err(SharedRuntimeError::LockFailed(_)) => Err(TraceBufferError::MutexPoisoned),
            Err(SharedRuntimeError::RuntimeUnavailable) => Err(TraceBufferError::AlreadyClosed),
            Err(e) => Err(TraceBufferError::TraceExporter(TraceExporterError::Internal(
                libdd_data_pipeline::trace_exporter::error::InternalErrorKind::InvalidWorkerState(
                    e.to_string(),
                ),
            ))),
        }
    }

    pub fn set_resource(&self, r: Resource) {
        self.otel_resource.store(Arc::new(r));
    }
}

impl std::fmt::Debug for DatadogExporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatadogExporter").finish()
    }
}

#[allow(clippy::type_complexity)]
fn build_response_handler(agent_response_handler: Option<AgentResponseHandler>) -> ResponseHandler {
    Box::new(move |result| match result {
        Ok(AgentResponse::Changed { body }) => {
            if let Some(handler) = agent_response_handler.as_ref() {
                handler(&body);
            }
        }
        Ok(AgentResponse::Unchanged) => {}
        Err(e) => log_trace_exporter_error(&e),
    })
}

fn build_shared_runtime() -> Result<Arc<BasicRuntime>, DatadogExporterInitError> {
    let tokio_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| DatadogExporterInitError::Runtime(SharedRuntimeError::RuntimeCreation(e)))?;
    Ok(Arc::new(BasicRuntime::from_handle(Arc::new(tokio_runtime))))
}

/// Drives trace-exporter construction on a dedicated std thread. `TraceExporterBuilder::build`
/// runs async setup through `Runtime::block_on`, which panics when called from inside an existing
/// tokio runtime — this function must therefore run on a fresh std thread.
fn build_on_dedicated_thread(
    config: Arc<Config>,
    response_handler: ResponseHandler,
) -> Result<DatadogExporter, DatadogExporterInitError> {
    let shared_runtime = build_shared_runtime()?;

    let trace_exporter = build_trace_exporter(&config, &shared_runtime)
        .map_err(DatadogExporterInitError::TraceExporter)?;

    let buffer_config = TraceBufferConfig::default()
        .synchronous_export(config.trace_writer_synchronous_write())
        .synchronous_export_timeout(Some(config.trace_writer_synchronous_timeout()))
        .max_flush_interval(config.trace_writer_max_flush_interval())
        .max_buffered_bytes(5_000_000)
        .flush_threshold_bytes(2_500_000);

    let otel_resource = Arc::new(ArcSwap::new(Arc::new(Resource::builder_empty().build())));

    let export = SpanDataExport {
        trace_exporter,
        otel_resource: Arc::clone(&otel_resource),
        cached_config: CachedConfig::new(&config),
        config: Arc::clone(&config),
        // We assume a single span is ~500 bytes.
        // The buffer buffers at most 5MB, which is 10 000 spans
        span_pool: SpanPool::with_capacity(10_000),
        otlp_resource: None,
    };

    let (trace_buffer, worker) =
        TraceBuffer::new(buffer_config, response_handler, Box::new(export));

    // `BasicRuntime` ignores `restart_on_fork`; pass `false` to make intent explicit. The worker
    // is torn down via `BasicRuntime::shutdown_async` during exporter shutdown.
    let _ = shared_runtime
        .spawn_worker(worker, false)
        .map_err(DatadogExporterInitError::Runtime)?;

    Ok(DatadogExporter {
        trace_buffer: Some(trace_buffer),
        shared_runtime: Some(shared_runtime),
        otel_resource,
        shutdown_rx: Mutex::new(None),
    })
}

fn build_trace_exporter(
    config: &Config,
    shared_runtime: &Arc<BasicRuntime>,
) -> Result<TraceExporter<NativeCapabilities, BasicRuntime>, TraceExporterError> {
    let mut builder = TraceExporterBuilder::<BasicRuntime>::new();
    builder
        .set_shared_runtime(Arc::clone(shared_runtime))
        .set_runtime_id(config.runtime_id())
        .set_url(&config.trace_agent_url())
        .set_dogstatsd_url(&config.dogstatsd_agent_url())
        .set_tracer_version(config.tracer_version())
        .set_language(config.language())
        .set_language_version(config.language_version())
        .set_language_interpreter("rustc")
        .set_service(&config.service())
        .set_output_format(TraceExporterOutputFormat::V04)
        .enable_health_metrics()
        .enable_agent_rates_payload_version();

    if config.trace_partial_flush_enabled() {
        builder.set_client_computed_top_level();
    }
    // OTLP is exclusive with the native export: no /v0.4/traces nor /v0.6/stats.
    if traces::enabled(config) {
        let protocol = traces::protocol(config);
        builder
            .set_otlp_endpoint(&traces::endpoint(config, &protocol))
            .set_otlp_protocol(match protocol {
                OtlpProtocol::Grpc => LibddOtlpProtocol::Grpc,
                OtlpProtocol::HttpProtobuf => LibddOtlpProtocol::HttpProtobuf,
                OtlpProtocol::HttpJson => LibddOtlpProtocol::HttpJson,
            })
            .set_otlp_headers(traces::headers(config))
            .set_connection_timeout(Some(otlp_connection_timeout_ms(traces::timeout(config))))
            .set_otlp_instrumentation_scope("dd-trace-rs", config.tracer_version());
    } else if config.trace_stats_computation_enabled() {
        builder.enable_stats(Duration::from_secs(10));
    }
    builder.set_stats_cardinality_limit(CardinalityLimitConfig {
        whole_key_limit: config.trace_stats_cardinality_limit(),
        resource_limit: config.trace_stats_resource_cardinality_limit(),
        http_endpoint_limit: config.trace_stats_http_endpoint_cardinality_limit(),
        peer_tags_limit: config.trace_stats_peer_tags_cardinality_limit(),
        additional_tags_limit: config.trace_stats_additional_tags_cardinality_limit(),
    });
    if config.trace_stats_computation_experimental_client_obfuscation_enabled() {
        builder.enable_client_side_stats_obfuscation();
    }
    if config.trace_report_hostname() {
        builder.set_hostname(config.hostname());
    }

    if let Some(env) = config.env() {
        builder.set_env(env);
    }
    if let Some(version) = config.version() {
        builder.set_app_version(version);
    }
    if config.telemetry_enabled() {
        builder.enable_telemetry(TelemetryConfig {
            heartbeat: (config.telemetry_heartbeat_interval() * 1000.0) as u64,
            debug_enabled: false,
        });
        builder.set_telemetry_instrumentation_sessions(
            telemetry_session::sessions_from_runtime_id(config.runtime_id()),
        );
    }

    builder.build::<NativeCapabilities>()
}

/// Tears the workers down on `shared_runtime` synchronously. Must be called from a thread that is
/// not already inside a tokio runtime — `BasicRuntime::block_on` would otherwise panic.
fn shutdown_basic_runtime(shared_runtime: &BasicRuntime) -> Result<(), SharedRuntimeError> {
    shared_runtime
        .block_on(shared_runtime.shutdown_async())
        .map_err(SharedRuntimeError::RuntimeCreation)
}

#[derive(Debug)]
struct SpanDataExport {
    trace_exporter: TraceExporter<NativeCapabilities, BasicRuntime>,
    otel_resource: Arc<ArcSwap<Resource>>,
    cached_config: CachedConfig,
    config: Arc<Config>,
    span_pool: SpanPool<SpanStr<'static>>,
    /// The resource last given to the OTLP exporter, to update it only when it changes.
    otlp_resource: Option<Arc<Resource>>,
}

impl SpanDataExport {
    /// Forwards the resource attributes and the global tags to the OTLP exporter, which puts them
    /// on the OTLP `Resource`. libdatadog keeps its own service, env, version and SDK attributes.
    fn update_otlp_resource_attributes(&mut self, resource: &Arc<Resource>) {
        let unchanged = self
            .otlp_resource
            .as_ref()
            .is_some_and(|last| Arc::ptr_eq(last, resource));
        if unchanged || !traces::enabled(&self.config) {
            return;
        }
        self.trace_exporter
            .set_otlp_resource_attributes(otlp_resource_attributes(&self.config, resource));
        self.otlp_resource = Some(Arc::clone(resource));
    }
}

/// The resource attributes as strings, with the global tags (`DD_TAGS`) taking precedence.
fn otlp_resource_attributes(config: &Config, resource: &Resource) -> BTreeMap<String, String> {
    resource
        .iter()
        .map(|(key, value)| (key.to_string(), value.as_str().into_owned()))
        .chain(
            config
                .global_tags()
                .map(|(key, value)| (key.to_string(), value.to_string())),
        )
        .collect()
}

impl Export<Vec<BufferedSpan>> for SpanDataExport {
    fn export_trace_chunks(
        &mut self,
        trace_chunks: Vec<Vec<BufferedSpan>>,
        force_flush: bool,
    ) -> Pin<
        Box<
            dyn std::future::Future<Output = Result<AgentResponse, TraceExporterError>> + Send + '_,
        >,
    > {
        // The trace buffer passes `force_flush = true` for an explicit flush (e.g. via
        // `flush_and_wait`); in that case we also drain buffered client-computed stats.
        Box::pin(async move {
            let resource = self.otel_resource.load_full();
            self.update_otlp_resource_attributes(&resource);
            let alloc = bumpalo::Bump::new();

            // SAFETY: we cast the lifetime of the pool from 'static to 'a
            // This is ok if and only if the pool respects the invariant that it zeroes any field
            // containing strings before returning the span to the pool, which means no
            // text with lifetime 'a can be converted back to a 'static lifetine.
            // This invariant is currently true, and is tested in this file in
            // `tests_span_pool_recycling_frees_string_data`
            // Spans borrowed from `alloc` are covered by the same reset: the arena
            // outlives the pooled chunks holding them.
            let span_pool: &SpanPool<SpanStr<'_>> =
                unsafe { std::mem::transmute::<&SpanPool<SpanStr<'static>>, _>(&self.span_pool) };
            let mut dd_trace_chunks = trace_chunks
                .iter()
                .map(|chunk| {
                    ddtrace_transform::otel_trace_chunk_to_dd_trace_chunk(
                        &self.cached_config,
                        chunk.iter().map(|b| &b.0),
                        &resource,
                        span_pool,
                        &alloc,
                    )
                })
                .collect::<Vec<_>>();
            if traces::enabled(&self.config) {
                dd_trace_chunks
                    .iter_mut()
                    .flatten()
                    .for_each(use_otlp_tracestate_key);
            }

            let services = dd_trace_chunks
                .iter()
                .flatten()
                .map(|s| s.service.as_str())
                .filter(|s| !s.is_empty() && *s != "otlpresourcenoservicename");
            self.config.add_extra_services(services);

            let result = if !dd_trace_chunks.is_empty() {
                let send = self
                    .trace_exporter
                    .send_trace_chunks_async(span_pool.wrap_chunks(dd_trace_chunks));
                match otlp_batch_timeout(&self.config) {
                    Some(timeout) => {
                        tokio::time::timeout(timeout, send)
                            .await
                            .unwrap_or_else(|_| {
                                Err(TraceExporterError::Io(std::io::Error::from(
                                    std::io::ErrorKind::TimedOut,
                                )))
                            })
                    }
                    None => send.await,
                }
            } else {
                Ok(AgentResponse::Unchanged)
            };

            if force_flush {
                self.trace_exporter.flush_client_side_stats_async().await;
            }
            result
        })
    }

    /// `Export::wait_ready` is the libdatadog hook called once by the trace-buffer worker before
    /// its first export. We wait here for the `/info` cache so the very first export's
    /// `check_agent_info` sees the cached response and transitions stats from `DisabledByAgent` to
    /// `Enabled`. Without it, fast tests can shut down before the info-fetcher's initial HTTP call
    /// completes, leaving stats disabled and the agent's tracestats snapshot expectations unmet.
    #[cfg(feature = "test-utils")]
    fn wait_ready(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + '_>> {
        Box::pin(async {
            self.trace_exporter
                .wait_agent_info_ready(Duration::from_secs(5))
                .await
        })
    }
}

const OTLP_TRACESTATE_KEY: &str = "tracestate";

/// An OTLP timeout of 0 means no limit; `set_connection_timeout` would turn it into an immediate
/// deadline, so it is replaced by the largest 32-bit millisecond value.
fn otlp_connection_timeout_ms(timeout: Duration) -> u64 {
    if timeout.is_zero() {
        return u64::from(u32::MAX);
    }
    timeout.as_millis() as u64
}

/// libdatadog fills the OTLP `Span.trace_state` from the `tracestate` tag, where the native
/// payload carries `w3c.tracestate`.
fn use_otlp_tracestate_key(span: &mut DdSpan<'_>) {
    if let Some(tracestate) = span
        .meta
        .remove(&SpanStr::from_static_str(W3C_TRACESTATE_KEY))
    {
        span.meta
            .insert(SpanStr::from_static_str(OTLP_TRACESTATE_KEY), tracestate);
    }
}

/// The deadline for a whole OTLP batch export, retries and backoff included: the exporter applies
/// the connection timeout to each attempt. `None` when OTLP is off or the timeout is unlimited.
fn otlp_batch_timeout(config: &Config) -> Option<Duration> {
    traces::enabled(config)
        .then(|| traces::timeout(config))
        .filter(|timeout| !timeout.is_zero())
}

#[track_caller]
fn log_trace_exporter_error(e: &TraceExporterError) {
    use libdd_data_pipeline::trace_exporter::error::{
        AgentErrorKind, InternalErrorKind, ShutdownError,
    };

    use crate::{dd_debug, dd_error};

    // Suppress OpenTelemetry log records for the duration of this call to avoid infinite recursion
    // when the error is logged generating a new log record and attempt to export it again.
    let _suppress_guard = Context::enter_telemetry_suppressed_scope();

    match e {
        // Exceptional errors
        TraceExporterError::Builder(e) => {
            dd_error!("DatadogExporter: Export error: Builder error: {}", e);
        }
        TraceExporterError::Internal(InternalErrorKind::InvalidWorkerState(state)) => {
            dd_error!(
                "DatadogExporter: Export error: Internal error: Invalid worker state: {}",
                state
            );
        }

        // Runtime errors
        TraceExporterError::Deserialization(e) => {
            dd_debug!(
                "DatadogExporter: Export error: Deserialization error: {}",
                e
            );
        }
        TraceExporterError::Io(error) => {
            dd_debug!("DatadogExporter: Export error: IO error: {}", error);
        }
        TraceExporterError::Network(e) => {
            dd_debug!("DatadogExporter: Export error: Network error: {}", e);
        }
        TraceExporterError::Request(e) => {
            dd_debug!("DatadogExporter: Export error: Request error: {}", e);
        }
        TraceExporterError::Serialization(error) => {
            dd_debug!(
                "DatadogExporter: Export error: Serialization error: {}",
                error
            );
        }
        TraceExporterError::Agent(AgentErrorKind::EmptyResponse) => {
            dd_debug!("DatadogExporter: Export error: Agent error: empty response");
        }
        TraceExporterError::Shutdown(ShutdownError::TimedOut(duration)) => {
            dd_debug!(
                "DatadogExporter: Export error: Shutdown error: timed out after {}ms",
                duration.as_millis()
            );
        }
        TraceExporterError::Telemetry(e) => {
            dd_debug!(
                "DatadogExporter: Export error: Instrumentation telemetry error: {}",
                e
            );
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::{
        core::log::test_capture::capture_at,
        log::LevelFilter,
        mappings::{DdSpan, SpanStr, W3C_TRACESTATE_KEY},
        span_exporter::{log_trace_exporter_error, use_otlp_tracestate_key, OTLP_TRACESTATE_KEY},
    };
    use libdd_data_pipeline::trace_exporter::error::{InternalErrorKind, TraceExporterError};
    use libdd_trace_utils::span::SpanText;

    #[test]
    fn export_errors_reach_non_otel_tracing_layers_while_suppressed() {
        let error = TraceExporterError::Internal(InternalErrorKind::InvalidWorkerState(
            "stopped".to_owned(),
        ));

        let events = capture_at(LevelFilter::Debug, || log_trace_exporter_error(&error));

        // The event is dispatched so non-OpenTelemetry layers can capture it. The active
        // suppression flag makes an OpenTelemetry log bridge reject the event independently.
        assert_eq!(events.len(), 1);
        assert!(events[0].suppressed);
        assert!(events[0].message.contains("Invalid worker state: stopped"));
    }

    #[test]
    fn otlp_tracestate_key_replaces_user_tracestate() {
        let mut span = DdSpan::default();
        span.meta.insert(
            SpanStr::from_static_str(OTLP_TRACESTATE_KEY),
            SpanStr::from_static_str("user"),
        );
        span.meta.insert(
            SpanStr::from_static_str(W3C_TRACESTATE_KEY),
            SpanStr::from_static_str("dd=s:1,vendor=value"),
        );

        use_otlp_tracestate_key(&mut span);

        let tracestate = span
            .meta
            .get(&SpanStr::from_static_str(OTLP_TRACESTATE_KEY))
            .map(|value| value.as_str());
        assert_eq!(tracestate, Some("dd=s:1,vendor=value"));
        assert!(!span
            .meta
            .contains_key(&SpanStr::from_static_str(W3C_TRACESTATE_KEY)));
    }
}

#[cfg(test)]
/// This test verifies that string data does not survive after having been added back to the pool
///
/// The test implements a new type implementing SpanText that counts how much string data is
/// currently alive. After pulling, initializing and returning spans to the pool, it checks the
/// invariant that
/// 1. there is a span in pool
/// 2. all of the string data associated with the span has been freed
///
/// In order to be sure that all of the fields are emptied, this test uses pattern destructuring
/// to make sure we don't miss new fields
mod tests_span_pool_recycling_frees_string_data {
    use super::*;
    use libdd_trace_model::{AttributeValue, TraceText, ValueTypes};
    use libdd_trace_utils::span::{
        v04::{AttributeAnyValue, AttributeArrayValue, Span as DdV04Span, SpanEvent, SpanLink},
        SpanText, TraceData,
    };
    use std::borrow::Cow;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static LIVE_OWNED_STRINGS: AtomicUsize = AtomicUsize::new(0);

    fn live_owned_strings() -> usize {
        LIVE_OWNED_STRINGS.load(Ordering::SeqCst)
    }

    #[derive(Debug, Eq, PartialEq, Hash)]
    struct CountingStr(Cow<'static, str>);

    impl Default for CountingStr {
        fn default() -> Self {
            Self(Cow::Borrowed(""))
        }
    }

    impl Clone for CountingStr {
        fn clone(&self) -> Self {
            if matches!(self.0, Cow::Owned(_)) {
                LIVE_OWNED_STRINGS.fetch_add(1, Ordering::SeqCst);
            }
            Self(self.0.clone())
        }
    }

    impl Drop for CountingStr {
        fn drop(&mut self) {
            if matches!(self.0, Cow::Owned(_)) {
                LIVE_OWNED_STRINGS.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    impl std::borrow::Borrow<str> for CountingStr {
        fn borrow(&self) -> &str {
            self.0.as_ref()
        }
    }

    impl serde::Serialize for CountingStr {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(self.0.as_ref())
        }
    }

    impl SpanText for CountingStr {
        fn from_static_str(value: &'static str) -> Self {
            Self(Cow::Borrowed(value))
        }

        fn from_owned(value: String) -> Self {
            LIVE_OWNED_STRINGS.fetch_add(1, Ordering::SeqCst);
            Self(Cow::Owned(value))
        }
    }

    impl TraceText for CountingStr {
        fn from_static(s: &'static str) -> Self {
            Self(Cow::Borrowed(s))
        }
    }

    impl From<String> for CountingStr {
        fn from(value: String) -> Self {
            CountingStr::from_owned(value)
        }
    }

    impl ValueTypes for CountingStr {
        type Text = CountingStr;
        type Bytes = &'static [u8];
        type Array = Vec<AttributeValue<Self>>;
        type Map = libdd_trace_utils::span::v04::VecMap<CountingStr, AttributeValue<Self>>;
    }

    impl TraceData for CountingStr {}

    fn fill_span_with_owned_strings(span: &mut DdV04Span<CountingStr>) {
        let DdV04Span {
            service,
            name,
            resource,
            r#type,
            trace_id: _,
            span_id: _,
            parent_id: _,
            start: _,
            duration: _,
            error: _,
            meta,
            metrics,
            meta_struct,
            span_links,
            span_events,
        } = span;
        *service = CountingStr::from_owned("my-service".to_owned());
        *name = CountingStr::from_owned("my-operation".to_owned());
        *resource = CountingStr::from_owned("GET /resource".to_owned());
        *r#type = CountingStr::from_owned("web".to_owned());
        meta.insert(
            CountingStr::from_owned("meta.key".to_owned()),
            CountingStr::from_owned("meta.value".to_owned()),
        );
        metrics.insert(CountingStr::from_owned("metric.key".to_owned()), 42.0);
        meta_struct.insert(
            CountingStr::from_owned("struct.key".to_owned()),
            b"struct.value".as_slice(),
        );
        *span_links = vec![SpanLink {
            tracestate: CountingStr::from_owned("tracestate".to_owned()),
            attributes: HashMap::from([(
                CountingStr::from_owned("link.key".to_owned()),
                CountingStr::from_owned("link.value".to_owned()),
            )]),
            trace_id: 1,
            trace_id_high: 0,
            span_id: 1,
            flags: 0,
        }];
        *span_events = vec![SpanEvent {
            name: CountingStr::from_owned("event.name".to_owned()),
            attributes: HashMap::from([(
                CountingStr::from_owned("event.key".to_owned()),
                AttributeAnyValue::Array(vec![AttributeArrayValue::String(
                    CountingStr::from_owned("event.value".to_owned()),
                )]),
            )]),
            time_unix_nano: 1,
        }];
    }

    #[test]
    fn owned_strings_are_released_when_spans_are_returned_to_the_pool() {
        let pool = SpanPool::<CountingStr>::with_capacity(100);
        assert_eq!(live_owned_strings(), 0, "test precondition");

        // The pool's drop policy discards ~10% of returned chunks, so retry until a chunk
        // actually makes it back into the pool.
        let mut chunk_was_recycled = false;
        while !chunk_was_recycled {
            let mut span = pool.get_span();
            fill_span_with_owned_strings(&mut span);
            assert!(
                live_owned_strings() > 0,
                "filling the span should have created owned strings"
            );

            drop(pool.wrap_chunks(vec![vec![span]]));

            // Whether the chunk is recycled or dropped by the pool's policy, every string
            // added to the span must have been released.
            assert_eq!(
                live_owned_strings(),
                0,
                "all strings added to spans must be released when spans are returned to the pool"
            );
            chunk_was_recycled = !pool.is_empty();
        }
    }
}
