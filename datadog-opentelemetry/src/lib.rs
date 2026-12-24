// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! # Datadog Opentelemetry
//!
//! This library powers [Distributed Tracing](https://docs.datadoghq.com/tracing/), metrics and logging. It provides OpenTelemetry API and SDK compatibility with Datadog-specific features and optimizations.
//!
//!
//! ## Usage
//!
//! The `datadog-opentelemetry` crate provides an easy to use override for the rust
//! opentelemetry-sdk.
//!
//! ### Installation
//!
//! Add to you Cargo.toml
//!
//! ```toml
//! datadog-opentelemetry = { version = "0.7.0" }
//! ```
//!
//! ### Creating traces, metrics and logs
//!
//! #### Tracing
//!
//! To trace functions, you can either use the `opentelemetry` crate's [API](https://docs.rs/opentelemetry/0.33.0/opentelemetry/trace/index.html) or the `tracing` crate [API](https://docs.rs/tracing/0.1.44/tracing/) with the `tracing-opentelemetry` [bridge](https://docs.rs/tracing-opentelemetry/latest/tracing_opentelemetry/).
//!
//! #### Metrics
//!
//! To collect metrics, use the `opentelemetry` crate's [Metrics API](https://docs.rs/opentelemetry/0.33.0/opentelemetry/metrics/index.html).
//! For more details, see the [Datadog OpenTelemetry Rust documentation](https://docs.datadoghq.com/opentelemetry/instrument/dd_sdks/api_support/?platform=metrics&prog_lang=rust).
//!
//! #### Logging
//!
//! * Enable with the `logs` feature of this crate
//!
//! To collect logs, you can use the [`log`](https://docs.rs/log/0.4.29/log/) crate with the `opentelemetry_appender_log`.
//! For more details, see the [Datadog OpenTelemetry Rust documentation](https://docs.datadoghq.com/opentelemetry/instrument/dd_sdks/api_support/?platform=logs&prog_lang=rust).
//!
//! ### Library initialization
//!
//! The following examples will read datadog and opentelemetry configuration from environment
//! variables and other available sources, initialize and set up the global providers for tracing,
//! logging or metrics
//!
//! #### Tracing API
//!
//! Requires
//! * [`tracing-subscriber`](https://docs.rs/tracing-subscriber/0.3.22/tracing_subscriber/)
//! * [`tracing-opentelemetry`](https://docs.rs/tracing-opentelemetry/0.34.0/tracing_opentelemetry/)
//! * [`tracing`](https://docs.rs/tracing/0.1.44/tracing/)
//!
//! ```no_run
//! use datadog_opentelemetry::opentelemetry::trace::TracerProvider;
//! use std::time::Duration;
//! use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
//!
//! // This picks up env var configuration and other datadog configuration sources
//! let tracer_provider = datadog_opentelemetry::tracing().init();
//!
//! tracing_subscriber::registry()
//!     .with(
//!         tracing_opentelemetry::layer()
//!             .with_tracer(tracer_provider.tracer("my_application_name")),
//!     )
//!     .init();
//!
//! tracer_provider
//!     .shutdown_with_timeout(Duration::from_secs(1))
//!     .expect("tracer shutdown error");
//! ```
//!
//! #### Opentelemetry trace API
//!
//! This example uses the `opentelemetry` re-export of this crate, so it needs no other dependency.
//!
//! ```no_run
//! use std::time::Duration;
//!
//! // This picks up env var configuration and other datadog configuration sources
//! let tracer_provider = datadog_opentelemetry::tracing().init();
//!
//! // Your code
//! // Now use standard OpenTelemetry APIs
//! use datadog_opentelemetry::opentelemetry::global;
//! use datadog_opentelemetry::opentelemetry::trace::Tracer;
//!
//! let tracer = global::tracer("my-service");
//! let span = tracer.start("my-operation");
//! // ... do work ...
//!
//! // Shutdown the tracer to flush the remaining data
//! tracer_provider
//!     .shutdown_with_timeout(Duration::from_secs(1))
//!     .expect("tracer shutdown error");
//! ```
//!
//! #### Opentelemetry metrics API
//!
//! Requires
//! * the `metrics` feature of this crate to be enabled
//! * [`tokio`](https://docs.rs/tokio)
//!
//! The metrics provider MUST be initialized within a tokio context
//!
//! ```rust ,no_run
//! // Initialize metrics with default configuration
//! let meter_provider = datadog_opentelemetry::metrics().init();
//!
//! // Use standard OpenTelemetry Metrics APIs
//! use datadog_opentelemetry::opentelemetry::global;
//! use datadog_opentelemetry::opentelemetry::metrics::Counter;
//! use datadog_opentelemetry::opentelemetry::KeyValue;
//!
//! let meter = global::meter("my-service");
//! let counter: Counter<u64> = meter.u64_counter("requests").build();
//! counter.add(1, &[KeyValue::new("method", "GET")]);
//!
//! // Before ending the program shutdown to flush remaining metrics
//! meter_provider.shutdown().unwrap();
//! ```
//!
//! #### Log API
//!
//! Requires
//! * the `logs` feature of this crate to be enabled
//! * [`log`](https://docs.rs/log/0.4.29/log/)
//! * [`opentelemetry-appender-log`](https://docs.rs/opentelemetry-appender-log/0.33.0/opentelemetry_appender_log/)
//! * [`tokio`](https://docs.rs/tokio)
//!
//! The logger provider MUST be initialized within a tokio context
//!
//! ```rust ,no_run
//! // Initialize logs with default configuration
//! let logger_provider = datadog_opentelemetry::logs().init();
//!
//! let otel_log_appender =
//!     opentelemetry_appender_log::OpenTelemetryLogBridge::new(&logger_provider);
//! log::set_boxed_logger(Box::new(otel_log_appender)).unwrap();
//!
//! // Before ending the program shutdown to flush remaining logs to the collector
//! logger_provider.shutdown();
//! ```
//!
//! For more details, see the [Datadog OpenTelemetry Rust documentation](https://docs.datadoghq.com/opentelemetry/instrument/api_support/rust/).
//!
//! ### Overriding the sampling decisions
//!
//! Whenever a new trace is started, the sampler decides whether this trace will be sent to the
//! intake or not. This is called a sampling decision.
//! This sampling decision is usually immutable from there and propagates to all spans in the trace.
//!
//! Using the [`datadog_telemetry_api::set_sampling_decision`] API it is possible to override
//! sampling decisions while the span is active, usually because some rare or unexpected event
//! has happened and the span has to be recorded and sent to storage, regardless of sampling
//! policies.
//!
//! This API is provided by the `datadog-telemetry-api` crate, which must be added to your
//! dependencies, with the same major version as `datadog-opentelemetry`.
//!
//! The sampling decision set on the trace takes effect immediately, and all active spans
//! in the trace will inherit it, even if they were started before the call.
//!
//! The global `set_sampling_decision` method is callable from anywhere, as long as an instance
//! of [`DatadogTelemetryHandle`]  has been installed, either with
//! [`DatadogTracingBuilder::init()`], or by calling [`datadog_telemetry_api::set_global`].
//!
//! #### Limitations
//!
//! Setting [`datadog_telemetry_api::SamplingDecision::Keep`] does not guarantee that all spans
//! of the trace will be sampled: only the currently active spans, and the spans started after
//! the call, are guaranteed. Spans closed before the call might carry the original sampling
//! decision.
//!
//! The manual decision is applied to the spans exported by the Datadog span processor and to the
//! headers injected by the Datadog propagator. It does not change the OpenTelemetry sampled flag
//! ([`opentelemetry::trace::SpanContext::is_sampled`]) of the spans already started, nor of the
//! spans started from a local parent, which inherit the flag of their parent.
//! After a manual `Keep` on a trace rejected by the sampler, these spans keep `is_sampled() ==
//! false`, and after a manual `Drop` on a trace kept by the sampler, they keep `is_sampled() ==
//! true`. Other span processors or exporters added to the tracer provider only see this original
//! flag.
//!
//! `set_sampling_decision` should be called only with spans started by an
//! [`opentelemetry_sdk::trace::SdkTracerProvider`] installed by the same
//! [`DatadogTracingBuilder::init()`] call, or returned by the same
//! [`DatadogTracingBuilder::init_local()`] call.
//!
//! * Global API
//!
//! ```rust ,no_run
//! use datadog_opentelemetry::opentelemetry::global;
//! use datadog_opentelemetry::opentelemetry::trace::{TraceContextExt, Tracer};
//!
//! global::tracer("my-service").in_span("my-operation", |cx| {
//!     datadog_telemetry_api::set_sampling_decision(
//!         cx.span().span_context(),
//!         datadog_telemetry_api::SamplingDecision::Keep,
//!     );
//! });
//! ```
//!
//! * Local API
//!
//! ```rust ,no_run
//! use datadog_opentelemetry::opentelemetry::trace::{TraceContextExt, Tracer, TracerProvider};
//! use datadog_telemetry_api::DatadogTelemetryApi;
//!
//! let datadog_opentelemetry::TracingComponents {
//!     tracer_provider,
//!     datadog_telemetry,
//!     ..
//! } = datadog_opentelemetry::tracing().init_local();
//!
//! tracer_provider
//!     .tracer("my-service")
//!     .in_span("my-operation", |cx| {
//!         datadog_telemetry.set_sampling_decision(
//!             cx.span().span_context(),
//!             datadog_telemetry_api::SamplingDecision::Keep,
//!         );
//!     });
//! ```
//!
//! ### Configuration
//!
//! Configuration can be passed either:
//!
//! * Programmatically
//!
//! ```rust ,no_run
//! use datadog_opentelemetry::configuration::Config;
//! let config = Config::builder()
//!     .set_service("my_service".to_string())
//!     .set_env("prod".to_string())
//!     .build();
//!
//! let tracer_provider = datadog_opentelemetry::tracing()
//!     .with_config(config.clone())
//!     // this also accepts options for the Opentelemetry SDK builder
//!     .with_max_attributes_per_span(64)
//!     .init();
//!
//! let metrics_provider = datadog_opentelemetry::metrics()
//!     .with_config(config.clone())
//!     .init();
//!
//! let logging_provider = datadog_opentelemetry::logs()
//!     .with_config(config.clone())
//!     .init();
//! ```
//!
//! For advanced usage and configuration information, check out [`DatadogTracingBuilder`] and
//! [`configuration::ConfigBuilder`]
//!
//!
//! * Through env variables
//!
//! ```bash
//! DD_SERVICE=my_service DD_ENV=prod cargo run
//! ```
//!
//! Configuration of the OpenTelemetry SDK TracerProviderBuilder can be done when initializing the
//! library
//!
//! ```rust
//! # #[derive(Debug)]
//! # struct MySpanProcessor;
//! #
//! # impl opentelemetry_sdk::trace::SpanProcessor for MySpanProcessor {
//! #     fn on_start(&self, span: &mut opentelemetry_sdk::trace::Span, cx: &opentelemetry::Context) {
//! #     }
//! #     fn on_end(&self, span: opentelemetry_sdk::trace::SpanData) {}
//! #     fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
//! #         Ok(())
//! #     }
//! #     fn shutdown_with_timeout(
//! #         &self,
//! #         timeout: std::time::Duration,
//! #     ) -> opentelemetry_sdk::error::OTelSdkResult {
//! #         Ok(())
//! #     }
//! #     fn set_resource(&mut self, _resource: &opentelemetry_sdk::Resource) {}
//! # }
//! #
//! // Custom otel tracer sdk options
//! datadog_opentelemetry::tracing()
//!     .with_max_attributes_per_span(64)
//!     // Custom span processor
//!     .with_span_processor(MySpanProcessor)
//!     .init();
//! ```
//!
//! ## Support
//!
//! * MSRV: 1.91.1
//!
//! * [`opentelemetry`](https://docs.rs/opentelemetry/0.33.0/opentelemetry/) version: 0.33
//! * [`tracing-opentelemetry`](https://docs.rs/tracing-opentelemetry/0.34.0/tracing_opentelemetry/)
//!   version: 0.34
//! * [`opentelemetry-appender-log`](https://docs.rs/opentelemetry-appender-log/0.33.0/opentelemetry_appender_log/)
//!   version 0.33
//! * [`log`](https://docs.rs/log/0.4.29/log/) version 0.4
//!
//! ## Features
//!
//! * `metrics` enabled the metrics provider
//! * `metrics-grpc` enabled the metrics provider, with GRPC OTLP export
//! * `metrics-http` enabled the metrics provider, with HTTP OTLP export
//! * `logs` enabled the log provider
//! * `logs-grpc` enabled the log provider, with GRPC OTLP export
//! * `logs-http` enabled the log provider, with HTTP OTLP export
//! * Experimental features
//!     * `memory-profiling` enables sampled allocation events for out-of-process profilers to
//!       collect, including live-heap (retained) tracking
//!     * `memory-profiling-alloc-only` is the same but with live-heap tracking compiled out
//!       (allocation profiling only, lower overhead).  `memory-profiling` is a superset of this
//!       feature flag so you don't need to enable both

#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub(crate) mod core;

// Public re-exports
pub use core::configuration;
pub use core::log;

/// The `opentelemetry` crate this crate is built against.
///
/// Use this re-export, or declare an `opentelemetry` dependency whose version
/// requirement lets Cargo resolve both dependencies to the same version.
/// If Cargo selects a separate crate version, its traits do not apply to the
/// types this crate returns, and its global providers do not see the ones
/// this crate installs.
///
/// ```rust,no_run
/// use datadog_opentelemetry::opentelemetry::trace::TracerProvider;
///
/// let tracer_provider = datadog_opentelemetry::tracing().init();
/// let _tracer = tracer_provider.tracer("my_application_name");
/// ```
pub use opentelemetry;
/// The `opentelemetry_sdk` crate this crate is built against.
///
/// Use this re-export (or a Cargo-compatible version) for the same reasons as
/// `datadog_opentelemetry::opentelemetry`.
pub use opentelemetry_sdk;

#[cfg(feature = "_memory-profiling")]
#[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "memory-profiling", feature = "memory-profiling-alloc-only")))
)]
pub mod memory_profiling;
#[cfg(feature = "_memory-profiling")]
#[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "memory-profiling", feature = "memory-profiling-alloc-only")))
)]
pub use memory_profiling::memory_profiling;

use libdd_sampling::mechanism;
use libdd_sampling::priority;
use libdd_sampling::SamplingDecision;

#[cfg(feature = "test-utils")]
#[allow(missing_docs)]
pub mod core_pub_hack {
    // Why are we doing this?
    //
    // As it turns out having modules exposed publicly or not depending on some features is not
    // really supported by rustdoc, and it produces weird results...
    // But we really like exposing code that should be private to benchmarks.
    // So this ugly hack is there to do exactly this
    // * We import core with a pub(crate) visibility at the top level
    // * We re-export core with a public visibility here
    // * We export this module only with test-utils
    //
    // Thus the test-utils feature is not seen by rustdoc
    pub use crate::core::*;
}

#[cfg(feature = "test-utils")]
pub mod mappings;
#[cfg(feature = "test-utils")]
pub mod propagation;
#[cfg(feature = "test-utils")]
pub mod sampler;
#[cfg(feature = "test-utils")]
pub mod sampling;
#[cfg(feature = "test-utils")]
pub mod span_processor;

#[cfg(all(feature = "_unstable_propagation", not(feature = "test-utils")))]
#[doc(hidden)]
#[allow(missing_docs)]
pub mod propagation;

#[cfg(not(feature = "test-utils"))]
pub(crate) mod mappings;
#[cfg(not(any(feature = "test-utils", feature = "_unstable_propagation")))]
pub(crate) mod propagation;
#[cfg(not(feature = "test-utils"))]
mod sampler;
#[cfg(not(feature = "test-utils"))]
pub(crate) mod sampling;
#[cfg(not(feature = "test-utils"))]
mod span_processor;

mod ddtrace_transform;
#[cfg(any(feature = "logs-grpc", feature = "logs-http", docsrs))]
mod logs_reader;
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http", docsrs))]
mod metrics_reader;
mod otlp_utils;
mod span_exporter;
mod spans_metrics;
#[cfg(any(feature = "logs-grpc", feature = "logs-http"))]
mod telemetry_logs_exporter;
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http"))]
mod telemetry_metrics_exporter;
mod test_context;
mod text_map_propagator;
#[cfg(all(target_os = "linux", feature = "otel-thread-ctx"))]
mod thread_ctx;
mod trace_id;

use std::sync::{Arc, RwLock};

use opentelemetry::{Key, KeyValue, Value};
use opentelemetry_sdk::{trace::SdkTracerProvider, Resource};
use opentelemetry_semantic_conventions::resource::{DEPLOYMENT_ENVIRONMENT_NAME, SERVICE_NAME};

use crate::{
    core::configuration::{Config, RemoteConfigUpdate},
    sampler::Sampler,
    span_processor::{DatadogSpanProcessor, TraceRegistry},
    text_map_propagator::DatadogPropagator,
};

/// Datadog telemetry handle
///
/// Gives access to the sampling decisions of the live traces managed by a tracer provider,
/// through the [`datadog_telemetry_api::DatadogTelemetryApi`] trait implemented by this type. The
/// handle is part of the [`TracingComponents`] returned by [`DatadogTracingBuilder::init_local`],
/// and installed as the process-global telemetry by [`DatadogTracingBuilder::init`].
pub struct DatadogTelemetryHandle {
    registry: TraceRegistry,
}

impl datadog_telemetry_api::DatadogTelemetryApi for DatadogTelemetryHandle {
    fn set_sampling_decision(
        &self,
        span: &opentelemetry::trace::SpanContext,
        decision: datadog_telemetry_api::SamplingDecision,
    ) {
        self.registry.set_sampling_decision(
            span.trace_id().to_bytes(),
            match decision {
                datadog_telemetry_api::SamplingDecision::Keep => SamplingDecision {
                    priority: Some(priority::USER_KEEP),
                    mechanism: Some(mechanism::MANUAL),
                },
                datadog_telemetry_api::SamplingDecision::Drop => SamplingDecision {
                    priority: Some(priority::USER_REJECT),
                    mechanism: Some(mechanism::MANUAL),
                },
            },
        );
    }

    fn decorate_test_context(&self, cx: opentelemetry::Context) -> opentelemetry::Context {
        cx.with_value(crate::text_map_propagator::DatadogExtractData {
            origin: Some("ciapp-test".to_string()),
            sampling: crate::propagation::context::Sampling {
                priority: Some(priority::AUTO_KEEP),
                mechanism: None,
            },
            ..Default::default()
        })
    }
}

#[non_exhaustive]
/// Interact with tracing through these types
///
/// * `tracer_provider` is an [`opentelemetry_sdk::trace::SdkTracerProvider`]
/// * `propagator` implements [`opentelemetry::propagation::TextMapPropagator`]
/// * `datadog_telemetry` implements [`datadog_telemetry_api::DatadogTelemetryApi`]
///
/// # Setting global context
///
/// In order not to have to propagate these components you can set them as globals
///
/// ```rust ,no_run
/// let datadog_opentelemetry::TracingComponents {
///     tracer_provider,
///     propagator,
///     datadog_telemetry,
///     ..
/// } = datadog_opentelemetry::tracing().init_local();
/// datadog_opentelemetry::opentelemetry::global::set_text_map_propagator(propagator);
/// datadog_opentelemetry::opentelemetry::global::set_tracer_provider(tracer_provider);
/// datadog_telemetry_api::set_global(datadog_telemetry);
/// ```
pub struct TracingComponents {
    /// The tracer provider producing the spans
    pub tracer_provider: SdkTracerProvider,
    /// The propagator injecting and extracting the trace context
    pub propagator: DatadogPropagator,
    /// The Datadog tracing telemetry handle
    pub datadog_telemetry: DatadogTelemetryHandle,
}

/// Builder for configuring and initializing Datadog tracing with OpenTelemetry.
pub struct DatadogTracingBuilder {
    config: Option<Config>,
    resource: Option<opentelemetry_sdk::Resource>,
    tracer_provider: opentelemetry_sdk::trace::TracerProviderBuilder,
}

impl DatadogTracingBuilder {
    /// Sets the datadog specific configuration
    ///
    /// Default: Config::builder().build()
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = Some(config);
        self
    }

    /// Sets the resource passed to the SDK. See [opentelemetry_sdk::Resource]
    ///
    /// Default: the `telemetry.sdk.*` attributes and the resource attributes of the tracer
    /// configuration (`OTEL_RESOURCE_ATTRIBUTES`, with the attributes set through
    /// `set_otel_resource_attributes` merged on top; a malformed value is discarded as a
    /// whole), with `service.name` and `deployment.environment.name` taken from the tracer
    /// configuration.
    pub fn with_resource(mut self, resource: opentelemetry_sdk::Resource) -> Self {
        self.resource = Some(resource);
        self
    }

    /// Initializes the Tracer Provider, and the Text Map Propagator and install
    /// them globally.
    ///
    /// On compatible platforms (currently Linux), [Self::init] (as opposed to [Self::init_local])
    /// automatically publishes tracer metadata to the [OTel process
    /// context](https://github.com/open-telemetry/opentelemetry-specification/blob/main/oteps/profiles/4719-process-ctx.md).
    /// Publication errors are logged but otherwise ignored.
    pub fn init(self) -> SdkTracerProvider {
        let config = self.config.unwrap_or_else(|| Config::builder().build());
        #[cfg(all(target_os = "linux", feature = "otel-thread-ctx"))]
        let tracing_enabled = config.enabled();

        // For now, otel process context spec is linux-specific.
        #[cfg(target_os = "linux")]
        if let Err(e) = libdd_library_config::otel_process_ctx::publish(
            &config.to_tracer_metadata().to_otel_process_ctx(),
        ) {
            dd_warn!("Couldn't publish the tracer metadata during global initialization. External readers such as an eBPF profiler won't be able to access the corresponding resource attributes: {e}");
        }

        let TracingComponents {
            tracer_provider,
            propagator,
            datadog_telemetry,
        } = make_tracer(Arc::new(config), self.tracer_provider, self.resource);
        // Enable publishing the active span context to a specific TLS slot so out-of-process
        // readers (e.g. the Datadog eBPF profiler) can correlate CPU profiles with live traces.
        #[cfg(all(target_os = "linux", feature = "otel-thread-ctx"))]
        if tracing_enabled {
            crate::thread_ctx::install_observer(propagator.registry().clone());
        }
        opentelemetry::global::set_text_map_propagator(propagator);
        opentelemetry::global::set_tracer_provider(tracer_provider.clone());
        datadog_telemetry_api::set_global(datadog_telemetry);

        tracer_provider
    }

    /// Initialize the Tracer Provider, and the Text Map Propagator without doing a global
    /// installation
    ///
    /// You will need to set them up yourself, at a latter point if you want to use global tracing
    /// methods and library integrations
    ///
    /// # Process-level and thread-level context
    ///
    /// As opposed as [Self::init], this method won't automatically publish tracer metadata to the
    /// OTel process context. Similarly, a locally initialized tracer won't additionally publish
    /// contexts as OTel thread-level contexts, meaning they'll be invisible to the Full Host
    /// Profiler (eBPF profiler).
    ///
    /// # Example
    ///
    /// ```rust
    /// let datadog_opentelemetry::TracingComponents {
    ///     tracer_provider,
    ///     propagator,
    ///     datadog_telemetry,
    ///     ..
    /// } = datadog_opentelemetry::tracing().init_local();
    ///
    /// datadog_opentelemetry::opentelemetry::global::set_text_map_propagator(propagator);
    /// datadog_opentelemetry::opentelemetry::global::set_tracer_provider(tracer_provider.clone());
    /// datadog_telemetry_api::set_global(datadog_telemetry);
    /// ```
    pub fn init_local(self) -> TracingComponents {
        let config = self.config.unwrap_or_else(|| Config::builder().build());
        make_tracer(Arc::new(config), self.tracer_provider, self.resource)
    }
}

impl DatadogTracingBuilder {
    // Methods forwarded to the otel tracer provider builder

    /// See [opentelemetry_sdk::trace::TracerProviderBuilder::with_span_processor]
    pub fn with_span_processor<T: opentelemetry_sdk::trace::SpanProcessor + 'static>(
        mut self,
        processor: T,
    ) -> Self {
        self.tracer_provider = self.tracer_provider.with_span_processor(processor);
        self
    }

    /// Specify the number of events to be recorded per span.
    /// See [opentelemetry_sdk::trace::TracerProviderBuilder::with_max_events_per_span]
    pub fn with_max_events_per_span(mut self, max_events: u32) -> Self {
        self.tracer_provider = self.tracer_provider.with_max_events_per_span(max_events);
        self
    }

    /// Specify the number of attributes to be recorded per span.
    /// See [opentelemetry_sdk::trace::TracerProviderBuilder::with_max_attributes_per_span]
    pub fn with_max_attributes_per_span(mut self, max_attributes: u32) -> Self {
        self.tracer_provider = self
            .tracer_provider
            .with_max_attributes_per_span(max_attributes);
        self
    }

    /// Specify the number of events to be recorded per span.
    /// See [opentelemetry_sdk::trace::TracerProviderBuilder::with_max_links_per_span]
    pub fn with_max_links_per_span(mut self, max_links: u32) -> Self {
        self.tracer_provider = self.tracer_provider.with_max_links_per_span(max_links);
        self
    }

    /// Specify the number of attributes one event can have.
    /// See [opentelemetry_sdk::trace::TracerProviderBuilder::with_max_attributes_per_event]
    pub fn with_max_attributes_per_event(mut self, max_attributes: u32) -> Self {
        self.tracer_provider = self
            .tracer_provider
            .with_max_attributes_per_event(max_attributes);
        self
    }

    /// Specify the number of attributes one link can have.
    /// See [opentelemetry_sdk::trace::TracerProviderBuilder::with_max_attributes_per_link]
    pub fn with_max_attributes_per_link(mut self, max_attributes: u32) -> Self {
        self.tracer_provider = self
            .tracer_provider
            .with_max_attributes_per_link(max_attributes);
        self
    }

    /// Specify all limit via the span_limits
    /// See [opentelemetry_sdk::trace::TracerProviderBuilder::with_span_limits]
    pub fn with_span_limits(mut self, span_limits: opentelemetry_sdk::trace::SpanLimits) -> Self {
        self.tracer_provider = self.tracer_provider.with_span_limits(span_limits);
        self
    }
}

/// Initialize a new Datadog Tracing builder
///
/// # Usage
///
/// ```rust
/// // Default configuration
/// datadog_opentelemetry::tracing().init();
/// ```
///
/// It is also possible to customize the datadog configuration passed to the tracer provider.
///
/// ```rust
/// // Custom datadog configuration
/// datadog_opentelemetry::tracing()
///     .with_config(
///         datadog_opentelemetry::configuration::Config::builder()
///             .set_service("my_service".to_string())
///             .set_env("my_env".to_string())
///             .set_version("1.0.0".to_string())
///             .build(),
///     )
///     .init();
/// ```
///
/// Or to pass options to the OpenTelemetry SDK TracerProviderBuilder
/// ```rust
/// # #[derive(Debug)]
/// # struct MySpanProcessor;
/// #
/// # impl opentelemetry_sdk::trace::SpanProcessor for MySpanProcessor {
/// #     fn on_start(&self, span: &mut opentelemetry_sdk::trace::Span, cx: &opentelemetry::Context) {
/// #     }
/// #     fn on_end(&self, span: opentelemetry_sdk::trace::SpanData) {}
/// #     fn force_flush(&self) -> opentelemetry_sdk::error::OTelSdkResult {
/// #         Ok(())
/// #     }
/// #     fn shutdown_with_timeout(
/// #         &self,
/// #         timeout: std::time::Duration,
/// #     ) -> opentelemetry_sdk::error::OTelSdkResult {
/// #         Ok(())
/// #     }
/// #     fn set_resource(&mut self, _resource: &opentelemetry_sdk::Resource) {}
/// # }
/// #
/// // Custom otel tracer sdk options
/// datadog_opentelemetry::tracing()
///     .with_max_attributes_per_span(64)
///     // Custom span processor
///     .with_span_processor(MySpanProcessor)
///     .init();
/// ```
pub fn tracing() -> DatadogTracingBuilder {
    DatadogTracingBuilder {
        config: None,
        tracer_provider: opentelemetry_sdk::trace::SdkTracerProvider::builder(),
        resource: None,
    }
}

/// Create an instance of the tracer provider
///
/// Returns a no-op tracer provider if initialization fails.
/// Errors are logged but not returned to ensure tracing functionality is always available.
fn make_tracer(
    config: Arc<Config>,
    mut tracer_provider_builder: opentelemetry_sdk::trace::TracerProviderBuilder,
    resource: Option<Resource>,
) -> TracingComponents {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let registry = TraceRegistry::new(config.clone());

        let resource_slot = Arc::new(RwLock::new(Resource::builder_empty().build()));
        // Sampler only needs config for initialization (reads initial sampling rules)
        // Runtime updates come via config callback, so no need for shared config
        let sampler = Sampler::new(
            config.clone(),
            resource_slot.clone(),
            Some(registry.clone()),
        );

        let agent_response_handler = sampler.on_agent_response();

        let dd_resource = create_dd_resource(
            resource.unwrap_or_else(|| default_tracer_resource(&config)),
            &config,
        );
        // Logged here rather than from the span processor, which isn't built when tracing is
        // disabled. The processor resolves the same service name from the provider's resource.
        resolve_service_name(&config, &dd_resource);
        core::startup_log::log_startup_configuration(&config);
        tracer_provider_builder = tracer_provider_builder.with_resource(dd_resource);
        let propagator = DatadogPropagator::new(config.clone(), registry.clone());

        if config.remote_config_enabled() {
            let sampler_callback = sampler.on_rules_update();

            config.set_sampling_rules_callback(move |update| match update {
                RemoteConfigUpdate::SamplingRules(rules) => {
                    sampler_callback(rules);
                }
            });
        };

        let mut tracer_provider_builder = tracer_provider_builder
            .with_sampler(sampler) // Use the sampler created above
            .with_id_generator(trace_id::TraceidGenerator);
        if config.enabled() {
            match DatadogSpanProcessor::new(
                config.clone(),
                registry.clone(),
                resource_slot.clone(),
                Some(agent_response_handler),
            ) {
                Ok(span_processor) => {
                    tracer_provider_builder =
                        tracer_provider_builder.with_span_processor(span_processor);
                }
                Err(e) => {
                    crate::dd_error!(
                        "Failed to initialize Datadog span processor: {}. Traces will not be exported.",
                        e
                    );
                }
            }
        }
        let tracer_provider = tracer_provider_builder.build();
        let datadog_telemetry = DatadogTelemetryHandle { registry };

        TracingComponents {
            tracer_provider,
            propagator,
            datadog_telemetry,
        }
    })) {
        Ok(result) => result,
        Err(_) => {
            let registry = TraceRegistry::new(config.clone());
            crate::dd_error!("Failed to initialize Datadog tracer provider. A no-op tracer provider will be used instead. Traces will not be exported.");
            TracingComponents {
                tracer_provider: SdkTracerProvider::builder().build(),
                propagator: DatadogPropagator::new(config, registry.clone()),
                datadog_telemetry: DatadogTelemetryHandle { registry },
            }
        }
    }
}

fn merge_resource<I: IntoIterator<Item = (Key, Value)>>(
    base: Option<Resource>,
    additional: I,
) -> Resource {
    let mut builder = opentelemetry_sdk::Resource::builder_empty();
    if let Some(base) = base {
        if let Some(schema_url) = base.schema_url() {
            builder = builder.with_schema_url(
                base.iter()
                    .map(|(k, v)| KeyValue::new(k.clone(), v.clone())),
                schema_url.to_string(),
            );
        } else {
            builder = builder.with_attributes(
                base.iter()
                    .map(|(k, v)| KeyValue::new(k.clone(), v.clone())),
            );
        }
    }
    builder = builder.with_attributes(additional.into_iter().map(|(k, v)| KeyValue::new(k, v)));
    builder.build()
}

/// Makes the resource's service name the calculated service, when `DD_SERVICE` isn't set.
fn resolve_service_name(cfg: &Config, dd_resource: &Resource) {
    let service_name = dd_resource
        .get(&Key::from_static_str(SERVICE_NAME))
        .map(|service_name| service_name.as_str().to_string());
    // Only set calculated service name if DD_SERVICE is default
    // and otel service name is not default
    if cfg.service_is_default()
        && service_name.is_some()
        && service_name.as_ref().unwrap().as_str() != cfg.service().to_string()
    {
        cfg.set_calculated_service_name(service_name);
    }
}

/// Default resource when the user doesn't provide one. Unlike `Resource::builder()`, it doesn't
/// use the upstream `EnvResourceDetector`, which keeps the valid members of a malformed
/// `OTEL_RESOURCE_ATTRIBUTES`, nor `SdkProvidedResourceDetector`. The attributes come from the
/// tracer configuration, shared with metrics and logs. `create_dd_resource` then sets
/// `service.name` and `deployment.environment.name`.
fn default_tracer_resource(cfg: &Config) -> Resource {
    Resource::builder_empty()
        .with_detector(Box::new(
            opentelemetry_sdk::resource::TelemetryResourceDetector,
        ))
        .with_attributes(
            cfg.otel_resource_attributes()
                .map(|(k, v)| KeyValue::new(k.to_string(), v.to_string())),
        )
        .build()
}

fn create_dd_resource(resource: Resource, cfg: &Config) -> Resource {
    let otel_service_name: Option<Value> = resource.get(&Key::from_static_str(SERVICE_NAME));

    // Collect attributes to add
    let mut attributes = Vec::new();

    // The OpenTelemetry SDK falls back to a spec-defined default service name when none
    // is configured: "unknown_service" or "unknown_service:<executable name>" (the latter
    // since opentelemetry 0.32, which made the fallback spec-compliant). Treat either as unset.
    let otel_service_is_default = otel_service_name
        .as_ref()
        .map(|name| {
            let name = name.as_str();
            name == "unknown_service" || name.starts_with("unknown_service:")
        })
        .unwrap_or(true);

    // Handle service name
    if otel_service_is_default {
        // If the OpenTelemetry service name is not set or is the SDK default,
        // we override it with the Datadog service name.
        attributes.push((
            Key::from_static_str(SERVICE_NAME),
            Value::from(cfg.service().to_string()),
        ));
    } else if !cfg.service_is_default() {
        // If the service is configured, we override the OpenTelemetry service name
        attributes.push((
            Key::from_static_str(SERVICE_NAME),
            Value::from(cfg.service().to_string()),
        ));
    }

    // Handle environment - add it if configured and not already present
    if let Some(env) = cfg.env() {
        let otel_env: Option<Value> =
            resource.get(&Key::from_static_str(DEPLOYMENT_ENVIRONMENT_NAME));
        if otel_env.is_none() {
            attributes.push((
                Key::from_static_str(DEPLOYMENT_ENVIRONMENT_NAME),
                Value::from(env.to_string()),
            ));
        }
    }

    if attributes.is_empty() {
        // If no attributes to add, return the original resource
        resource
    } else {
        merge_resource(Some(resource), attributes)
    }
}

#[cfg(feature = "test-utils")]
pub fn make_test_tracer(shared_config: Arc<Config>) -> TracingComponents {
    #![allow(missing_docs)]
    make_tracer(
        shared_config,
        opentelemetry_sdk::trace::TracerProviderBuilder::default(),
        None,
    )
}

/// Builder for Datadog Metrics with OTLP transport
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http", docsrs))]
#[cfg_attr(docsrs, doc(cfg(feature = "metrics")))]
pub struct DatadogMetricsBuilder {
    config: Option<Config>,
    resource: Option<Resource>,
    export_interval: Option<std::time::Duration>,
    views: Vec<metrics_reader::MetricView>,
}

#[cfg(any(feature = "metrics-grpc", feature = "metrics-http", docsrs))]
#[cfg_attr(docsrs, doc(cfg(feature = "metrics")))]
impl DatadogMetricsBuilder {
    /// Sets the configuration for the metrics builder.
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = Some(config);
        self
    }

    /// Sets the OpenTelemetry resource for the metrics builder.
    pub fn with_resource(mut self, resource: Resource) -> Self {
        self.resource = Some(resource);
        self
    }

    /// Sets the export interval for metrics.
    pub fn with_export_interval(mut self, interval: std::time::Duration) -> Self {
        self.export_interval = Some(interval);
        self
    }

    /// Adds a view for customizing instrument aggregation before export.
    pub fn with_view<T>(mut self, view: T) -> Self
    where
        T: Fn(
                &opentelemetry_sdk::metrics::Instrument,
            ) -> Option<opentelemetry_sdk::metrics::Stream>
            + Send
            + Sync
            + 'static,
    {
        self.views.push(Arc::new(view));
        self
    }

    /// Initializes the metrics provider and sets it as the global meter provider.
    pub fn init(self) -> opentelemetry_sdk::metrics::SdkMeterProvider {
        let meter_provider = self.init_local();
        opentelemetry::global::set_meter_provider(meter_provider.clone());
        meter_provider
    }

    /// Initializes the metrics provider without setting it as the global meter provider.
    pub fn init_local(self) -> opentelemetry_sdk::metrics::SdkMeterProvider {
        let config = self.config.unwrap_or_else(|| Config::builder().build());
        metrics_reader::create_meter_provider(
            Arc::new(config),
            self.resource,
            self.export_interval,
            self.views,
        )
    }
}

/// Initialize a new Datadog Metrics builder with OTLP transport
#[cfg(any(feature = "metrics-grpc", feature = "metrics-http", docsrs))]
#[cfg_attr(docsrs, doc(cfg(feature = "metrics")))]
pub fn metrics() -> DatadogMetricsBuilder {
    DatadogMetricsBuilder {
        config: None,
        resource: None,
        export_interval: None,
        views: Vec::new(),
    }
}

#[cfg(all(test, any(feature = "metrics-grpc", feature = "metrics-http")))]
mod metrics_tests {
    use std::sync::{Arc, Weak};
    use std::time::Duration;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::metrics::data::ResourceMetrics;
    use opentelemetry_sdk::metrics::reader::MetricReader;
    use opentelemetry_sdk::metrics::{
        InstrumentKind, ManualReader, Pipeline, SdkMeterProvider, Stream, Temporality,
    };

    use super::{metrics, DatadogMetricsBuilder};

    const TEST_METER_NAME: &str = "test-meter";

    /// Keeps a handle to the inner [`ManualReader`] so tests can call `collect`
    /// after the [`SdkMeterProvider`] has taken ownership of the boxed reader.
    #[derive(Debug)]
    struct SharedManualReader(Arc<ManualReader>);

    impl MetricReader for SharedManualReader {
        fn register_pipeline(&self, pipeline: Weak<Pipeline>) {
            self.0.register_pipeline(pipeline)
        }

        fn collect(&self, rm: &mut ResourceMetrics) -> OTelSdkResult {
            self.0.collect(rm)
        }

        fn force_flush(&self) -> OTelSdkResult {
            self.0.force_flush()
        }

        fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
            self.0.shutdown_with_timeout(timeout)
        }

        fn temporality(&self, kind: InstrumentKind) -> Temporality {
            self.0.temporality(kind)
        }
    }

    fn collect_metric_names(
        datadog_metrics_builder: DatadogMetricsBuilder,
        record_metrics: impl FnOnce(&opentelemetry::metrics::Meter),
    ) -> Vec<String> {
        let manual_reader = Arc::new(ManualReader::builder().build());
        let reader = SharedManualReader(Arc::clone(&manual_reader));

        let mut sdk_builder = SdkMeterProvider::builder().with_reader(reader);
        for view in datadog_metrics_builder.views {
            sdk_builder = sdk_builder.with_view(move |instrument| view(instrument));
        }
        let provider = sdk_builder.build();

        let meter = provider.meter(TEST_METER_NAME);
        record_metrics(&meter);

        let mut resource_metrics = ResourceMetrics::default();
        manual_reader.collect(&mut resource_metrics).unwrap();

        resource_metrics
            .scope_metrics()
            .flat_map(|sm| sm.metrics())
            .map(|m| m.name().to_string())
            .collect()
    }

    #[test]
    fn test_metrics_with_view_renames_instrument() {
        let metric_names = collect_metric_names(
            metrics().with_view(|instrument| {
                if instrument.name() == "test.counter" {
                    Some(
                        Stream::builder()
                            .with_name("renamed.counter")
                            .build()
                            .unwrap(),
                    )
                } else {
                    None
                }
            }),
            |meter| {
                let counter = meter.u64_counter("test.counter").build();
                counter.add(1, &[]);
            },
        );

        assert!(
            metric_names.contains(&"renamed.counter".to_string()),
            "expected view to rename `test.counter` to `renamed.counter`, got: {metric_names:?}"
        );
        assert!(
            !metric_names.contains(&"test.counter".to_string()),
            "original instrument name should not appear once renamed by the view, got: {metric_names:?}"
        );
    }

    #[test]
    fn test_metrics_with_view_multiple_renames_instruments() {
        let metric_names = collect_metric_names(
            metrics()
                .with_view(|instrument| {
                    if instrument.name() == "test.counter" {
                        Some(
                            Stream::builder()
                                .with_name("renamed.counter")
                                .build()
                                .unwrap(),
                        )
                    } else {
                        None
                    }
                })
                .with_view(|instrument| {
                    if instrument.name() == "test.histogram" {
                        Some(
                            Stream::builder()
                                .with_name("renamed.histogram")
                                .build()
                                .unwrap(),
                        )
                    } else {
                        None
                    }
                }),
            |meter| {
                let counter = meter.u64_counter("test.counter").build();
                let histogram = meter.f64_histogram("test.histogram").build();
                counter.add(1, &[]);
                histogram.record(1.0, &[]);
            },
        );

        assert!(
            metric_names.contains(&"renamed.counter".to_string()),
            "expected first view to rename `test.counter`, got: {metric_names:?}"
        );
        assert!(
            metric_names.contains(&"renamed.histogram".to_string()),
            "expected second view to rename `test.histogram`, got: {metric_names:?}"
        );
        assert!(
            !metric_names.contains(&"test.counter".to_string()),
            "original counter name should not appear once renamed, got: {metric_names:?}"
        );
        assert!(
            !metric_names.contains(&"test.histogram".to_string()),
            "original histogram name should not appear once renamed, got: {metric_names:?}"
        );
    }
}

/// Builder for Datadog Logs with OTLP transport
#[cfg(any(feature = "logs-grpc", feature = "logs-http", docsrs))]
#[cfg_attr(docsrs, doc(cfg(feature = "logs")))]
pub struct DatadogLogsBuilder {
    config: Option<Config>,
    resource: Option<Resource>,
}

#[cfg(any(feature = "logs-grpc", feature = "logs-http", docsrs))]
#[cfg_attr(docsrs, doc(cfg(feature = "logs")))]
impl DatadogLogsBuilder {
    /// Sets the configuration for the logs builder.
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = Some(config);
        self
    }

    /// Sets the OpenTelemetry resource for the logs builder.
    pub fn with_resource(mut self, resource: Resource) -> Self {
        self.resource = Some(resource);
        self
    }

    /// Initializes the logger provider.
    pub fn init(self) -> opentelemetry_sdk::logs::SdkLoggerProvider {
        self.init_local()
    }

    /// Initializes the logger provider without setting it as the global logger provider.
    pub fn init_local(self) -> opentelemetry_sdk::logs::SdkLoggerProvider {
        let config = self.config.unwrap_or_else(|| Config::builder().build());
        logs_reader::create_logger_provider(Arc::new(config), self.resource)
    }
}

/// Initialize a new Datadog Logs builder with OTLP transport
#[cfg(any(feature = "logs-grpc", feature = "logs-http", docsrs))]
#[cfg_attr(docsrs, doc(cfg(feature = "logs")))]
pub fn logs() -> DatadogLogsBuilder {
    DatadogLogsBuilder {
        config: None,
        resource: None,
    }
}

pub mod build;

#[cfg(test)]
mod startup_log_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use opentelemetry_sdk::Resource;

    use super::{make_tracer, Config};
    use crate::{core::startup_log::startup_configuration, TracingComponents};

    #[test]
    fn test_startup_configuration_resolved_by_make_tracer() {
        for enabled in [true, false] {
            let mut builder = Config::builder();
            builder.set_enabled(enabled);
            let config = Arc::new(builder.build());

            let TracingComponents {
                tracer_provider, ..
            } = make_tracer(
                config.clone(),
                opentelemetry_sdk::trace::SdkTracerProvider::builder(),
                Some(
                    Resource::builder()
                        .with_service_name("otel-service")
                        .build(),
                ),
            );
            let _ = tracer_provider.shutdown_with_timeout(Duration::from_millis(100));

            // The resource's service name is resolved before the banner is logged
            let startup = startup_configuration(&config);
            assert_eq!(
                startup["configuration"]["DD_SERVICE"], "otel-service",
                "enabled={enabled}"
            );
            assert_eq!(
                startup["configuration"]["DD_TRACE_ENABLED"],
                enabled.to_string()
            );
        }
    }
}

#[cfg(test)]
mod default_tracer_resource_tests {
    use opentelemetry::Key;

    use super::{create_dd_resource, default_tracer_resource, Config};

    fn service_name(vars: &[(&str, &str)]) -> String {
        resource_attr(vars, "service.name").unwrap()
    }

    fn resource_attr(vars: &[(&str, &str)], key: &str) -> Option<String> {
        let config = Config::builder_from_env_vars(vars).build();
        let resource = create_dd_resource(default_tracer_resource(&config), &config);
        resource
            .get(&Key::new(key.to_string()))
            .map(|v| v.as_str().to_string())
    }

    #[test]
    fn malformed_value_is_discarded() {
        let vars = [(
            "OTEL_RESOURCE_ATTRIBUTES",
            "resource.test=discarded,invalid",
        )];
        assert_eq!(resource_attr(&vars, "resource.test"), None);
    }

    #[test]
    fn valid_value_is_kept() {
        let vars = [("OTEL_RESOURCE_ATTRIBUTES", "a=b,c=d")];
        assert_eq!(resource_attr(&vars, "a").as_deref(), Some("b"));
        assert_eq!(resource_attr(&vars, "c").as_deref(), Some("d"));
    }

    #[test]
    fn service_name_precedence() {
        let attrs = ("OTEL_RESOURCE_ATTRIBUTES", "service.name=x");
        assert_eq!(service_name(&[attrs]), "x");
        assert_eq!(service_name(&[attrs, ("OTEL_SERVICE_NAME", "y")]), "y");
        assert_eq!(service_name(&[attrs, ("DD_SERVICE", "z")]), "z");
    }

    #[test]
    fn malformed_value_does_not_leak_service_name() {
        let vars = [("OTEL_RESOURCE_ATTRIBUTES", "service.name=x,broken")];
        assert_ne!(service_name(&vars), "x");
        let vars = [
            ("OTEL_RESOURCE_ATTRIBUTES", "service.name=x,broken"),
            ("DD_SERVICE", "z"),
        ];
        assert_eq!(service_name(&vars), "z");
    }

    #[test]
    fn telemetry_sdk_language_is_present() {
        assert!(resource_attr(&[], "telemetry.sdk.language").is_some());
    }

    #[test]
    fn code_attributes_merge_with_env() {
        let mut builder =
            Config::builder_from_env_vars(&[("OTEL_RESOURCE_ATTRIBUTES", "region=eu")]);
        builder.set_otel_resource_attributes(vec![("team".into(), "payments".into())]);
        let config = builder.build();
        let resource = default_tracer_resource(&config);
        assert_eq!(resource.get(&Key::new("region")).unwrap().as_str(), "eu");
        assert_eq!(
            resource.get(&Key::new("team")).unwrap().as_str(),
            "payments"
        );

        let mut builder =
            Config::builder_from_env_vars(&[("OTEL_RESOURCE_ATTRIBUTES", "region=eu,broken")]);
        builder.set_otel_resource_attributes(vec![("team".into(), "payments".into())]);
        let resource = default_tracer_resource(&builder.build());
        assert!(resource.get(&Key::new("region")).is_none());
        assert_eq!(
            resource.get(&Key::new("team")).unwrap().as_str(),
            "payments"
        );
    }
}
