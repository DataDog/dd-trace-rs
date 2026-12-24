// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::{
    any::Any,
    ops::DerefMut,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex, OnceLock,
    },
    time::Duration,
};

use anyhow::Error;
use libdd_capabilities_impl::NativeCapabilities;
use libdd_telemetry::{
    data::{self, Configuration},
    metrics::ContextKey,
    worker::{self, TelemetryWorkerHandle},
};

use super::configuration::{Config, ConfigurationProvider};
use super::telemetry_session;
use crate::{dd_debug, dd_error, dd_warn};

mod dependencies;

pub(crate) use dependencies::skipped_at_build as dependency_collection_skipped_at_build;

static TELEMETRY: TelemetryCell = OnceLock::new();
static TELEMETRY_USERS: AtomicUsize = AtomicUsize::new(0);

type TelemetryCell = OnceLock<Mutex<Telemetry>>;

pub(crate) struct TelemetryUser<'a> {
    users: &'a AtomicUsize,
    cell: &'a TelemetryCell,
    released: bool,
}

impl TelemetryUser<'static> {
    pub(crate) fn register(config: &Config) -> Option<TelemetryUser<'static>> {
        TelemetryUser::register_with(&TELEMETRY_USERS, &TELEMETRY, config)
    }
}

impl<'a> TelemetryUser<'a> {
    fn register_with(
        users: &'a AtomicUsize,
        cell: &'a TelemetryCell,
        config: &Config,
    ) -> Option<TelemetryUser<'a>> {
        config.telemetry_enabled().then(|| {
            users.fetch_add(1, Ordering::AcqRel);
            TelemetryUser {
                users,
                cell,
                released: false,
            }
        })
    }

    pub(crate) fn trigger_stop(mut self) -> bool {
        self.release()
    }

    fn release(&mut self) -> bool {
        if self.released {
            return false;
        }
        self.released = true;
        trigger_stop_telemetry_inner(self.users, self.cell)
    }
}

impl Drop for TelemetryUser<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

struct TelemetryProjection<'a> {
    handle: &'a mut dyn TelemetryHandle,
    log_collection_enabled: bool,
}

fn with_telemetry_handle<F: FnOnce(TelemetryProjection) -> R, R>(
    cell: &TelemetryCell,
    f: F,
) -> Option<R> {
    let mut telemetry = cell.get()?.lock().ok()?;
    if !telemetry.enabled {
        return None;
    }
    let telemetry = telemetry.deref_mut();
    let handle = telemetry.handle.as_mut()?;

    Some(f(TelemetryProjection {
        handle: handle.as_mut(),
        log_collection_enabled: telemetry.log_collection_enabled,
    }))
}

macro_rules! telemetry_metrics {
    ($($variant:ident => ($name:expr, $ns:expr, $ty:expr, [ $($key:expr => $val:expr),* $(,)?] ),)*) => {
        #[derive(PartialEq)]
        pub enum TelemetryMetric {
            $(
                $variant ,
            )*
        }

        const TELEMETRY_METRICS_COUNT: usize = [$(TelemetryMetric :: $variant ,)*].len();

        impl TelemetryMetric {
            fn ddtelemetry_metric_info(
                &self,
            ) -> (
                &'static str,
                data::metrics::MetricNamespace,
                data::metrics::MetricType,
                Vec<libdd_types::tag::Tag>
            ) {
                use data::metrics::MetricNamespace::*;
                use data::metrics::MetricType::*;
                use TelemetryMetric::*;
                match self {
                    $(
                        $variant => ($name, $ns, $ty, vec![
                            $(
                                libdd_types::tag!($key, $val),
                            )*
                        ]),
                    )*
                }
            }

            fn idx(&self) -> usize {
                [$(TelemetryMetric :: $variant ,)*]
                    .into_iter().enumerate()
                    .find(|(_, v)| v == self)
                    .unwrap()
                    .0
            }
        }
    };
}

telemetry_metrics!(
    SpansCreated => ("spans_created", Tracers, Count, []),
    SpansFinished => ("spans_finished", Tracers, Count, []),
    SpansEnqueuedForSerialization => ("spans_enqueued_for_serialization", Tracers, Count, []),
    SpansDroppedBufferFull => ("spans_dropped", Tracers, Count, ["reason" => "overfull_buffer"]),
    TraceSegmentsCreated => ("trace_segments_created", Tracers, Count, []),
    TraceSegmentsClosed => ("trace_segments_closed", Tracers, Count, []),
    TracePartialFlushCount => ("trace_partial_flush.count", Tracers, Count, []),
    OtelMetricsExportAttemptsGrpc => ("otel.metrics_export_attempts", Tracers, Count, ["protocol" => "grpc", "encoding" => "protobuf"]),
    OtelMetricsExportSuccessesGrpc => ("otel.metrics_export_successes", Tracers, Count, ["protocol" => "grpc", "encoding" => "protobuf"]),
    OtelMetricsExportFailuresGrpc => ("otel.metrics_export_failures", Tracers, Count, ["protocol" => "grpc", "encoding" => "protobuf"]),
    OtelMetricsExportAttemptsHttp => ("otel.metrics_export_attempts", Tracers, Count, ["protocol" => "http", "encoding" => "protobuf"]),
    OtelMetricsExportSuccessesHttp => ("otel.metrics_export_successes", Tracers, Count, ["protocol" => "http", "encoding" => "protobuf"]),
    OtelMetricsExportFailuresHttp => ("otel.metrics_export_failures", Tracers, Count, ["protocol" => "http", "encoding" => "protobuf"]),
    OtelLogsExportAttemptsGrpc => ("otel.logs_export_attempts", Tracers, Count, ["protocol" => "grpc", "encoding" => "protobuf"]),
    OtelLogsExportSuccessesGrpc => ("otel.logs_export_successes", Tracers, Count, ["protocol" => "grpc", "encoding" => "protobuf"]),
    OtelLogsExportFailuresGrpc => ("otel.logs_export_failures", Tracers, Count, ["protocol" => "grpc", "encoding" => "protobuf"]),
    OtelLogsExportAttemptsHttp => ("otel.logs_export_attempts", Tracers, Count, ["protocol" => "http", "encoding" => "protobuf"]),
    OtelLogsExportSuccessesHttp => ("otel.logs_export_successes", Tracers, Count, ["protocol" => "http", "encoding" => "protobuf"]),
    OtelLogsExportFailuresHttp => ("otel.logs_export_failures", Tracers, Count, ["protocol" => "http", "encoding" => "protobuf"]),
    OtelLogRecordsGrpc => ("otel.log_records", Tracers, Count, ["protocol" => "grpc", "encoding" => "protobuf"]),
    OtelLogRecordsHttp => ("otel.log_records", Tracers, Count, ["protocol" => "http", "encoding" => "protobuf"]),
);

trait TelemetryHandle: Sync + Send + 'static + Any {
    fn add_point(&self, value: f64, metric: TelemetryMetric) -> Result<(), anyhow::Error>;

    fn add_error_log(
        &mut self,
        message: String,
        stack_trace: Option<String>,
    ) -> Result<(), anyhow::Error>;

    fn add_configurations(
        &mut self,
        configurations: Vec<Configuration>,
    ) -> Result<(), anyhow::Error>;

    fn add_dependencies(
        &mut self,
        dependencies: Vec<data::Dependency>,
    ) -> Result<(), anyhow::Error>;

    fn send_start(&self, config: Option<&Config>) -> Result<(), anyhow::Error>;

    fn send_stop(&self) -> Result<(), anyhow::Error>;

    fn wait_for_shutdown_deadline(&self, deadline: std::time::Instant) -> Result<(), Error>;

    #[allow(dead_code)]
    fn as_any(&self) -> &dyn Any;
}

struct TelemetryHandleWrapper {
    handle: TelemetryWorkerHandle<NativeCapabilities>,
    metrics_context: [OnceLock<ContextKey>; TELEMETRY_METRICS_COUNT],
}

impl TelemetryHandle for TelemetryHandleWrapper {
    fn add_point(&self, value: f64, metric: TelemetryMetric) -> Result<(), anyhow::Error> {
        let idx = metric.idx();

        let context_key = self.metrics_context[idx].get_or_init(|| {
            let (n, ns, ty, tags) = metric.ddtelemetry_metric_info();
            self.handle
                .register_metric_context(n.to_string(), tags, ty, true, ns)
        });
        self.handle.add_point(value, context_key, vec![])
    }

    fn add_error_log(
        &mut self,
        message: String,
        stack_trace: Option<String>,
    ) -> Result<(), anyhow::Error> {
        self.handle
            .add_log(message.clone(), message, data::LogLevel::Error, stack_trace)
    }

    fn add_configurations(
        &mut self,
        configurations: Vec<Configuration>,
    ) -> Result<(), anyhow::Error> {
        configurations.into_iter().for_each(|config| {
            self.handle
                .try_send_msg(worker::TelemetryActions::AddConfig(config))
                .ok();
        });
        Ok(())
    }

    fn add_dependencies(
        &mut self,
        dependencies: Vec<data::Dependency>,
    ) -> Result<(), anyhow::Error> {
        dependencies.into_iter().try_for_each(|dependency| {
            self.handle
                .add_dependency(dependency.name, dependency.version, dependency.metadata)
        })
    }

    fn send_start(&self, config: Option<&Config>) -> Result<(), anyhow::Error> {
        if let Some(config) = config {
            config
                .get_telemetry_configuration()
                .into_iter()
                .for_each(|config_provider| {
                    config_provider
                        .get_all_configurations()
                        .into_iter()
                        .for_each(|config| {
                            self.handle
                                .try_send_msg(worker::TelemetryActions::AddConfig(config))
                                .ok();
                        });
                });
        }

        self.handle.send_start()
    }

    fn send_stop(&self) -> Result<(), anyhow::Error> {
        self.handle.send_stop()
    }

    fn wait_for_shutdown_deadline(&self, deadline: std::time::Instant) -> Result<(), Error> {
        self.handle.wait_for_shutdown_deadline(deadline);
        if std::time::Instant::now() >= deadline {
            Err(Error::msg("Telemetry: shutdown timed out"))
        } else {
            Ok(())
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[derive(Default)]
struct Telemetry {
    handle: Option<Box<dyn TelemetryHandle>>,
    enabled: bool,
    log_collection_enabled: bool,
}

/// Initializes the global telemetry worker unless telemetry is disabled in `config`.
pub fn init_telemetry(config: &Config) {
    init_telemetry_if_enabled(config, None, &TELEMETRY);
}

fn init_telemetry_if_enabled(
    config: &Config,
    custom_handle: Option<Box<dyn TelemetryHandle>>,
    telemetry_cell: &TelemetryCell,
) {
    if !config.telemetry_enabled() {
        return;
    }
    init_telemetry_inner(config, custom_handle, telemetry_cell);
}

fn init_telemetry_inner(
    config: &Config,
    custom_handle: Option<Box<dyn TelemetryHandle>>,
    telemetry_cell: &TelemetryCell,
) {
    telemetry_cell.get_or_init(|| match make_telemetry_worker(config, custom_handle) {
        Ok(mut handle) => {
            handle.send_start(Some(config)).ok();
            report_dependencies(handle.as_mut(), config, dependencies::collect);

            Mutex::new(Telemetry {
                handle: Some(handle),
                enabled: config.telemetry_enabled(),
                log_collection_enabled: config.telemetry_log_collection_enabled(),
            })
        }
        Err(err) => {
            dd_error!("Telemetry: Error initializing worker: {err:?}");
            Mutex::new(Telemetry::default())
        }
    });
}

fn make_telemetry_worker(
    config: &Config,
    custom_handle: Option<Box<dyn TelemetryHandle>>,
) -> Result<Box<dyn TelemetryHandle>, Error> {
    if custom_handle.is_none() {
        let mut builder = worker::TelemetryWorkerBuilder::new_fetch_host(
            config.service().to_string(),
            config.language().to_string(),
            config.language_version().to_string(),
            config.tracer_version().to_string(),
        );
        builder.runtime_id = Some(config.runtime_id().to_string());
        builder.config = telemetry_config(config);
        builder.install_signature = config.install_signature();
        // builder.config.debug_enabled = true;

        builder.run::<NativeCapabilities>().map(|handle| {
            Box::new(TelemetryHandleWrapper {
                handle,
                metrics_context: [const { OnceLock::new() }; TELEMETRY_METRICS_COUNT],
            }) as Box<dyn TelemetryHandle>
        })
    } else {
        custom_handle.ok_or_else(|| Error::msg("Custom telemetry handle not provided"))
    }
}

/// The libdd-telemetry configuration for the worker. libdd-telemetry does not read the
/// environment, so every setting it needs comes from the tracer configuration.
fn telemetry_config(config: &Config) -> libdd_telemetry::config::Config {
    let mut telemetry_config =
        libdd_telemetry::config::Config::from_settings(&libdd_telemetry::config::Settings {
            trace_agent_url: Some(config.trace_agent_url().to_string()),
            telemetry_heartbeat_interval: Duration::from_secs_f64(
                config.telemetry_heartbeat_interval(),
            ),
            telemetry_extended_heartbeat_interval: Duration::from_secs_f64(
                config.telemetry_extended_heartbeat_interval(),
            ),
            ..Default::default()
        });
    let inst = telemetry_session::sessions_from_runtime_id(config.runtime_id());
    telemetry_config.session_id = inst.session_id;
    telemetry_config.root_session_id = inst.root_session_id;
    telemetry_config.parent_session_id = inst.parent_session_id;
    telemetry_config
}

fn trigger_stop_telemetry_inner(users: &AtomicUsize, telemetry_cell: &TelemetryCell) -> bool {
    if users.fetch_sub(1, Ordering::AcqRel) != 1 {
        return false;
    }
    with_telemetry_handle(telemetry_cell, |t| {
        dd_debug!("Stopping telemetry");
        t.handle.send_stop().ok();
    });
    true
}

pub fn wait_telemetry_stopped(timeout: Duration) -> Result<(), Error> {
    wait_telemetry_stopped_inner(timeout, &TELEMETRY)
}

fn wait_telemetry_stopped_inner(
    timeout: Duration,
    telemetry_cell: &TelemetryCell,
) -> Result<(), Error> {
    let deadline = std::time::Instant::now() + timeout;
    with_telemetry_handle(telemetry_cell, |t| {
        t.handle.wait_for_shutdown_deadline(deadline)
    })
    .unwrap_or(Ok(()))
}

pub fn add_points<Points: IntoIterator<Item = (f64, TelemetryMetric)>>(points: Points) {
    add_points_inner(&mut points.into_iter(), &TELEMETRY)
}

fn add_points_inner(
    points: &mut dyn Iterator<Item = (f64, TelemetryMetric)>,
    telemetry_cell: &TelemetryCell,
) {
    with_telemetry_handle(telemetry_cell, |t| {
        for (value, metric) in points {
            t.handle.add_point(value, metric).ok();
        }
    });
}

#[allow(dead_code)]
pub fn add_point(value: f64, metric: TelemetryMetric) {
    add_point_inner(value, metric, &TELEMETRY)
}

fn add_point_inner(value: f64, metric: TelemetryMetric, telemetry_cell: &TelemetryCell) {
    with_telemetry_handle(telemetry_cell, |t| {
        t.handle.add_point(value, metric).ok();
    });
}

pub fn add_log_error<I: Into<String>>(message: I, stack: Option<String>) {
    add_log_error_inner(message, stack, &TELEMETRY)
}

// message should be a template and must avoid dynamic messages
fn add_log_error_inner<I: Into<String>>(
    message: I,
    stack: Option<String>,
    telemetry_cell: &TelemetryCell,
) {
    with_telemetry_handle(telemetry_cell, |t| {
        if t.log_collection_enabled {
            t.handle.add_error_log(message.into(), stack).ok();
        }
    });
}

pub fn notify_configuration_update(config_provider: &dyn ConfigurationProvider) {
    notify_configuration_update_inner(config_provider, &TELEMETRY);
}

fn notify_configuration_update_inner(
    config_provider: &dyn ConfigurationProvider,
    telemetry_cell: &TelemetryCell,
) {
    with_telemetry_handle(telemetry_cell, |t| {
        if let Err(err) = t
            .handle
            .add_configurations(config_provider.get_all_configurations())
        {
            dd_warn!("Telemetry: error sending configuration item {err}");
        } else {
            dd_debug!("Telemetry: configuration update sent successfully");
        }
    });
}

fn report_dependencies(
    handle: &mut dyn TelemetryHandle,
    config: &Config,
    collect: impl FnOnce() -> (Vec<data::Dependency>, Option<dependencies::Failure>),
) {
    if !config.telemetry_dependency_collection_enabled() || !config.telemetry_enabled() {
        return;
    }

    let (dependencies, failure) = collect();
    handle.add_dependencies(dependencies).ok();

    let Some(failure) = failure else {
        return;
    };
    if config.telemetry_log_collection_enabled() {
        handle.add_error_log(failure.message(), None).ok();
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Ok;
    use libdd_telemetry::data;

    use crate::{
        core::{
            configuration::{Config, ConfigurationProvider},
            telemetry::{
                add_log_error_inner, dependencies, init_telemetry_inner,
                notify_configuration_update_inner, report_dependencies, telemetry_config,
                wait_telemetry_stopped_inner, TelemetryHandle, TelemetryMetric, TelemetryUser,
                TELEMETRY,
            },
        },
        dd_debug, dd_error, dd_warn,
    };

    use std::{
        any::Any,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, OnceLock,
        },
        time::Duration,
    };

    struct TestTelemetryHandle {
        pub logs: Vec<(String, data::LogLevel, Option<String>)>,
        pub configurations: Vec<data::Configuration>,
        pub stop_calls: Arc<AtomicUsize>,
        /// When set, `wait_for_shutdown_deadline` reports a timeout instead of
        /// completing, simulating a worker that fails to stop before the deadline.
        pub shutdown_times_out: bool,
        pub dependencies: Vec<data::Dependency>,
    }

    impl TestTelemetryHandle {
        fn new() -> Self {
            TestTelemetryHandle {
                logs: vec![],
                configurations: vec![],
                stop_calls: Arc::new(AtomicUsize::new(0)),
                shutdown_times_out: false,
                dependencies: vec![],
            }
        }
    }

    impl TelemetryHandle for TestTelemetryHandle {
        fn add_point(&self, _value: f64, _metric: TelemetryMetric) -> Result<(), anyhow::Error> {
            Ok(())
        }
        fn add_error_log(
            &mut self,
            message: String,
            stack_trace: Option<String>,
        ) -> Result<(), anyhow::Error> {
            self.logs
                .push((message, data::LogLevel::Error, stack_trace));
            Ok(())
        }

        fn add_configurations(
            &mut self,
            configurations: Vec<data::Configuration>,
        ) -> Result<(), anyhow::Error> {
            self.configurations.extend(configurations);
            Ok(())
        }

        fn add_dependencies(
            &mut self,
            dependencies: Vec<data::Dependency>,
        ) -> Result<(), anyhow::Error> {
            self.dependencies.extend(dependencies);
            Ok(())
        }

        fn send_start(&self, _config: Option<&Config>) -> Result<(), anyhow::Error> {
            Ok(())
        }

        fn send_stop(&self) -> Result<(), anyhow::Error> {
            self.stop_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn wait_for_shutdown_deadline(
            &self,
            _deadline: std::time::Instant,
        ) -> Result<(), anyhow::Error> {
            if self.shutdown_times_out {
                Err(anyhow::Error::msg("Telemetry: shutdown timed out"))
            } else {
                Ok(())
            }
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct TestConfigurationProvider {
        name: String,
        value: String,
        origin: data::ConfigurationOrigin,
        config_id: Option<String>,
    }

    impl TestConfigurationProvider {
        fn new(origin: data::ConfigurationOrigin, config_id: Option<String>) -> Self {
            TestConfigurationProvider {
                name: "DD_SERVICE".to_string(),
                value: "test".to_string(),
                origin,
                config_id,
            }
        }
    }

    impl ConfigurationProvider for TestConfigurationProvider {
        fn get_all_configurations(&self) -> Vec<data::Configuration> {
            vec![data::Configuration {
                name: self.name.clone(),
                value: Some(self.value.clone()),
                origin: self.origin,
                config_id: self.config_id.clone(),
                seq_id: None,
            }]
        }
    }

    #[test]
    fn test_telemetry_config_from_tracer_config() {
        let config = Config::builder()
            .set_trace_agent_url("http://builder-agent:1234".into())
            .set_telemetry_heartbeat_interval(5.0)
            .set_telemetry_extended_heartbeat_interval(2.0)
            .build();

        let telemetry_config = telemetry_config(&config);

        let endpoint = telemetry_config.endpoint().expect("endpoint is set");
        assert_eq!(
            endpoint.url().to_string(),
            "http://builder-agent:1234/telemetry/proxy/api/v2/apmtelemetry"
        );
        assert_eq!(
            telemetry_config.telemetry_heartbeat_interval,
            Duration::from_secs(5)
        );
        assert_eq!(
            telemetry_config.telemetry_extended_heartbeat_interval,
            Duration::from_secs(2)
        );
        assert!(telemetry_config.session_id.is_some());
    }

    #[test]
    fn test_telemetry_config_defaults() {
        let config = Config::builder().build();

        let telemetry_config = telemetry_config(&config);

        let endpoint = telemetry_config.endpoint().expect("endpoint is set");
        assert_eq!(
            endpoint.url().to_string(),
            format!(
                "{}/telemetry/proxy/api/v2/apmtelemetry",
                config.trace_agent_url().trim_end_matches('/')
            )
        );
        assert_eq!(
            telemetry_config.telemetry_heartbeat_interval,
            Duration::from_secs(60)
        );
        assert_eq!(
            telemetry_config.telemetry_extended_heartbeat_interval,
            Duration::from_secs(86400)
        );
    }

    #[test]
    fn test_stop_telemetry_stops_worker_only_for_last_user() {
        let config = Config::builder().build();
        let users = AtomicUsize::new(0);
        let telemetry_cell = OnceLock::new();
        let handle = TestTelemetryHandle::new();
        let stop_calls = handle.stop_calls.clone();
        init_telemetry_inner(&config, Some(Box::new(handle)), &telemetry_cell);

        let user1 = TelemetryUser::register_with(&users, &telemetry_cell, &config)
            .expect("registration when enabled");
        let user2 = TelemetryUser::register_with(&users, &telemetry_cell, &config)
            .expect("registration when enabled");
        assert_eq!(users.load(Ordering::Relaxed), 2, "two users registered");

        assert!(
            !user1.trigger_stop(),
            "first of two users must not be the last"
        );
        assert_eq!(
            stop_calls.load(Ordering::Relaxed),
            0,
            "worker must not be signalled to stop while users remain"
        );
        assert_eq!(users.load(Ordering::Relaxed), 1);

        assert!(user2.trigger_stop(), "second of two users must be the last");
        assert_eq!(
            stop_calls.load(Ordering::Relaxed),
            1,
            "last user must signal the worker to stop"
        );
        assert_eq!(users.load(Ordering::Relaxed), 0);

        wait_telemetry_stopped_inner(Duration::from_secs(60), &telemetry_cell).unwrap();
    }

    #[test]
    fn test_registration_release_is_exactly_once() {
        let config = Config::builder().build();
        let users = AtomicUsize::new(0);
        let telemetry_cell = OnceLock::new();
        init_telemetry_inner(
            &config,
            Some(Box::new(TestTelemetryHandle::new())),
            &telemetry_cell,
        );

        // Dropped without an explicit `release`: the Drop safety net releases it.
        {
            let _user = TelemetryUser::register_with(&users, &telemetry_cell, &config)
                .expect("registration when enabled");
            assert_eq!(users.load(Ordering::Relaxed), 1, "register increments");
        }
        assert_eq!(
            users.load(Ordering::Relaxed),
            0,
            "dropping a registration must release it"
        );

        // Explicit `release` then drop: released exactly once
        let user = TelemetryUser::register_with(&users, &telemetry_cell, &config)
            .expect("registration when enabled");
        assert_eq!(users.load(Ordering::Relaxed), 1);
        assert!(user.trigger_stop(), "sole user is the last");
        assert_eq!(users.load(Ordering::Relaxed), 0);

        assert_eq!(
            users.load(Ordering::Relaxed),
            0,
            "a second release (on drop) must be a no-op"
        );
    }

    #[test]
    fn test_register_disabled_does_not_count() {
        let config = Config::builder().set_telemetry_enabled(false).build();
        let users = AtomicUsize::new(0);
        let telemetry_cell = OnceLock::new();
        // No registration when telemetry is disabled, so the count is never
        // incremented and such a user can never trigger a stop.
        assert!(
            TelemetryUser::register_with(&users, &telemetry_cell, &config).is_none(),
            "disabled telemetry must not register a user"
        );
        assert_eq!(
            users.load(Ordering::Relaxed),
            0,
            "count untouched when disabled"
        );
    }

    #[test]
    fn test_wait_telemetry_stopped_propagates_timeout() {
        let config = Config::builder().build();
        let telemetry_cell = OnceLock::new();
        let mut handle = TestTelemetryHandle::new();
        handle.shutdown_times_out = true;
        init_telemetry_inner(&config, Some(Box::new(handle)), &telemetry_cell);

        // A worker that fails to stop before the deadline must surface as an error
        // rather than a silent success.
        assert!(
            wait_telemetry_stopped_inner(Duration::from_secs(60), &telemetry_cell).is_err(),
            "a timed-out shutdown must propagate an error"
        );
    }

    #[test]
    fn test_wait_telemetry_stopped_disabled_is_ok() {
        let config = Config::builder().set_telemetry_enabled(false).build();
        let telemetry_cell = OnceLock::new();
        init_telemetry_inner(
            &config,
            Some(Box::new(TestTelemetryHandle::new())),
            &telemetry_cell,
        );

        // When telemetry is disabled the handle is never consulted, so waiting for
        // shutdown is a no-op success (never a spurious timeout).
        wait_telemetry_stopped_inner(Duration::from_secs(60), &telemetry_cell).unwrap();
    }

    #[test]
    fn test_add_log_error_telemetry_disabled() {
        let config = Config::builder().set_telemetry_enabled(false).build();

        let telemetry_cell = OnceLock::new();
        init_telemetry_inner(
            &config,
            Some(Box::new(TestTelemetryHandle::new())),
            &telemetry_cell,
        );

        let message = "test.error.telemetry.disabled";
        let stack_trace = Some("At telemetry.rs:42".to_string());
        add_log_error_inner(message, stack_trace.clone(), &telemetry_cell);

        let t = telemetry_cell.get().unwrap().lock().unwrap();
        let handle = t
            .handle
            .as_ref()
            .unwrap()
            .as_any()
            .downcast_ref::<TestTelemetryHandle>()
            .expect("Handle should be TestTelemetryHandle");

        assert!(!handle
            .logs
            .contains(&(message.to_string(), data::LogLevel::Error, stack_trace)));
    }

    #[test]
    fn test_add_log_error() {
        let config = Config::builder().build();

        let telemetry_cell = OnceLock::new();
        init_telemetry_inner(
            &config,
            Some(Box::new(TestTelemetryHandle::new())),
            &telemetry_cell,
        );

        let message = "test.error.default";
        let stack_trace = Some("At telemetry.rs:42".to_string());
        add_log_error_inner(message, stack_trace.clone(), &telemetry_cell);

        let t = telemetry_cell.get().unwrap().lock().unwrap();
        let handle = t
            .handle
            .as_ref()
            .unwrap()
            .as_any()
            .downcast_ref::<TestTelemetryHandle>()
            .expect("Handle should be TestTelemetryHandle");

        assert!(handle
            .logs
            .contains(&(message.to_string(), data::LogLevel::Error, stack_trace)));
    }

    #[test]
    fn test_add_log_error_log_collection_disabled() {
        let config = Config::builder()
            .set_telemetry_log_collection_enabled(false)
            .build();

        let telemetry_cell = OnceLock::new();
        init_telemetry_inner(
            &config,
            Some(Box::new(TestTelemetryHandle::new())),
            &telemetry_cell,
        );

        let message = "test.error.log_collection.disabled";
        let stack_trace = Some("At telemetry.rs:42".to_string());
        add_log_error_inner(message, stack_trace.clone(), &telemetry_cell);

        let t = telemetry_cell.get().unwrap().lock().unwrap();
        let handle = t
            .handle
            .as_ref()
            .unwrap()
            .as_any()
            .downcast_ref::<TestTelemetryHandle>()
            .expect("Handle should be TestTelemetryHandle");

        assert!(!handle
            .logs
            .contains(&(message.to_string(), data::LogLevel::Error, stack_trace)));
    }

    #[test]
    fn test_add_log_error_from_log_macros() {
        let config = Config::builder()
            .set_log_level_filter(crate::core::log::LevelFilter::Debug)
            .build();

        init_telemetry_inner(
            &config,
            Some(Box::new(TestTelemetryHandle::new())),
            &TELEMETRY,
        );

        let expected_messages = [
            "This is an error".to_string(),
            "This is an error with {config:?}".to_string(),
            "This is an error with {:?}".to_string(),
            "This is an error with multiple {} {}".to_string(),
        ];

        dd_debug!("This is a debug");
        dd_warn!("This is a warn");
        dd_error!("This is an error");
        dd_error!("This is an error with {config:?}");
        dd_error!("This is an error with {:?}", config);
        dd_error!(
            "This is an error with multiple {} {}",
            "detail 1",
            "detail 2"
        );

        let t = TELEMETRY.get().unwrap().lock().unwrap();
        let handle = t
            .handle
            .as_ref()
            .unwrap()
            .as_any()
            .downcast_ref::<TestTelemetryHandle>()
            .expect("Handle should be TestTelemetryHandle");

        // Errors are sent via Telemetry
        let logs = handle.logs.clone();
        expected_messages.iter().for_each(|message| {
            let log = logs.iter().find(|(msg, _, _)| msg == message);
            assert!(log.is_some());
            let (_, level, stack_trace) = log.unwrap();

            assert_eq!(*level, data::LogLevel::Error);
            assert!(stack_trace.is_some());
        });

        // Other levels not
        assert!(!logs.iter().any(|(msg, _, _)| msg == "This is an debug"));
        assert!(!logs.iter().any(|(msg, _, _)| msg == "This is an warn"));
    }

    #[test]
    fn test_notify_configuration_update() {
        let config = Config::builder().build();
        let telemetry_cell = OnceLock::new();
        init_telemetry_inner(
            &config,
            Some(Box::new(TestTelemetryHandle::new())),
            &telemetry_cell,
        );

        let config_id = Some("config-42".to_string());
        let test_provider =
            TestConfigurationProvider::new(data::ConfigurationOrigin::EnvVar, config_id.clone());

        notify_configuration_update_inner(&test_provider, &telemetry_cell);

        let t = telemetry_cell.get().unwrap().lock().unwrap();
        let handle = t
            .handle
            .as_ref()
            .unwrap()
            .as_any()
            .downcast_ref::<TestTelemetryHandle>()
            .expect("Handle should be TestTelemetryHandle");

        assert_eq!(handle.configurations.len(), 1);

        let sent_config = &handle.configurations[0];
        assert_eq!(sent_config.name, "DD_SERVICE");
        assert_eq!(sent_config.value.as_deref(), Some("test"));
        assert_eq!(sent_config.origin, data::ConfigurationOrigin::EnvVar);
        assert_eq!(sent_config.config_id, config_id);
    }

    #[test]
    fn test_notify_configuration_update_telemetry_disabled() {
        let config = Config::builder().set_telemetry_enabled(false).build();
        let telemetry_cell = OnceLock::new();
        init_telemetry_inner(
            &config,
            Some(Box::new(TestTelemetryHandle::new())),
            &telemetry_cell,
        );

        let test_provider = TestConfigurationProvider::new(data::ConfigurationOrigin::EnvVar, None);

        notify_configuration_update_inner(&test_provider, &telemetry_cell);

        let t = telemetry_cell.get().unwrap().lock().unwrap();
        let handle = t
            .handle
            .as_ref()
            .unwrap()
            .as_any()
            .downcast_ref::<TestTelemetryHandle>()
            .expect("Handle should be TestTelemetryHandle");

        // Should not send configuration when telemetry is disabled
        assert_eq!(handle.configurations.len(), 0);
    }

    #[test]
    fn test_notify_configuration_update_no_handle() {
        let telemetry_cell = OnceLock::new();
        // Don't initialize telemetry - no handle should be present

        let test_provider =
            TestConfigurationProvider::new(data::ConfigurationOrigin::Default, None);

        // Should not panic when no telemetry is initialized
        notify_configuration_update_inner(&test_provider, &telemetry_cell);
    }

    fn test_dependencies_reported_at_init(config: &Config) -> Vec<data::Dependency> {
        let telemetry_cell = OnceLock::new();
        init_telemetry_inner(
            config,
            Some(Box::new(TestTelemetryHandle::new())),
            &telemetry_cell,
        );
        let t = telemetry_cell.get().unwrap().lock().unwrap();
        t.handle
            .as_ref()
            .unwrap()
            .as_any()
            .downcast_ref::<TestTelemetryHandle>()
            .expect("Handle should be TestTelemetryHandle")
            .dependencies
            .clone()
    }

    #[test]
    fn test_init_dependency_collection_disabled() {
        let config = Config::builder()
            .set_telemetry_dependency_collection_enabled(false)
            .build();
        assert!(test_dependencies_reported_at_init(&config).is_empty());
    }

    fn test_report_dependencies(config: &Config) -> TestTelemetryHandle {
        let mut handle = TestTelemetryHandle::new();
        report_dependencies(&mut handle, config, || {
            (
                vec![data::Dependency {
                    name: "serde".to_string(),
                    version: Some("1.0.0".to_string()),
                    ..Default::default()
                }],
                Some(dependencies::Failure::CargoTreeFailed),
            )
        });
        handle
    }

    #[test]
    fn test_report_dependencies_not_collected_when_disabled() {
        let configs = [
            Config::builder()
                .set_telemetry_dependency_collection_enabled(false)
                .build(),
            Config::builder().set_telemetry_enabled(false).build(),
        ];
        for config in configs {
            let mut handle = TestTelemetryHandle::new();
            report_dependencies(&mut handle, &config, || {
                panic!("dependencies collected while disabled")
            });
            assert!(handle.dependencies.is_empty());
            assert!(handle.logs.is_empty());
        }
    }

    #[test]
    fn test_report_dependencies_logs_build_failure() {
        let handle = test_report_dependencies(&Config::builder().build());
        assert_eq!(handle.dependencies.len(), 1);
        assert_eq!(
            handle.logs,
            vec![(
                "Telemetry: dependency collection failed at build time: cargo_tree_failed"
                    .to_string(),
                data::LogLevel::Error,
                None
            )]
        );
    }

    #[test]
    fn test_report_dependencies_log_collection_disabled() {
        let config = Config::builder()
            .set_telemetry_log_collection_enabled(false)
            .build();
        let handle = test_report_dependencies(&config);
        assert_eq!(handle.dependencies.len(), 1);
        assert!(handle.logs.is_empty());
    }

    #[test]
    fn test_init_telemetry_if_enabled_skips_worker_when_disabled() {
        let config = Config::builder().set_telemetry_enabled(false).build();
        let telemetry_cell = OnceLock::new();
        super::init_telemetry_if_enabled(
            &config,
            Some(Box::new(TestTelemetryHandle::new())),
            &telemetry_cell,
        );
        assert!(
            telemetry_cell.get().is_none(),
            "disabled telemetry must not initialize a worker"
        );
    }

    /// Tests whose checks depend on whether the build script collected: CI also runs them
    /// without `DD_TELEMETRY_DEPENDENCY_COLLECTION_ENABLED`, filtered by this module's name.
    mod sca_build_collection {
        use super::*;

        /// Depends on whether the build script collected: by default only for release builds, so
        /// CI sets `DD_TELEMETRY_DEPENDENCY_COLLECTION_ENABLED=true` to test collection too.
        #[test]
        fn test_init_reports_dependencies() {
            let config = Config::builder().build();
            let reported = test_dependencies_reported_at_init(&config);
            if cfg!(dd_dependency_collection_enabled) {
                // This test harness's dependencies, so an empty graph doesn't pass.
                assert!(reported
                    .iter()
                    .any(|dependency| dependency.name == "libdd-telemetry"));
                assert_eq!(reported, dependencies::collect().0);
            } else {
                assert_eq!(reported, vec![]);
            }
        }
    }
}
