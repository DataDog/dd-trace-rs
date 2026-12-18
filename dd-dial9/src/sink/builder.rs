// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Builder and configuration validation for the Datadog profile uploader.

use std::num::NonZeroU32;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use libdd_common::tag::Tag;

use super::{
    DEFAULT_FLUSH_PERIOD, DEFAULT_QUEUE_BYTE_LIMIT, DEFAULT_SHUTDOWN_TIMEOUT, UPLOAD_TIMEOUT,
};
use crate::convert::grouping::GroupingConfig;
use crate::export::{DEFAULT_AGENT_URL, Endpoint, EndpointSpec, UploaderConfig};

/// Validated, default-resolved uploader configuration produced by
/// [`Dial9UploaderBuilder::resolve`].
pub(super) struct ResolvedUploaderConfig {
    pub(super) config: UploaderConfig,
    pub(super) queue_byte_limit: usize,
    pub(super) upload_timeout: Duration,
    pub(super) flush_period: Duration,
    pub(super) shutdown_timeout: Duration,
    pub(super) grouping_config: GroupingConfig,
    #[cfg(feature = "stack-traces")]
    pub(super) stack_traces: bool,
}

/// Builder for the Datadog profile uploader.
#[derive(Debug)]
pub struct Dial9UploaderBuilder {
    endpoint: Option<Endpoint>,
    service: Option<String>,
    env: Option<String>,
    version: Option<String>,
    family: Option<String>,
    queue_byte_limit: Option<usize>,
    flush_period: Option<Duration>,
    shutdown_timeout: Option<Duration>,
    grouping_period: Option<Duration>,
    grouping_threshold: Option<Duration>,
    budget_period: Option<Duration>,
    budget_bytes: Option<u32>,
    grouping_disabled: bool,
    #[cfg(feature = "stack-traces")]
    stack_traces: bool,
}

impl Dial9UploaderBuilder {
    pub(crate) fn new() -> Self {
        Self {
            endpoint: None,
            service: None,
            env: None,
            version: None,
            family: None,
            queue_byte_limit: None,
            flush_period: None,
            shutdown_timeout: None,
            grouping_period: None,
            grouping_threshold: None,
            budget_period: None,
            budget_bytes: None,
            grouping_disabled: false,
            #[cfg(feature = "stack-traces")]
            stack_traces: false,
        }
    }

    /// Sets the upload target (default: local Datadog Agent at [`DEFAULT_AGENT_URL`]).
    pub fn endpoint(mut self, endpoint: Endpoint) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    /// Sets the `service` profile tag. Required.
    pub fn service(mut self, service: impl Into<String>) -> Self {
        self.service = Some(service.into());
        self
    }

    /// Sets the optional `env` profile tag. Omitted when unset.
    pub fn env(mut self, env: impl Into<String>) -> Self {
        self.env = Some(env.into());
        self
    }

    /// Sets the optional `version` profile tag. Omitted when unset.
    pub fn version(mut self, version: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self
    }

    /// Overrides the timeline `family` tag (default: `"rust"`).
    pub fn family(mut self, family: impl Into<String>) -> Self {
        self.family = Some(family.into());
        self
    }

    /// Bounds the upload queue at `byte_limit` bytes of queued segment payload (default: 32 MiB).
    /// Must be greater than zero.
    pub fn queue_byte_limit(mut self, byte_limit: usize) -> Self {
        self.queue_byte_limit = Some(byte_limit);
        self
    }

    /// Sets how often the uploader drains its queue and uploads (default: 60 s). Must be greater
    /// than zero.
    pub fn flush_period(mut self, period: Duration) -> Self {
        self.flush_period = Some(period);
        self
    }

    /// Sets how long shutdown waits for the uploader thread to drain and flush before detaching it
    /// (default: 5 s; zero detaches immediately).
    pub fn shutdown_timeout(mut self, timeout: Duration) -> Self {
        self.shutdown_timeout = Some(timeout);
        self
    }

    /// Sets the grouping bucket width (default: 1 ms; see [`GroupingConfig::bucket_period`]).
    /// Another way to look at it is as a sampling period once grouping is on. Must be greater than
    /// zero.
    pub fn grouping_period(mut self, period: Duration) -> Self {
        self.grouping_period = Some(period);
        self
    }

    /// Sets the duration threshold below which events are grouped once the budget is consumed
    /// (default: 1 ms; see [`GroupingConfig::grouping_duration_threshold`]). Must be greater than
    /// zero.
    pub fn grouping_threshold(mut self, threshold: Duration) -> Self {
        self.grouping_threshold = Some(threshold);
        self
    }

    /// Sets the unscaled per-upload-window event-size budget in bytes (default: 128 MiB). Scaled
    /// down by `budget_period / flush_period` for each budget period. Normally calibrated against
    /// libdatadog's compressed-profile cap; override only for experimentation or exceptional
    /// workloads. Must be greater than zero.
    pub fn budget_bytes(mut self, bytes: u32) -> Self {
        self.budget_bytes = Some(bytes);
        self
    }

    /// Sets how often the event-size budget reloads (default: 5 s; see
    /// [`GroupingConfig::budget_period`]). Must be greater than zero.
    pub fn budget_period(mut self, period: Duration) -> Self {
        self.budget_period = Some(period);
        self
    }

    /// Disables budget-driven grouping (wake coalescing remains active, as it is orthogonal to the
    /// budget). Overrides [`grouping_period`](Self::grouping_period),
    /// [`grouping_threshold`](Self::grouping_threshold), [`budget_bytes`](Self::budget_bytes),
    /// and [`budget_period`](Self::budget_period).
    pub fn without_grouping(mut self) -> Self {
        self.grouping_disabled = true;
        self
    }

    /// Enables stack-trace symbolization and eager symbolizer warm-up on the uploader thread
    /// (default: `false`).
    #[cfg(feature = "stack-traces")]
    pub fn stack_traces(mut self, enabled: bool) -> Self {
        self.stack_traces = enabled;
        self
    }

    /// Validates all builder fields and resolves defaults into a [`ResolvedUploaderConfig`].
    pub(super) fn resolve(self) -> anyhow::Result<ResolvedUploaderConfig> {
        let tags = self.resolve_tags()?;

        let queue_byte_limit = self.queue_byte_limit.unwrap_or(DEFAULT_QUEUE_BYTE_LIMIT);
        anyhow::ensure!(
            queue_byte_limit > 0,
            "queue byte limit must be greater than zero"
        );

        let flush_period = self.flush_period.unwrap_or(DEFAULT_FLUSH_PERIOD);
        anyhow::ensure!(
            flush_period > Duration::ZERO,
            "flush period must be greater than zero"
        );

        let shutdown_timeout = self.shutdown_timeout.unwrap_or(DEFAULT_SHUTDOWN_TIMEOUT);
        let grouping_config = self.resolve_grouping(flush_period)?;
        let endpoint = resolve_endpoint(self.endpoint)?;
        let family = self.family.unwrap_or_else(|| "rust".to_string());

        Ok(ResolvedUploaderConfig {
            config: UploaderConfig {
                endpoint,
                tags,
                family,
            },
            queue_byte_limit,
            upload_timeout: UPLOAD_TIMEOUT,
            flush_period,
            shutdown_timeout,
            grouping_config,
            #[cfg(feature = "stack-traces")]
            stack_traces: self.stack_traces,
        })
    }

    fn resolve_tags(&self) -> anyhow::Result<Vec<Tag>> {
        let service = self
            .service
            .as_deref()
            .context("no service name set; call `Dial9UploaderBuilder::service`")?;

        let mut tags = vec![
            Tag::new("service", service).context("invalid `service` tag")?,
            Tag::new("language", "rust").context("invalid `language` tag")?,
            Tag::new("runtime", "tokio").context("invalid `runtime` tag")?,
            Tag::new("runtime-id", runtime_id()).context("invalid `runtime-id` tag")?,
        ];

        if let Some(env) = &self.env {
            tags.push(Tag::new("env", env).context("invalid `env` tag")?);
        }

        if let Some(version) = &self.version {
            tags.push(Tag::new("version", version).context("invalid `version` tag")?);
        }

        Ok(tags)
    }

    fn resolve_grouping(&self, flush_period: Duration) -> anyhow::Result<GroupingConfig> {
        if self.grouping_disabled {
            return Ok(GroupingConfig::disabled());
        }

        let defaults = GroupingConfig::default();
        let mut grouping_config = GroupingConfig::new(
            self.grouping_period
                .unwrap_or_else(|| defaults.bucket_period()),
            self.grouping_threshold
                .unwrap_or_else(|| defaults.grouping_duration_threshold()),
        )?;

        if let Some(budget_period) = self.budget_period {
            grouping_config = grouping_config.with_budget_period(budget_period)?;
        }

        let unscaled_budget = match self.budget_bytes {
            Some(bytes) => {
                NonZeroU32::new(bytes).context("grouping budget bytes must be greater than zero")?
            }
            None => defaults
                .budget_bytes
                .expect("default GroupingConfig has a budget"),
        };

        // Scale the per-upload-window budget down to one budget period.
        grouping_config.budget_bytes = Some(GroupingConfig::scale_to_upload_window(
            unscaled_budget,
            grouping_config.budget_period_ns,
            flush_period,
        ));

        Ok(grouping_config)
    }
}

fn resolve_endpoint(endpoint: Option<Endpoint>) -> anyhow::Result<EndpointSpec> {
    let endpoint = endpoint.unwrap_or_else(|| Endpoint::Agent {
        url: DEFAULT_AGENT_URL.to_string(),
    });

    match endpoint {
        Endpoint::Agent { url } => {
            let uri = libdd_common::parse_uri(&url)
                .with_context(|| format!("{url:?} is not a valid agent URL"))?;
            anyhow::ensure!(
                matches!(uri.scheme_str(), Some("http" | "https" | "unix")),
                "{url:?} must use an http://, https://, or unix:// scheme"
            );
            EndpointSpec::agent(uri)
        }
        Endpoint::Agentless { site, api_key } => EndpointSpec::agentless(site, api_key),
    }
}

/// Best-effort unique id for this process run (avoids a `uuid` dependency).
fn runtime_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}-{:x}", std::process::id(), nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_builder(url: &str) -> Dial9UploaderBuilder {
        Dial9UploaderBuilder::new()
            .endpoint(Endpoint::Agent {
                url: url.to_string(),
            })
            .service("builder-test")
    }

    fn tag_value<'a>(tags: &'a [Tag], key: &str) -> Option<&'a str> {
        tags.iter()
            .find(|t| {
                t.as_ref().starts_with(key) && t.as_ref().as_bytes().get(key.len()) == Some(&b':')
            })
            .map(|t| &t.as_ref()[key.len() + 1..])
    }

    #[test]
    fn missing_endpoint_defaults_to_the_local_agent() {
        let resolved = Dial9UploaderBuilder::new()
            .service("builder-test")
            .resolve()
            .expect("the default agent endpoint must resolve");

        assert!(matches!(resolved.config.endpoint, EndpointSpec::Agent(_)));
        assert_eq!(
            tag_value(&resolved.config.tags, "service"),
            Some("builder-test")
        );
        assert_eq!(tag_value(&resolved.config.tags, "language"), Some("rust"));
        assert_eq!(tag_value(&resolved.config.tags, "runtime"), Some("tokio"));
        assert!(tag_value(&resolved.config.tags, "runtime-id").is_some());
        assert_eq!(tag_value(&resolved.config.tags, "env"), None);
        assert_eq!(tag_value(&resolved.config.tags, "version"), None);
        assert_eq!(resolved.config.family, "rust");
        assert_eq!(resolved.queue_byte_limit, DEFAULT_QUEUE_BYTE_LIMIT);
        assert_eq!(resolved.flush_period, DEFAULT_FLUSH_PERIOD);
        assert_eq!(resolved.shutdown_timeout, DEFAULT_SHUTDOWN_TIMEOUT);
        assert_eq!(resolved.upload_timeout, UPLOAD_TIMEOUT);
        assert!(resolved.grouping_config.is_enabled());
    }

    #[test]
    fn missing_service_is_a_resolve_error() {
        let err = Dial9UploaderBuilder::new()
            .endpoint(Endpoint::Agent {
                url: "http://127.0.0.1:9".to_string(),
            })
            .resolve()
            .err()
            .expect("service is required");
        assert!(err.to_string().contains("no service name set"));
    }

    #[test]
    fn builder_overrides_are_accepted() {
        let resolved = agent_builder("http://127.0.0.1:9")
            .env("staging")
            .version("0.1.0")
            .family("custom")
            .queue_byte_limit(1024)
            .flush_period(Duration::from_secs(30))
            .shutdown_timeout(Duration::from_millis(100))
            .resolve()
            .expect("overrides must resolve");

        assert_eq!(tag_value(&resolved.config.tags, "env"), Some("staging"));
        assert_eq!(tag_value(&resolved.config.tags, "version"), Some("0.1.0"));
        assert_eq!(resolved.config.family, "custom");
        assert_eq!(resolved.queue_byte_limit, 1024);
        assert_eq!(resolved.flush_period, Duration::from_secs(30));
        assert_eq!(resolved.shutdown_timeout, Duration::from_millis(100));
    }

    #[test]
    fn grouping_knobs_and_budget_scaling_are_applied() {
        let resolved = agent_builder("http://127.0.0.1:9")
            .flush_period(Duration::from_secs(60))
            .grouping_period(Duration::from_millis(10))
            .grouping_threshold(Duration::from_micros(500))
            .budget_period(Duration::from_secs(5))
            .budget_bytes(12_000)
            .resolve()
            .expect("grouping knobs must resolve");

        assert_eq!(
            resolved.grouping_config.bucket_period(),
            Duration::from_millis(10)
        );
        assert_eq!(
            resolved.grouping_config.grouping_duration_threshold(),
            Duration::from_micros(500)
        );
        assert_eq!(
            resolved.grouping_config.budget_period(),
            Duration::from_secs(5)
        );
        // 12_000 bytes over 60 s scaled to a 5 s budget period -> 1_000 bytes.
        assert_eq!(
            resolved.grouping_config.budget_bytes,
            NonZeroU32::new(1_000)
        );
    }

    #[test]
    fn default_budget_is_scaled_to_flush_period() {
        let resolved = agent_builder("http://127.0.0.1:9")
            .flush_period(Duration::from_secs(60))
            .budget_period(Duration::from_secs(5))
            .resolve()
            .expect("default budget must resolve");

        // 128 MiB * 5 s / 60 s = 11_184_810 bytes.
        assert_eq!(
            resolved.grouping_config.budget_bytes,
            NonZeroU32::new(11_184_810)
        );
    }

    #[test]
    fn flush_period_at_or_below_budget_period_leaves_budget_unscaled() {
        for flush in [Duration::from_secs(5), Duration::from_secs(2)] {
            let resolved = agent_builder("http://127.0.0.1:9")
                .flush_period(flush)
                .budget_period(Duration::from_secs(5))
                .budget_bytes(12_000)
                .resolve()
                .expect("must resolve");
            assert_eq!(
                resolved.grouping_config.budget_bytes,
                NonZeroU32::new(12_000)
            );
        }
    }

    #[test]
    fn without_grouping_overrides_grouping_knobs() {
        let resolved = agent_builder("http://127.0.0.1:9")
            .grouping_period(Duration::ZERO)
            .budget_bytes(0)
            .without_grouping()
            .resolve()
            .expect("without_grouping must resolve");
        assert!(!resolved.grouping_config.is_enabled());
    }

    #[test]
    fn a_zero_grouping_period_is_rejected() {
        let err = agent_builder("http://127.0.0.1:9")
            .grouping_period(Duration::ZERO)
            .resolve()
            .err()
            .expect("zero grouping period must be rejected");
        assert!(err.to_string().contains("grouping bucket period"));
    }

    #[test]
    fn a_zero_grouping_threshold_is_rejected() {
        let err = agent_builder("http://127.0.0.1:9")
            .grouping_threshold(Duration::ZERO)
            .resolve()
            .err()
            .expect("zero grouping threshold must be rejected");
        assert!(err.to_string().contains("grouping duration threshold"));
    }

    #[test]
    fn a_zero_budget_period_is_rejected() {
        let err = agent_builder("http://127.0.0.1:9")
            .budget_period(Duration::ZERO)
            .resolve()
            .err()
            .expect("zero budget period must be rejected");
        assert!(err.to_string().contains("grouping budget period"));
    }

    #[test]
    fn a_zero_budget_bytes_is_rejected() {
        let err = agent_builder("http://127.0.0.1:9")
            .budget_bytes(0)
            .resolve()
            .err()
            .expect("zero budget bytes must be rejected");
        assert!(err.to_string().contains("grouping budget bytes"));
    }

    #[test]
    fn a_zero_queue_byte_limit_is_rejected() {
        let err = agent_builder("http://127.0.0.1:9")
            .queue_byte_limit(0)
            .resolve()
            .err()
            .expect("zero limit must be rejected");
        assert!(err.to_string().contains("queue byte limit"));
    }

    #[test]
    fn a_zero_flush_period_is_rejected() {
        let err = agent_builder("http://127.0.0.1:9")
            .flush_period(Duration::ZERO)
            .resolve()
            .err()
            .expect("zero flush period must be rejected");
        assert!(err.to_string().contains("flush period"));
    }

    #[test]
    fn malformed_url_fails_resolve() {
        assert!(agent_builder("not a url").resolve().is_err());
    }

    #[test]
    fn schemeless_agent_url_fails_resolve() {
        let err = agent_builder("127.0.0.1:8126")
            .resolve()
            .err()
            .expect("scheme-less agent URL must be rejected");
        assert!(err.to_string().contains("scheme"));
    }

    #[test]
    fn unix_socket_agent_url_resolves() {
        let resolved = agent_builder("unix:///var/run/datadog/apm.socket")
            .resolve()
            .expect("unix socket agent URL must resolve");

        let EndpointSpec::Agent(endpoint) = resolved.config.endpoint else {
            panic!("expected Agent endpoint");
        };
        assert_eq!(endpoint.url.scheme_str(), Some("unix"));
        assert_eq!(endpoint.url.path(), "/profiling/v1/input");
        let path = libdd_common::connector::uds::socket_path_from_uri(&endpoint.url)
            .expect("unix socket URI must decode back to the socket path");
        assert_eq!(path, std::path::Path::new("/var/run/datadog/apm.socket"));
    }

    #[test]
    fn empty_unix_socket_url_fails_resolve() {
        assert!(agent_builder("unix://").resolve().is_err());
    }

    #[test]
    fn unsupported_agent_url_scheme_fails_resolve() {
        for url in [
            "ftp://127.0.0.1:8126",
            "file:///tmp/profile.out",
            r"windows:\\.\pipe\dd-agent",
        ] {
            let err = agent_builder(url)
                .resolve()
                .err()
                .unwrap_or_else(|| panic!("{url:?} must be rejected"));
            assert!(err.to_string().contains("scheme"), "err: {err}");
        }
    }

    #[test]
    fn malformed_agentless_site_fails_resolve() {
        let err = Dial9UploaderBuilder::new()
            .endpoint(Endpoint::Agentless {
                site: "us5 datadoghq".to_string(),
                api_key: "key".to_string(),
            })
            .service("svc")
            .resolve()
            .err()
            .expect("malformed agentless site must be rejected");
        assert!(err.to_string().contains("invalid agentless site"));
    }

    #[test]
    fn empty_agentless_site_fails_resolve() {
        let err = Dial9UploaderBuilder::new()
            .endpoint(Endpoint::Agentless {
                site: String::new(),
                api_key: "key".to_string(),
            })
            .service("svc")
            .resolve()
            .err()
            .expect("empty agentless site must be rejected");
        assert!(err.to_string().contains("site"));
    }

    #[test]
    fn empty_agentless_api_key_fails_resolve() {
        let err = Dial9UploaderBuilder::new()
            .endpoint(Endpoint::Agentless {
                site: "datadoghq.com".to_string(),
                api_key: String::new(),
            })
            .service("svc")
            .resolve()
            .err()
            .expect("empty agentless API key must be rejected");
        assert!(err.to_string().contains("api_key"));
    }

    #[test]
    fn well_formed_agentless_endpoint_resolves() {
        let resolved = Dial9UploaderBuilder::new()
            .endpoint(Endpoint::Agentless {
                site: "datadoghq.com".to_string(),
                api_key: "not-a-real-key".to_string(),
            })
            .service("svc")
            .resolve()
            .expect("a valid agentless target must resolve");
        assert!(matches!(
            resolved.config.endpoint,
            EndpointSpec::Agentless(_)
        ));
    }

    #[test]
    fn debug_of_builder_redacts_api_key() {
        let builder = Dial9UploaderBuilder::new()
            .endpoint(Endpoint::Agentless {
                site: "datadoghq.com".to_string(),
                api_key: "super-secret-key".to_string(),
            })
            .service("builder-test");
        let rendered = format!("{builder:?}");
        assert!(rendered.contains("[redacted]"), "rendered: {rendered}");
        assert!(
            !rendered.contains("super-secret-key"),
            "rendered: {rendered}"
        );
    }

    #[test]
    fn runtime_id_is_well_formed() {
        let id = runtime_id();
        let (pid, nanos) = id.split_once('-').expect("pid-nanos shape");
        assert!(u64::from_str_radix(pid, 16).is_ok());
        assert!(u64::from_str_radix(nanos, 16).is_ok());
    }

    #[test]
    fn invalid_tag_values_fail_resolve() {
        let empty_svc = Dial9UploaderBuilder::new()
            .service("")
            .resolve()
            .err()
            .expect("empty service tag must be rejected");
        assert!(empty_svc.to_string().contains("invalid `service` tag"));

        let bad_env = agent_builder("http://127.0.0.1:9")
            .env("x:")
            .resolve()
            .err()
            .expect("colon-terminated env tag must be rejected");
        assert!(bad_env.to_string().contains("invalid `env` tag"));
    }

    #[test]
    #[cfg(feature = "stack-traces")]
    fn stack_traces_knob_propagates_to_resolved_config() {
        let default = agent_builder("http://127.0.0.1:9")
            .resolve()
            .expect("default must resolve");
        assert!(!default.stack_traces);

        let enabled = agent_builder("http://127.0.0.1:9")
            .stack_traces(true)
            .resolve()
            .expect("stack_traces(true) must resolve");
        assert!(enabled.stack_traces);
    }
}
