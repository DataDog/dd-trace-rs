// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Configuration for the Datadog tracing setup
//!
//! # Sources of configuration
//!
//! ```text
//! ^ Highest precedence
//! |
//! * Opentelemetry Resource object
//! |
//! * ConfigBuilder setters
//! |
//! * "DD" prefixed env variables
//! |
//! * Default values
//! |
//! v Lowest level of precedence
//! ```

#[allow(clippy::module_inception)]
mod configuration;
pub(crate) mod remote_config;
mod sources;
mod supported_configurations;

// Used by the metrics and logs readers; the trace export will use it unconditionally.
#[cfg(any(
    test,
    feature = "metrics-grpc",
    feature = "metrics-http",
    feature = "logs-grpc",
    feature = "logs-http"
))]
pub(crate) use configuration::otlp;
pub use configuration::{
    BaggageTagKeyFilter, Config, ConfigBuilder, OtlpProtocol, TracePropagationBehaviorExtract,
    TracePropagationStyle,
};
pub(crate) use configuration::{
    ConfigParser, ConfigurationProvider, HttpErrorStatuses, RemoteConfigUpdate,
};

mod sampling_rule_config;
pub use sampling_rule_config::{ParsedSamplingRules, SamplingRuleConfig};
