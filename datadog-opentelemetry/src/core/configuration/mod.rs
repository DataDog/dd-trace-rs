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

pub use configuration::{
    BaggageTagKeyFilter, Config, ConfigBuilder, OtlpProtocol, TracePropagationBehaviorExtract,
    TracePropagationStyle,
};
pub(crate) use configuration::{
    ConfigParser, ConfigurationProvider, HttpErrorStatuses, RemoteConfigUpdate,
};

mod query_string_obfuscation;
pub(crate) use query_string_obfuscation::QueryStringObfuscation;

mod sampling_rule_config;
pub use sampling_rule_config::{ParsedSamplingRules, SamplingRuleConfig};

mod span_sampling_rule_config;
pub(crate) use span_sampling_rule_config::ParsedSpanSamplingRules;
pub use span_sampling_rule_config::SpanSamplingRuleConfig;
