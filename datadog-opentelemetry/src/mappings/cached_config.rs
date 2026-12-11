// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use crate::{
    core::configuration::{Config, HttpErrorStatuses, QueryStringObfuscation},
    otlp_utils::traces,
};

pub(crate) const VERSION_KEY: &str = "version";

#[derive(Debug, Clone)]
pub(crate) struct CachedConfig {
    pub tracer_version: String,
    pub service: String,
    pub global_tags: Vec<(String, String)>,
    pub version: Option<String>,
    pub http_server_error_statuses: HttpErrorStatuses,
    pub http_client_error_statuses: HttpErrorStatuses,
    pub query_string_obfuscation: QueryStringObfuscation,
    pub language: String,
    pub runtime_id: String,
    pub process_id: f64,
    /// Keep the OpenTelemetry attribute keys, instead of renaming HTTP ones to Datadog keys.
    /// Only set when traces are exported over OTLP.
    pub otel_semantics: bool,
}

impl CachedConfig {
    pub fn new(cfg: &Config) -> Self {
        let service = cfg.service().to_string();

        let global_tags = cfg
            .global_tags()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();

        let version = cfg.version().map(String::from);

        Self {
            tracer_version: cfg.tracer_version().to_string(),
            service,
            global_tags,
            version,
            http_server_error_statuses: cfg.trace_http_server_error_statuses().clone(),
            http_client_error_statuses: cfg.trace_http_client_error_statuses().clone(),
            query_string_obfuscation: cfg.trace_obfuscation_query_string_regexp().clone(),
            language: cfg.language().to_string(),
            runtime_id: cfg.runtime_id().to_string(),
            process_id: f64::from(std::process::id()),
            otel_semantics: cfg.trace_otel_semantics_enabled() && traces::enabled(cfg),
        }
    }
}
