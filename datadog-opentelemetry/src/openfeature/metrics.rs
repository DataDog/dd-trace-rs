// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! `feature_flag.evaluations` counter, recorded through the global OpenTelemetry
//! meter provider. With `DD_METRICS_OTEL_ENABLED=true` and
//! [`crate::metrics`] initialized, the counter is exported over OTLP like the
//! other Datadog SDKs. Initialize metrics before the first evaluation: the
//! counter is created once, on first use.

use std::sync::OnceLock;

use libdd_ffe::rules_based::{Assignment, AssignmentReason};
use opentelemetry::metrics::Counter;
use opentelemetry::KeyValue;

const METER_NAME: &str = "ddtrace.openfeature";
const METRIC_NAME: &str = "feature_flag.evaluations";
const METRIC_UNIT: &str = "{evaluation}";
const METRIC_DESCRIPTION: &str = "Number of feature flag evaluations";

static COUNTER: OnceLock<Counter<u64>> = OnceLock::new();

/// Lowercase attributes of one evaluation.
pub(crate) struct EvaluationOutcome {
    variant: Option<String>,
    allocation_key: Option<String>,
    reason: &'static str,
    error_type: Option<&'static str>,
}

impl EvaluationOutcome {
    pub(crate) fn assigned(assignment: &Assignment) -> Self {
        Self {
            variant: Some(assignment.variation_key.to_string()),
            allocation_key: Some(assignment.allocation_key.to_string()),
            reason: match assignment.reason {
                AssignmentReason::TargetingMatch => "targeting_match",
                AssignmentReason::Split => "split",
                AssignmentReason::Static => "static",
                AssignmentReason::Default => "default",
            },
            error_type: None,
        }
    }

    /// An evaluation that returned the caller default without an error.
    pub(crate) fn reason(reason: &'static str) -> Self {
        Self {
            variant: None,
            allocation_key: None,
            reason,
            error_type: None,
        }
    }

    pub(crate) fn error(error_type: &'static str) -> Self {
        Self {
            variant: None,
            allocation_key: None,
            reason: "error",
            error_type: Some(error_type),
        }
    }

    fn attributes(self, flag_key: &str) -> Vec<KeyValue> {
        let mut attributes = vec![
            KeyValue::new("feature_flag.key", flag_key.to_owned()),
            KeyValue::new(
                "feature_flag.result.variant",
                self.variant.unwrap_or_default(),
            ),
            KeyValue::new("feature_flag.result.reason", self.reason),
        ];
        if let Some(allocation_key) = self.allocation_key {
            attributes.push(KeyValue::new(
                "feature_flag.result.allocation_key",
                allocation_key,
            ));
        }
        if let Some(error_type) = self.error_type {
            attributes.push(KeyValue::new("error.type", error_type));
        }
        attributes
    }
}

pub(crate) fn record(flag_key: &str, outcome: EvaluationOutcome) {
    let counter = COUNTER.get_or_init(|| {
        opentelemetry::global::meter(METER_NAME)
            .u64_counter(METRIC_NAME)
            .with_unit(METRIC_UNIT)
            .with_description(METRIC_DESCRIPTION)
            .build()
    });
    counter.add(1, &outcome.attributes(flag_key));
}
