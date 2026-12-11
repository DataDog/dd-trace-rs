// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! OpenFeature provider backed by the Datadog flag configuration. (stub)

/// OpenFeature provider that evaluates Datadog feature flags.
pub struct DatadogFlagsProvider {}

impl DatadogFlagsProvider {
    /// Creates a provider wired to the tracer's feature flag configuration.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {}
    }
}
