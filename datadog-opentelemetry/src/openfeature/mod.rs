// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Datadog Feature Flags as an [OpenFeature](https://openfeature.dev) provider.
//!
//! **Experimental.** Enable the `feature-flags` cargo feature, set
//! `DD_EXPERIMENTAL_FLAGGING_PROVIDER_ENABLED=true`, initialize the tracer and
//! register [`DatadogProvider`]. See [`DatadogProvider`] for an example.
//!
//! [`open_feature`] is re-exported so the provider and the application use the
//! same OpenFeature SDK version.

mod agentless;
mod exposures;
mod metrics;
mod provider;
pub(crate) mod state;

pub use open_feature;
pub use provider::{
    DatadogProvider, ALLOCATION_KEY_METADATA_KEY, DEFAULT_VALUE_ERROR_CODE, DO_LOG_METADATA_KEY,
    FLAG_DISABLED_ERROR_CODE, SPLIT_SERIAL_ID_METADATA_KEY,
};

use std::sync::Arc;

use libdd_shared_runtime::BasicRuntime;

use crate::core::configuration::{Config, FeatureFlagsSource};
use state::FlagsState;

/// Default for `DD_EXPERIMENTAL_FLAGGING_PROVIDER_INITIALIZATION_TIMEOUT_MS`.
pub(crate) const DEFAULT_INITIALIZATION_TIMEOUT_MS: u64 = 10_000;

/// Sends buffered exposures now instead of at the next periodic flush.
///
/// Returns without waiting for the request to complete.
pub fn flush() {
    FlagsState::global().request_flush();
}

/// Called by the span processor once the tracer runtime runs.
pub(crate) fn start(config: &Config, rc_started: bool, runtime: &Arc<BasicRuntime>) {
    let state = FlagsState::global();
    let active = match config.feature_flags_source() {
        FeatureFlagsSource::Agentless => {
            match agentless::AgentlessSource::start(config, Arc::clone(&state), runtime) {
                Ok(()) => true,
                Err(e) => {
                    crate::dd_error!("Feature flags: agentless delivery did not start: {e}");
                    false
                }
            }
        }
        FeatureFlagsSource::RemoteConfig => rc_started,
        FeatureFlagsSource::Disabled => false,
    };
    state.set_delivery(active, config.feature_flags_initialization_timeout_ms());
    if active && config.feature_flags_exposures_enabled() {
        if let Err(e) = exposures::ExposureWriter::start(config, state, runtime) {
            crate::dd_error!("Feature flags: exposure writer did not start: {e}");
        }
    }
}
