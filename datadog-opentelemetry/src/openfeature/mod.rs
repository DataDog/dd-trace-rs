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
use crate::remote_config::{
    self, ParseError, ProductListener, RegisterError, RemoteConfigCapabilities,
    RemoteConfigContent, RemoteConfigProduct,
};
use state::FlagsState;

/// Default for `DD_EXPERIMENTAL_FLAGGING_PROVIDER_INITIALIZATION_TIMEOUT_MS`.
pub(crate) const DEFAULT_INITIALIZATION_TIMEOUT_MS: u64 = 10_000;

/// Sends buffered exposures now instead of at the next periodic flush.
///
/// Returns without waiting for the request to complete.
pub fn flush() {
    FlagsState::global().request_flush();
}

/// `FFE_FLAGS` payload: a Universal Flag Configuration, compiled once by libdd-ffe.
///
/// libdd-ffe is built without its own Remote Config integration, which targets
/// a different `libdd-remote-config` release, so the parser lives here.
struct FfeFlagsConfig(Arc<libdd_ffe::rules_based::Configuration>);

impl std::fmt::Debug for FfeFlagsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfeFlagsConfig").finish_non_exhaustive()
    }
}

impl RemoteConfigContent for FfeFlagsConfig {
    const PRODUCT: RemoteConfigProduct = RemoteConfigProduct::FfeFlags;

    fn parse(data: &[u8]) -> Result<Self, ParseError> {
        let ufc = libdd_ffe::rules_based::UniversalFlagConfig::from_json(data.to_vec())?;
        Ok(Self(Arc::new(
            libdd_ffe::rules_based::Configuration::from_server_response(ufc),
        )))
    }
}

/// Writes delivered flag configurations into [`FlagsState`].
struct FlagsListener(Arc<FlagsState>);

impl ProductListener<FfeFlagsConfig> for FlagsListener {
    fn apply(&self, path: &str, config: &FfeFlagsConfig) -> Result<(), String> {
        self.0.apply(path, Arc::clone(&config.0));
        Ok(())
    }

    fn remove(&self, path: &str) {
        self.0.remove(path);
    }
}

/// Subscribes the tracer's Remote Config client to `FFE_FLAGS`.
///
/// Goes through the same public hook an external crate would use. Called by
/// the span processor before the client starts.
pub(crate) fn register_remote_config(config: &Config) {
    if config.feature_flags_source() != FeatureFlagsSource::RemoteConfig {
        return;
    }
    match remote_config::register_product::<FfeFlagsConfig>(
        vec![RemoteConfigCapabilities::FfeFlagConfigurationRules],
        FlagsListener(FlagsState::global()),
    ) {
        // A later tracer in the same process reuses the first registration.
        Ok(()) | Err(RegisterError::AlreadyRegistered(_)) => {}
        Err(e) => crate::dd_error!("Feature flags: {e}"),
    }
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
