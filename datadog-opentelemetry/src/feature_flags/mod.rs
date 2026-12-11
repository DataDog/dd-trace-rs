// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Datadog Feature Flags, exposed as an [OpenFeature](https://openfeature.dev) provider.
//!
//! **Experimental.** Enable the `feature-flags` cargo feature, initialize the
//! tracer, then register [`DatadogFlagsProvider`] with OpenFeature:
//!
//! ```no_run
//! # async fn run() {
//! let _tracer = datadog_opentelemetry::tracing().init();
//!
//! let mut api = open_feature::OpenFeature::singleton_mut().await;
//! api.set_provider(datadog_opentelemetry::feature_flags::DatadogFlagsProvider::new())
//!     .await;
//! let client = api.create_client();
//! drop(api);
//!
//! let enabled = client
//!     .get_bool_value("my-flag", None, None)
//!     .await
//!     .unwrap_or(false);
//! # }
//! ```
//!
//! Flag configurations are delivered by the Datadog Agent through Remote
//! Configuration, so `DD_REMOTE_CONFIGURATION_ENABLED` must be on (the
//! default) and the tracer must be enabled. Evaluations happen locally.
//! Exposures (which subject saw which variant) are sent through the Agent's
//! EVP proxy unless `DD_FEATURE_FLAGS_EXPOSURES_DATADOG_LOGGING_ENABLED=false`.
//!
//! Configuration:
//! * `DD_FEATURE_FLAGS_ENABLED` (default `true`): subscribe to flag configurations.
//! * `DD_FEATURE_FLAGS_EXPOSURES_DATADOG_LOGGING_ENABLED` (default `true`): report exposures.
//! * `DD_EXPERIMENTAL_FLAGGING_PROVIDER_INITIALIZATION_TIMEOUT_MS` (default `10000`): how long
//!   provider initialization waits for a first configuration.

pub(crate) mod exposures;
mod provider;
pub(crate) mod state;

pub use provider::DatadogFlagsProvider;
