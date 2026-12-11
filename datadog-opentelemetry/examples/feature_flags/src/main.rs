// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Evaluates a Datadog feature flag through OpenFeature.
//!
//! Needs a local Datadog Agent with Remote Configuration enabled. Create a
//! boolean flag in Datadog for the service `feature_flags_example`, then run:
//!
//! ```sh
//! DD_ENV=dev cargo run -p feature_flags -- my-flag
//! ```
//!
//! The example evaluates the flag once per second for a few iterations, so
//! you can change the flag in Datadog and watch the value follow.

use std::time::Duration;

use datadog_opentelemetry::configuration::Config;
use datadog_opentelemetry::feature_flags::DatadogFlagsProvider;
use open_feature::{EvaluationContext, OpenFeature};

#[tokio::main]
async fn main() {
    let tracer_provider = datadog_opentelemetry::tracing()
        .with_config(
            Config::builder()
                .set_service("feature_flags_example".to_string())
                .build(),
        )
        .init();

    let flag_key = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "my-flag".to_string());
    let client = {
        let mut api = OpenFeature::singleton_mut().await;
        // Waits up to DD_EXPERIMENTAL_FLAGGING_PROVIDER_INITIALIZATION_TIMEOUT_MS
        // for the first flag configuration from the Agent.
        api.set_provider(DatadogFlagsProvider::new()).await;
        api.create_client()
    };

    let context = EvaluationContext::default()
        .with_targeting_key("user-123")
        .with_custom_field("country", "FR");

    for _ in 0..30 {
        let details = client
            .get_bool_details(&flag_key, Some(&context), None)
            .await;
        match details {
            Ok(details) => println!(
                "{flag_key} = {} (variant {:?}, reason {:?})",
                details.value, details.variant, details.reason
            ),
            Err(e) => println!(
                "{flag_key} -> default (error {:?}: {:?})",
                e.code, e.message
            ),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // Shutting down the tracer also flushes pending exposures.
    tracer_provider.shutdown().expect("tracer shutdown failed");
}
