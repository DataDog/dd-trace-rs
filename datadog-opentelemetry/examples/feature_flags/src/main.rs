// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Evaluates Datadog feature flags through OpenFeature.
//!
//! See `README.md` next to this crate for how to run it against a local test
//! agent (no Datadog account needed) or a real Datadog Agent.
//!
//! Every two seconds it evaluates two flags for a few users and prints the
//! results whenever they change:
//! * `new-checkout` (boolean), targeted by the user's `country` attribute;
//! * `button-color` (string), a 50/50 experiment split on the user id.

use std::time::Duration;

use datadog_opentelemetry::configuration::Config;
use datadog_opentelemetry::feature_flags::open_feature::{
    Client, EvaluationContext, EvaluationReason, OpenFeature,
};
use datadog_opentelemetry::feature_flags::DatadogFlagsProvider;

/// (user id, country)
const USERS: [(&str, &str); 4] = [
    ("alice", "FR"),
    ("bob", "US"),
    ("carol", "US"),
    ("dave", "DE"),
];

#[tokio::main]
async fn main() {
    let iterations: u32 = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse().ok())
        .unwrap_or(60);

    // The tracer runs Remote Configuration, which delivers the flags.
    let tracer_provider = datadog_opentelemetry::tracing()
        .with_config(
            Config::builder()
                .set_service("feature-flags-sample".to_string())
                .build(),
        )
        .init();

    println!("Registering the Datadog provider (waits for the first flag configuration)...");
    let client = {
        let mut api = OpenFeature::singleton_mut().await;
        api.set_provider(DatadogFlagsProvider::new()).await;
        api.create_client()
    };

    let mut previous = String::new();
    for _ in 0..iterations {
        let current = evaluate_all(&client).await;
        if current != previous {
            println!("\n{current}");
            previous = current;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }

    // Shutting down the tracer also flushes pending exposures.
    tokio::task::spawn_blocking(move || tracer_provider.shutdown())
        .await
        .expect("shutdown task failed")
        .expect("tracer shutdown failed");
}

/// One line per user with both flags' values.
async fn evaluate_all(client: &Client) -> String {
    let mut lines = vec![format!(
        "{:<6} {:<7} {:<28} {}",
        "user", "country", "new-checkout", "button-color"
    )];
    for (user, country) in USERS {
        let context = EvaluationContext::default()
            .with_targeting_key(user)
            .with_custom_field("country", country);
        let checkout = match client
            .get_bool_details("new-checkout", Some(&context), None)
            .await
        {
            Ok(d) => format!("{} ({})", d.value, reason(d.reason)),
            Err(e) => format!("default false ({:?})", e.code),
        };
        let color = match client
            .get_string_details("button-color", Some(&context), None)
            .await
        {
            Ok(d) => format!("{} ({})", d.value, reason(d.reason)),
            Err(e) => format!("default grey ({:?})", e.code),
        };
        lines.push(format!("{user:<6} {country:<7} {checkout:<28} {color}"));
    }
    lines.join("\n")
}

fn reason(reason: Option<EvaluationReason>) -> String {
    reason.map_or_else(|| "-".to_string(), |r| format!("{r:?}"))
}
