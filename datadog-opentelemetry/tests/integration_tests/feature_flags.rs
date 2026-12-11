// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! End-to-end feature flags: the test agent serves a flag configuration
//! through Remote Configuration, OpenFeature evaluates it through the
//! Datadog provider, and the exposure reaches the agent's EVP proxy.
//!
//! Feature flag state is process-wide, so this relies on process isolation
//! between tests (as provided by `cargo nextest`).

use std::sync::Arc;

use datadog_opentelemetry::{
    configuration::Config,
    feature_flags::{
        open_feature::{EvaluationContext, EvaluationReason, OpenFeature},
        DatadogFlagsProvider,
    },
    make_test_tracer,
};
use http_body_util::BodyExt;
use libdd_common::http_common;
use libdd_trace_utils::test_utils::datadog_test_agent::DatadogTestAgent;

use crate::integration_tests::make_test_agent;

const UFC: &str = include_str!("../../src/feature_flags/testdata/ufc-config.json");
const EXPOSURES_PATH: &str = "/evp_proxy/v2/api/v2/exposures";

/// Stages `UFC` as the agent's FFE_FLAGS Remote Config response.
async fn stage_flags(test_agent: &DatadogTestAgent) {
    let ufc: serde_json::Value = serde_json::from_str(UFC).expect("valid UFC fixture");
    let body = serde_json::json!({
        "path": "datadog/2/FFE_FLAGS/ffe-integration/config",
        "msg": ufc,
    });
    test_agent
        .set_remote_config_response(&body.to_string(), None)
        .await;
}

/// Bodies of the exposure requests the test agent received.
async fn exposure_payloads(test_agent: &DatadogTestAgent) -> Vec<serde_json::Value> {
    let uri = test_agent
        .get_uri_for_endpoint("test/session/requests", None)
        .await;
    let req = http::Request::get(uri)
        .body(http_common::Body::empty())
        .expect("request");
    let res = http_common::new_default_client()
        .request(req)
        .await
        .expect("test agent request");
    let body = res.into_body().collect().await.expect("body").to_bytes();
    let requests: Vec<serde_json::Value> = serde_json::from_slice(&body).expect("requests JSON");
    requests
        .iter()
        .filter(|r| {
            r["url"]
                .as_str()
                .is_some_and(|u| u.ends_with(EXPOSURES_PATH))
        })
        .filter_map(|r| r["body"].as_str())
        .filter_map(|b| base64_decode(b))
        .filter_map(|b| serde_json::from_slice(&b).ok())
        .collect()
}

#[tokio::test]
async fn test_flag_evaluation_and_exposure_through_agent() {
    const SESSION_NAME: &str = "feature_flags/evaluation_and_exposure";
    let test_agent = make_test_agent(SESSION_NAME).await;
    stage_flags(&test_agent).await;

    let mut builder = Config::builder();
    builder
        .set_service("ffe-integration".to_string())
        .set_trace_agent_url(test_agent.get_base_uri().await.to_string())
        .set_remote_config_poll_interval(0.2);
    let config = Arc::new(builder.build());
    let tracer_provider = make_test_tracer(Arc::clone(&config)).tracer_provider;

    let client = {
        let mut api = OpenFeature::singleton_mut().await;
        api.set_provider(DatadogFlagsProvider::new()).await;
        api.create_client()
    };

    let context = EvaluationContext::default()
        .with_targeting_key("subject-1")
        .with_custom_field("tier", "gold");
    let details = client
        .get_string_details("experiment-flag", Some(&context), None)
        .await
        .expect("flag evaluates once the configuration is delivered");
    assert_eq!(details.value, "treatment");
    assert_eq!(details.variant.as_deref(), Some("treatment"));
    assert_eq!(details.reason, Some(EvaluationReason::Static));

    // Unknown flags fall back to the caller default.
    let fallback = client
        .get_bool_value("flag-that-does-not-exist", Some(&context), None)
        .await;
    assert!(fallback.is_err());

    // Shutting the tracer down flushes pending exposures.
    tokio::task::spawn_blocking(move || tracer_provider.shutdown())
        .await
        .expect("shutdown task")
        .expect("tracer shutdown");

    let payloads = exposure_payloads(&test_agent).await;
    let exposures: Vec<&serde_json::Value> = payloads
        .iter()
        .flat_map(|p| p["exposures"].as_array().into_iter().flatten())
        .collect();
    assert_eq!(exposures.len(), 1, "payloads: {payloads:?}");
    let exposure = exposures[0];
    assert_eq!(exposure["flag"]["key"], "experiment-flag");
    assert_eq!(exposure["variant"]["key"], "treatment");
    assert_eq!(exposure["subject"]["id"], "subject-1");
    assert_eq!(payloads[0]["context"]["service"], "ffe-integration");
}

/// Minimal standard base64 decoder for the test agent's request bodies.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in input.bytes().filter(|&c| c != b'=') {
        let value = ALPHABET.iter().position(|&a| a == c)? as u32;
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}
