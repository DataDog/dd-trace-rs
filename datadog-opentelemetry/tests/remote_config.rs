// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Remote Config tests run in their own test binary, so their own process.
//!
//! A process runs one Remote Config client, and the first tracer to start owns
//! it. In the shared integration-test binary, other tests' tracers start first.

#![cfg(not(windows))]
#![cfg_attr(miri, allow(unused))]

use std::{ops::Deref, sync::Arc};

use datadog_opentelemetry::configuration::{Config, SamplingRuleConfig};
use datadog_opentelemetry::log::LevelFilter;
use datadog_opentelemetry::make_test_tracer;
use libdd_trace_utils::test_utils::datadog_test_agent::DatadogTestAgent;
use opentelemetry::trace::{SpanBuilder, TracerProvider};

async fn make_test_agent(session_name: &'static str) -> DatadogTestAgent {
    let test_agent = DatadogTestAgent::new(
        Some("datadog-opentelemetry/tests/snapshots/"),
        None,
        &[
            ("SNAPSHOT_CI", "0"),
            (
                "SNAPSHOT_IGNORED_ATTRS",
                "span_id,trace_id,parent_id,duration,start,meta.otel.trace_id,meta.runtime-id,meta.telemetry.sdk.version,metrics.process_id,metrics.busy_ns,metrics.idle_ns,metrics.thread.id,metrics.code.line.number,metrics.thread.id,span_events.time_unix_nano,span_events.attributes.code.line.number",
            ),
        ],
    )
    .await;
    test_agent.start_session(session_name, None).await;
    test_agent
}

#[cfg_attr(miri, ignore)]
#[tokio::test]
async fn test_remote_config_sampling_rates() {
    const SESSION_NAME: &str = "opentelemetry_api/test_remote_config_sampling_rates";
    let test_agent = make_test_agent(SESSION_NAME).await;

    test_agent
        .set_remote_config_response(
            r##"{
            "path": "datadog/2/APM_TRACING/1234/config",
            "msg": {
                "id": "42",
                "lib_config": {
                    "tracing_sampling_rules": [
                        {
                            "resource": "test-span",
                            "sample_rate": 1.0,
                            "provenance": "customer"
                        }
                    ]
                }
            }
        }"##,
            None,
        )
        .await;

    let config = Config::builder()
        .set_trace_agent_url(test_agent.get_base_uri().await.to_string())
        .set_trace_sampling_rules(vec![SamplingRuleConfig {
            resource: Some("test-span".into()),
            sample_rate: 0.0,
            ..Default::default()
        }])
        .set_log_level_filter(LevelFilter::Debug)
        .build();
    let config = Arc::new(config);

    let tracer_provider = make_test_tracer(config.clone()).tracer_provider;
    // Wait for the config to be applied
    // TODO(paullgdc): If this test is flaky this is probably it, fetching the config took more
    // than 2 seconds  We should probably have a way to sleep until the config is
    // applied, but this is a bit convoluted
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    assert_eq!(
        config.trace_sampling_rules().deref(),
        vec![SamplingRuleConfig {
            resource: Some("test-span".into()),
            sample_rate: 1.0,
            ..Default::default()
        }]
    );

    drop(SpanBuilder::from_name("test-span").start(&tracer_provider.tracer("test")));

    tracer_provider.shutdown().expect("failed to shutdown");
    test_agent.assert_snapshot(SESSION_NAME).await;
}
