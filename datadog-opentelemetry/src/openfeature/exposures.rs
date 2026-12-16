// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Sends exposures recorded by the provider to the Agent EVP proxy.
//!
//! Every second, and when [`super::flush`] is called, the writer drains the
//! queue, deduplicates with libdd-ffe and POSTs one batch to
//! `{agent}/evp_proxy/v2/api/v2/exposures`. Failed batches are logged and dropped.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hyper::body::Bytes;
use hyper::{Method, Request, Uri};
use libdd_capabilities_impl::{HttpClientCapability, NativeCapabilities};
use libdd_ffe::telemetry::exposures::{
    encode_exposure_batch, ExposureDeduplicator, FfeExposureBatch,
};
use libdd_ffe::telemetry::FfeTelemetryContext;
use libdd_shared_runtime::{BasicRuntime, SharedRuntime, Worker};

use super::state::FlagsState;
use crate::core::configuration::Config;

const FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const EXPOSURES_PATH: &str = "/evp_proxy/v2/api/v2/exposures";
const SUBDOMAIN_HEADER: &str = "X-Datadog-EVP-Subdomain";
const SUBDOMAIN_VALUE: &str = "event-platform-intake";

pub(crate) struct ExposureWriter {
    state: Arc<FlagsState>,
    context: FfeTelemetryContext,
    endpoint: Uri,
    user_agent: String,
    client: NativeCapabilities,
    deduplicator: ExposureDeduplicator,
    interval: Option<tokio::time::Interval>,
}

impl fmt::Debug for ExposureWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExposureWriter").finish_non_exhaustive()
    }
}

impl ExposureWriter {
    /// Starts the writer on the tracer runtime. Exposures are queued from then on.
    pub(crate) fn start(
        config: &Config,
        state: Arc<FlagsState>,
        runtime: &Arc<BasicRuntime>,
    ) -> Result<(), String> {
        let endpoint = format!(
            "{}{EXPOSURES_PATH}",
            config.trace_agent_url().trim_end_matches('/')
        )
        .parse::<Uri>()
        .map_err(|e| format!("invalid agent URL: {e}"))?;
        let writer = Self {
            state: Arc::clone(&state),
            context: FfeTelemetryContext {
                service: config.service().to_string(),
                env: config.env().unwrap_or_default().to_string(),
                version: config.version().unwrap_or_default().to_string(),
            },
            endpoint,
            user_agent: format!("dd-trace-rs/{}", config.tracer_version()),
            client: NativeCapabilities::new_periodic(),
            deduplicator: ExposureDeduplicator::default(),
            interval: None,
        };
        // The writer runs until the runtime shuts down, so the handle is not kept.
        let _handle = runtime
            .spawn_worker(writer, false)
            .map_err(|e| e.to_string())?;
        state.exposures().set_consumer_active(true);
        Ok(())
    }

    async fn flush(&mut self) {
        let dropped = self.state.exposures().take_dropped();
        if dropped > 0 {
            crate::dd_debug!("ExposureWriter: dropped {dropped} exposures, queue full");
        }
        let exposures = self.state.exposures().drain();
        if exposures.is_empty() {
            return;
        }
        let batch = FfeExposureBatch {
            context: self.context.clone(),
            exposures,
        };
        let payload = match encode_exposure_batch(&self.deduplicator, batch) {
            Ok(Some(payload)) => payload,
            Ok(None) => return,
            Err(e) => {
                crate::dd_debug!("ExposureWriter: failed to encode exposures: {e}");
                return;
            }
        };
        let request = Request::builder()
            .method(Method::POST)
            .uri(self.endpoint.clone())
            .header("Content-Type", "application/json")
            .header("User-Agent", &self.user_agent)
            .header(SUBDOMAIN_HEADER, SUBDOMAIN_VALUE)
            .body(Bytes::from(payload));
        let request = match request {
            Ok(request) => request,
            Err(e) => {
                crate::dd_debug!("ExposureWriter: failed to build request: {e}");
                return;
            }
        };
        match tokio::time::timeout(REQUEST_TIMEOUT, self.client.request(request)).await {
            Ok(Ok(response)) if response.status().is_success() => {}
            Ok(Ok(response)) => {
                crate::dd_warn!("ExposureWriter: agent returned {}", response.status())
            }
            Ok(Err(e)) => crate::dd_debug!("ExposureWriter: request failed: {e}"),
            Err(_) => crate::dd_debug!("ExposureWriter: request timed out"),
        }
    }
}

#[async_trait]
impl Worker for ExposureWriter {
    async fn run(&mut self) {
        self.flush().await;
    }

    async fn trigger(&mut self) {
        let interval = self.interval.get_or_insert_with(|| {
            let mut interval = tokio::time::interval(FLUSH_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval
        });
        let flush_requested = self.state.flush_requested();
        tokio::select! {
            _ = interval.tick() => {}
            _ = flush_requested.notified() => {}
        }
    }

    async fn shutdown(&mut self) {
        self.flush().await;
    }
}
