// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Exposure writer: sends recorded exposures through the Agent EVP proxy.
//!
//! The provider pushes exposures to the [`FlagsState`] queue. This worker
//! drains it every [`FLUSH_INTERVAL`] and POSTs the batches to
//! `{agent}/evp_proxy/v2/api/v2/exposures`. Deduplication happens upstream,
//! before exposures are queued, so everything drained here is sent. Transient
//! failures are retried a bounded number of times; after that the batch is
//! logged and dropped.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hyper::body::Bytes;
use hyper::http::uri::PathAndQuery;
use hyper::{Method, Request, StatusCode, Uri};
use libdd_capabilities_impl::{HttpClientCapability, NativeCapabilities};
use libdd_ffe::telemetry::exposures::{
    encode_exposure_batch, ExposureDeduplicator, FfeExposure, FfeExposureBatch,
};
use libdd_ffe::telemetry::FfeTelemetryContext;
use libdd_shared_runtime::{BasicRuntime, SharedRuntime, Worker};
use thiserror::Error;
use tokio::time::{interval_at, sleep, timeout, Instant, Interval, MissedTickBehavior};

use crate::core::configuration::Config;
use crate::feature_flags::state::FlagsState;

/// How often buffered exposures are flushed (same as the other tracers).
pub(crate) const FLUSH_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum size of one request body (same as `DEFAULT_EVP_PAYLOAD_SIZE_LIMIT`
/// in dd-trace-py: the intake limit is about 5.1 MB).
pub(crate) const EVP_PAYLOAD_SIZE_LIMIT: usize = 5 << 20;

/// Timeout for a single request to the Agent.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

/// Delays before each retry of a failed send (so up to 3 attempts in total).
const RETRY_BACKOFFS: [Duration; 2] = [Duration::from_millis(100), Duration::from_millis(500)];

const EXPOSURES_PATH: &str = "/evp_proxy/v2/api/v2/exposures";
const SUBDOMAIN_HEADER: &str = "X-Datadog-EVP-Subdomain";
const SUBDOMAIN_VALUE: &str = "event-platform-intake";
const USER_AGENT: &str = "dd-trace-rs";

/// Fixed JSON overhead assumed per exposure when estimating payload size.
const EXPOSURE_OVERHEAD_BYTES: usize = 256;

/// Error starting the exposure writer.
#[derive(Debug, Error)]
pub(crate) enum ExposureWriterError {
    /// The configured agent URL could not be parsed.
    #[error("invalid agent URI")]
    InvalidAgentUri,
    /// The worker could not be spawned on the shared runtime.
    #[error("failed to spawn exposure writer: {0}")]
    SpawnFailed(String),
}

/// Result of one send attempt.
enum SendOutcome {
    Delivered,
    /// Worth retrying (network error, timeout, 5xx, 429).
    Retryable(String),
    /// Retrying cannot help (other 4xx, unbuildable request).
    Permanent(String),
}

/// Periodically flushes feature flag exposures to the Agent.
///
/// Runs as a [`Worker`] on the tracer's shared runtime. [`Worker::shutdown`]
/// flushes whatever is still buffered.
pub(crate) struct ExposureWriterWorker {
    state: Arc<FlagsState>,
    context: FfeTelemetryContext,
    endpoint: Uri,
    client: NativeCapabilities,
    /// Never deduplicates: the producer already did before queueing.
    deduplicator: ExposureDeduplicator,
    interval_period: Duration,
    /// Built lazily: `tokio::time::interval` needs a runtime context, and
    /// `start` runs on the caller's thread.
    interval: Option<Interval>,
}

impl fmt::Debug for ExposureWriterWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExposureWriterWorker")
            .finish_non_exhaustive()
    }
}

impl ExposureWriterWorker {
    /// Spawns the writer on `shared_runtime` and tells the queue a consumer exists.
    pub(crate) fn start(
        config: &Config,
        state: Arc<FlagsState>,
        shared_runtime: &Arc<BasicRuntime>,
    ) -> Result<(), ExposureWriterError> {
        let context = FfeTelemetryContext {
            service: config.service().to_string(),
            env: config.env().unwrap_or_default().to_string(),
            version: config.version().unwrap_or_default().to_string(),
        };
        let worker = Self::new(state, context, &config.trace_agent_url(), FLUSH_INTERVAL)?;
        let state = Arc::clone(&worker.state);
        // The worker lives until the runtime shuts down, so the handle is not kept.
        let _handle = shared_runtime
            .spawn_worker(worker, false)
            .map_err(|e| ExposureWriterError::SpawnFailed(e.to_string()))?;
        state.exposures().set_consumer_active(true);
        Ok(())
    }

    /// Creates a writer targeting the exposures endpoint under `agent_url`.
    pub(crate) fn new(
        state: Arc<FlagsState>,
        context: FfeTelemetryContext,
        agent_url: &str,
        interval_period: Duration,
    ) -> Result<Self, ExposureWriterError> {
        let endpoint = exposures_uri(agent_url).ok_or(ExposureWriterError::InvalidAgentUri)?;
        Ok(Self {
            state,
            context,
            endpoint,
            client: NativeCapabilities::new_periodic(),
            deduplicator: ExposureDeduplicator::new(0),
            interval_period,
            interval: None,
        })
    }

    /// Drains the queue and sends it; `retry` enables backoff retries.
    async fn flush(&mut self, retry: bool) {
        let dropped = self.state.exposures().take_dropped();
        if dropped > 0 {
            crate::dd_debug!("ExposureWriter: dropped {dropped} exposures (queue full)");
        }
        let exposures = self.state.exposures().drain();
        for chunk in chunk_exposures(exposures, EVP_PAYLOAD_SIZE_LIMIT) {
            let count = chunk.len();
            if let Some(payload) = self.encode(chunk) {
                self.send(payload, count, retry).await;
            }
        }
    }

    fn encode(&self, exposures: Vec<FfeExposure>) -> Option<String> {
        let batch = FfeExposureBatch {
            context: self.context.clone(),
            exposures,
        };
        match encode_exposure_batch(&self.deduplicator, batch) {
            Ok(payload) => payload,
            Err(e) => {
                crate::dd_debug!("ExposureWriter: failed to encode exposures: {e}");
                None
            }
        }
    }

    /// Sends `payload`, retrying transient failures when `retry` is set.
    async fn send(&self, payload: String, count: usize, retry: bool) {
        let max_retries = if retry { RETRY_BACKOFFS.len() } else { 0 };
        let mut attempt = 0;
        loop {
            match self.attempt(&payload).await {
                SendOutcome::Delivered => return,
                SendOutcome::Retryable(reason) if attempt < max_retries => {
                    crate::dd_debug!("ExposureWriter: send failed ({reason}), retrying");
                    sleep(RETRY_BACKOFFS[attempt]).await;
                    attempt += 1;
                }
                SendOutcome::Retryable(reason) | SendOutcome::Permanent(reason) => {
                    crate::dd_warn!(
                        "ExposureWriter: dropping {count} exposures after {} attempt(s): {reason}",
                        attempt + 1
                    );
                    return;
                }
            }
        }
    }

    async fn attempt(&self, payload: &str) -> SendOutcome {
        let request = match build_request(&self.endpoint, payload.to_owned()) {
            Ok(request) => request,
            Err(e) => return SendOutcome::Permanent(format!("failed to build request: {e}")),
        };
        match timeout(REQUEST_TIMEOUT, self.client.request(request)).await {
            Ok(Ok(response)) => {
                let status = response.status();
                if status.is_success() {
                    SendOutcome::Delivered
                } else if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
                    SendOutcome::Retryable(format!("agent returned status {status}"))
                } else {
                    SendOutcome::Permanent(format!("agent rejected exposures with status {status}"))
                }
            }
            Ok(Err(e)) => SendOutcome::Retryable(format!("request failed: {e}")),
            Err(_) => SendOutcome::Retryable("request timed out".to_string()),
        }
    }
}

#[async_trait]
impl Worker for ExposureWriterWorker {
    async fn run(&mut self) {
        self.flush(true).await;
    }

    async fn trigger(&mut self) {
        let period = self.interval_period;
        let interval = self.interval.get_or_insert_with(|| {
            let mut interval = interval_at(Instant::now() + period, period);
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            interval
        });
        interval.tick().await;
    }

    async fn shutdown(&mut self) {
        // Stop accepting new exposures before the final drain so nothing is
        // orphaned in the queue while the last HTTP request is in flight.
        self.state.exposures().set_consumer_active(false);
        // Single attempt: shutdown must stay fast.
        self.flush(false).await;
    }
}

/// Builds `{agent_url}/evp_proxy/v2/api/v2/exposures`, keeping the scheme and
/// authority (which also carries the socket path for `unix://` agent URLs).
fn exposures_uri(agent_url: &str) -> Option<Uri> {
    let base = libdd_common::parse_uri(agent_url).ok()?;
    let mut parts = base.into_parts();
    let prefix = parts
        .path_and_query
        .as_ref()
        .map_or("", PathAndQuery::path)
        .trim_end_matches('/');
    parts.path_and_query = Some(PathAndQuery::try_from(format!("{prefix}{EXPOSURES_PATH}")).ok()?);
    Uri::from_parts(parts).ok()
}

fn build_request(endpoint: &Uri, payload: String) -> Result<Request<Bytes>, hyper::http::Error> {
    Request::builder()
        .method(Method::POST)
        .uri(endpoint.clone())
        .header("Content-Type", "application/json")
        .header(SUBDOMAIN_HEADER, SUBDOMAIN_VALUE)
        .header("User-Agent", USER_AGENT)
        .body(Bytes::from(payload))
}

fn estimated_size(exposure: &FfeExposure) -> usize {
    EXPOSURE_OVERHEAD_BYTES
        + exposure.flag_key.len()
        + exposure.subject_id.len()
        + exposure.subject_attributes_json.len()
        + exposure.allocation_key.len()
        + exposure.variant.len()
        + exposure.features_json.len()
}

/// Splits `exposures` into groups whose estimated payload stays under `limit`.
/// An exposure larger than `limit` is sent alone.
pub(crate) fn chunk_exposures(exposures: Vec<FfeExposure>, limit: usize) -> Vec<Vec<FfeExposure>> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut size = 0;
    for exposure in exposures {
        let exposure_size = estimated_size(&exposure);
        if !current.is_empty() && size + exposure_size > limit {
            chunks.push(std::mem::take(&mut current));
            size = 0;
        }
        size += exposure_size;
        current.push(exposure);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    fn exposure(flag: &str, subject: &str) -> FfeExposure {
        FfeExposure {
            timestamp_ms: 42,
            flag_key: flag.to_string(),
            subject_id: subject.to_string(),
            subject_attributes_json: r#"{"tier":"gold"}"#.to_string(),
            allocation_key: "alloc".to_string(),
            variant: "on".to_string(),
            serial_id: Some(0),
            features_json: String::new(),
        }
    }

    fn context() -> FfeTelemetryContext {
        FfeTelemetryContext {
            service: "svc".to_string(),
            env: "prod".to_string(),
            version: "1.2".to_string(),
        }
    }

    struct Captured {
        head: String,
        body: String,
    }

    /// Serves `count` requests with 202 and reports each one on the channel.
    fn mock_agent(count: usize) -> (String, mpsc::Receiver<Captured>) {
        mock_agent_with(vec![202; count])
    }

    /// Serves one request per entry of `statuses`, answering with that status.
    fn mock_agent_with(statuses: Vec<u16>) -> (String, mpsc::Receiver<Captured>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for status in statuses {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let captured = read_request(&mut stream);
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = tx.send(captured);
            }
        });
        (url, rx)
    }

    fn read_request(stream: &mut std::net::TcpStream) -> Captured {
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            data.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&data).to_string();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::to_string)
                    })
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if body.len() >= length || n == 0 {
                    return Captured {
                        head: head.to_string(),
                        body: body.to_string(),
                    };
                }
            } else if n == 0 {
                return Captured {
                    head: text,
                    body: String::new(),
                };
            }
        }
    }

    #[test]
    fn chunking_respects_limit() {
        let size = estimated_size(&exposure("f", "u"));
        let chunks = chunk_exposures((0..5).map(|_| exposure("f", "u")).collect(), size * 2);
        assert_eq!(
            chunks.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![2, 2, 1]
        );
        assert!(chunk_exposures(vec![], size).is_empty());
        let oversized = chunk_exposures(vec![exposure("f", "u")], 1);
        assert_eq!(oversized.len(), 1);
    }

    #[test]
    fn uri_building() {
        let uri = exposures_uri("http://localhost:8126").expect("uri");
        assert_eq!(
            uri.to_string(),
            "http://localhost:8126/evp_proxy/v2/api/v2/exposures"
        );
        let uri = exposures_uri("http://host:8126/prefix/").expect("uri");
        assert_eq!(uri.path(), "/prefix/evp_proxy/v2/api/v2/exposures");
        assert_eq!(uri.authority().map(|a| a.as_str()), Some("host:8126"));
        let unix = exposures_uri("unix:///var/run/datadog/apm.socket").expect("unix uri");
        assert_eq!(unix.scheme_str(), Some("unix"));
        assert!(unix.authority().is_some());
        assert_eq!(unix.path(), "/evp_proxy/v2/api/v2/exposures");
    }

    #[tokio::test]
    async fn flushes_and_sends_everything_it_is_given() {
        let (url, rx) = mock_agent(2);
        let state = Arc::new(FlagsState::new());
        state.exposures().set_consumer_active(true);
        let mut worker =
            ExposureWriterWorker::new(Arc::clone(&state), context(), &url, FLUSH_INTERVAL)
                .expect("worker");

        state.exposures().push(exposure("flag", "user"));
        worker.run().await;
        let first = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("first request");
        assert!(first
            .head
            .starts_with("POST /evp_proxy/v2/api/v2/exposures "));
        let head = first.head.to_ascii_lowercase();
        assert!(head.contains("content-type: application/json"));
        assert!(head.contains("x-datadog-evp-subdomain: event-platform-intake"));
        let body: serde_json::Value = serde_json::from_str(&first.body).expect("json");
        assert_eq!(body["context"]["service"], "svc");
        assert_eq!(body["context"]["env"], "prod");
        assert_eq!(body["context"]["version"], "1.2");
        assert_eq!(body["exposures"][0]["flag"]["key"], "flag");
        assert_eq!(body["exposures"][0]["subject"]["id"], "user");
        assert_eq!(
            body["exposures"][0]["subject"]["attributes"]["tier"],
            "gold"
        );

        // Deduplication happens when exposures are queued, not in the writer:
        // a new subject is sent in the next flush.
        state.exposures().push(exposure("flag", "user"));
        state.exposures().push(exposure("flag", "other"));
        worker.run().await;
        let second = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second request");
        let body: serde_json::Value = serde_json::from_str(&second.body).expect("json");
        assert_eq!(body["exposures"].as_array().map(Vec::len), Some(1));
        assert_eq!(body["exposures"][0]["subject"]["id"], "other");
    }

    #[tokio::test]
    async fn retries_server_errors_then_delivers() {
        let (url, rx) = mock_agent_with(vec![503, 200]);
        let state = Arc::new(FlagsState::new());
        state.exposures().set_consumer_active(true);
        let mut worker =
            ExposureWriterWorker::new(Arc::clone(&state), context(), &url, FLUSH_INTERVAL)
                .expect("worker");
        state.exposures().push(exposure("flag", "user"));
        worker.run().await;
        let first = rx.recv_timeout(Duration::from_secs(5)).expect("first");
        let second = rx.recv_timeout(Duration::from_secs(5)).expect("retry");
        assert_eq!(first.body, second.body);
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[tokio::test]
    async fn does_not_retry_client_errors() {
        let (url, rx) = mock_agent_with(vec![400, 200]);
        let state = Arc::new(FlagsState::new());
        state.exposures().set_consumer_active(true);
        let mut worker =
            ExposureWriterWorker::new(Arc::clone(&state), context(), &url, FLUSH_INTERVAL)
                .expect("worker");
        state.exposures().push(exposure("flag", "user"));
        worker.run().await;
        rx.recv_timeout(Duration::from_secs(5)).expect("first");
        assert!(rx.recv_timeout(Duration::from_millis(1000)).is_err());
    }

    #[tokio::test]
    async fn shutdown_flushes_once_without_retry_and_deactivates_consumer() {
        let (url, rx) = mock_agent_with(vec![503, 200]);
        let state = Arc::new(FlagsState::new());
        state.exposures().set_consumer_active(true);
        let mut worker =
            ExposureWriterWorker::new(Arc::clone(&state), context(), &url, FLUSH_INTERVAL)
                .expect("worker");
        state.exposures().push(exposure("flag", "user"));
        worker.shutdown().await;
        rx.recv_timeout(Duration::from_secs(5)).expect("first");
        assert!(rx.recv_timeout(Duration::from_millis(1000)).is_err());
        assert!(!state.exposures().consumer_active());
    }

    #[tokio::test]
    async fn network_errors_do_not_panic() {
        let state = Arc::new(FlagsState::new());
        state.exposures().set_consumer_active(true);
        let mut worker = ExposureWriterWorker::new(
            Arc::clone(&state),
            context(),
            "http://127.0.0.1:1",
            FLUSH_INTERVAL,
        )
        .expect("worker");
        state.exposures().push(exposure("flag", "user"));
        worker.shutdown().await;
        assert!(state.exposures().drain().is_empty());
    }
}
