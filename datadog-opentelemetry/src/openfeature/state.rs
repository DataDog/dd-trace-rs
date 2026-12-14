// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Process-wide feature flag state.
//!
//! The Remote Config client publishes the current flag configuration here, the
//! provider reads it on every evaluation, and the exposure writer drains the
//! exposures the provider records. Evaluations never wait on I/O.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use libdd_ffe::rules_based::Configuration;
use libdd_ffe::telemetry::exposures::FfeExposure;
use tokio::sync::{watch, Notify};

/// Exposures buffered between two flushes. Further exposures are dropped and counted.
const EXPOSURE_QUEUE_CAPACITY: usize = 16_384;

static GLOBAL: LazyLock<Arc<FlagsState>> = LazyLock::new(|| Arc::new(FlagsState::new()));

/// A flag configuration delivered in one Remote Config file.
pub(crate) struct FlagsSnapshot {
    pub(crate) configuration: Arc<Configuration>,
    /// Remote Config path of the file. A removal only clears the configuration
    /// it delivered.
    path: String,
}

/// Shared flag state. Use [`FlagsState::global`] outside tests.
pub(crate) struct FlagsState {
    snapshot: ArcSwapOption<FlagsSnapshot>,
    /// Bumped on every change so `initialize` can wait for the first configuration.
    generation: watch::Sender<u64>,
    /// Whether a configuration can arrive at all (tracer, Remote Config and
    /// feature flags are enabled). When it cannot, `initialize` does not wait.
    delivery_active: AtomicBool,
    initialization_timeout_ms: AtomicU64,
    exposures: ExposureQueue,
    flush_requested: Arc<Notify>,
}

impl FlagsState {
    pub(crate) fn new() -> Self {
        Self {
            snapshot: ArcSwapOption::empty(),
            generation: watch::Sender::new(0),
            delivery_active: AtomicBool::new(false),
            initialization_timeout_ms: AtomicU64::new(super::DEFAULT_INITIALIZATION_TIMEOUT_MS),
            exposures: ExposureQueue::default(),
            flush_requested: Arc::new(Notify::new()),
        }
    }

    pub(crate) fn global() -> Arc<FlagsState> {
        Arc::clone(&GLOBAL)
    }

    pub(crate) fn current(&self) -> Option<Arc<FlagsSnapshot>> {
        self.snapshot.load_full()
    }

    /// Installs the configuration delivered at `path`, replacing any previous one.
    pub(crate) fn apply(&self, path: &str, configuration: Arc<Configuration>) {
        self.snapshot.store(Some(Arc::new(FlagsSnapshot {
            configuration,
            path: path.to_string(),
        })));
        self.generation.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Clears the configuration if it was delivered at `path`.
    ///
    /// When Remote Config moves flags to a new path, the old path's removal
    /// can be processed after the new path is applied, and must not clear it.
    pub(crate) fn remove(&self, path: &str) {
        let previous = self.snapshot.rcu(|current| match current {
            Some(snapshot) if snapshot.path == path => None,
            other => other.clone(),
        });
        if previous.is_some_and(|snapshot| snapshot.path == path) {
            self.generation.send_modify(|g| *g = g.wrapping_add(1));
        }
    }

    /// Waits until a configuration is available or `timeout` elapses, and
    /// returns whether one is available.
    pub(crate) async fn wait_for_configuration(&self, timeout: Duration) -> bool {
        let mut rx = self.generation.subscribe();
        let wait = async {
            rx.wait_for(|_| self.snapshot.load().is_some())
                .await
                .is_ok()
        };
        tokio::time::timeout(timeout, wait).await.unwrap_or(false)
    }

    pub(crate) fn set_delivery(&self, active: bool, initialization_timeout_ms: u32) {
        self.delivery_active.store(active, Ordering::Relaxed);
        self.initialization_timeout_ms
            .store(u64::from(initialization_timeout_ms), Ordering::Relaxed);
    }

    pub(crate) fn delivery_active(&self) -> bool {
        self.delivery_active.load(Ordering::Relaxed)
    }

    pub(crate) fn initialization_timeout(&self) -> Duration {
        Duration::from_millis(self.initialization_timeout_ms.load(Ordering::Relaxed))
    }

    pub(crate) fn exposures(&self) -> &ExposureQueue {
        &self.exposures
    }

    /// Wakes the exposure writer, or its next wait if it is busy flushing.
    pub(crate) fn request_flush(&self) {
        self.flush_requested.notify_one();
    }

    pub(crate) fn flush_requested(&self) -> Arc<Notify> {
        Arc::clone(&self.flush_requested)
    }
}

/// Bounded buffer between the provider and the exposure writer.
///
/// Exposures are only buffered once a writer runs, so a disabled writer does
/// not accumulate memory.
#[derive(Default)]
pub(crate) struct ExposureQueue {
    consumer_active: AtomicBool,
    queue: Mutex<VecDeque<FfeExposure>>,
    dropped: AtomicU64,
}

impl ExposureQueue {
    pub(crate) fn set_consumer_active(&self, active: bool) {
        self.consumer_active.store(active, Ordering::Relaxed);
    }

    pub(crate) fn push(&self, exposure: FfeExposure) {
        if !self.consumer_active.load(Ordering::Relaxed) {
            return;
        }
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if queue.len() >= EXPOSURE_QUEUE_CAPACITY {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        queue.push_back(exposure);
    }

    pub(crate) fn drain(&self) -> Vec<FfeExposure> {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.drain(..).collect()
    }

    pub(crate) fn take_dropped(&self) -> u64 {
        self.dropped.swap(0, Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libdd_ffe::rules_based::UniversalFlagConfig;

    fn configuration() -> Arc<Configuration> {
        let ufc = UniversalFlagConfig::from_json(
            br#"{"createdAt":"2024-04-17T19:40:53.716Z","format":"SERVER","environment":{"name":"test"},"flags":{}}"#
                .to_vec(),
        ).unwrap();
        Arc::new(Configuration::from_server_response(ufc))
    }

    #[test]
    fn remove_ignores_a_path_that_is_no_longer_applied() {
        let state = FlagsState::new();
        state.apply("old", configuration());
        state.apply("new", configuration());
        state.remove("old");
        assert!(state.current().is_some());
        state.remove("new");
        assert!(state.current().is_none());
    }

    #[test]
    fn exposures_are_buffered_only_with_a_consumer() {
        let queue = ExposureQueue::default();
        let exposure = FfeExposure {
            timestamp_ms: 1,
            flag_key: "f".into(),
            subject_id: "s".into(),
            subject_attributes_json: "{}".into(),
            allocation_key: "a".into(),
            variant: "v".into(),
            serial_id: None,
            features_json: String::new(),
        };
        queue.push(exposure.clone());
        assert!(queue.drain().is_empty());
        queue.set_consumer_active(true);
        queue.push(exposure);
        assert_eq!(queue.drain().len(), 1);
    }

    #[tokio::test]
    async fn wait_for_configuration_returns_when_applied() {
        let state = Arc::new(FlagsState::new());
        let waiter = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.wait_for_configuration(Duration::from_secs(5)).await })
        };
        state.apply("path", configuration());
        assert!(waiter.await.unwrap());
        assert!(
            !FlagsState::new()
                .wait_for_configuration(Duration::from_millis(10))
                .await
        );
    }
}
