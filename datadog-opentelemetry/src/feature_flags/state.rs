// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Process-wide feature flag state shared between the Remote Config client,
//! the OpenFeature provider and the exposure writer.
//!
//! Remote Config writes the current flag configuration, the provider reads it
//! on every evaluation and pushes exposures, and the exposure writer drains
//! them. Everything here is cheap to read and never blocks an evaluation on
//! I/O.
//!
//! The state is process-wide, so exactly one tracer owns it at a time (see
//! [`FlagsState::try_acquire`]): only the owner fetches flag configurations
//! and reports exposures, and releasing ownership clears the configuration so
//! a later tracer never serves another tracer's flags.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use arc_swap::{ArcSwapOption, Guard};
use libdd_ffe::rules_based::Configuration;
use libdd_ffe::telemetry::exposures::{ExposureDeduplicator, FfeExposure};
use libdd_ffe::telemetry::FfeTelemetryContext;
use tokio::sync::watch;

/// Default time the provider waits for a first configuration during
/// `initialize`. Matches `DD_EXPERIMENTAL_FLAGGING_PROVIDER_INITIALIZATION_TIMEOUT_MS`
/// in the other tracers.
pub(crate) const DEFAULT_INITIALIZATION_TIMEOUT: Duration = Duration::from_millis(10_000);

/// Upper bound on exposures buffered between two writer flushes. Further
/// exposures are dropped (and counted) rather than growing memory unbounded.
pub(crate) const EXPOSURE_QUEUE_CAPACITY: usize = 16_384;

static GLOBAL: LazyLock<Arc<FlagsState>> = LazyLock::new(|| Arc::new(FlagsState::new()));

/// A flag configuration applied from one Remote Config file.
pub(crate) struct FlagsSnapshot {
    /// The compiled flag configuration used for evaluation.
    pub(crate) configuration: Arc<Configuration>,
    /// Remote Config path the configuration came from. A removal only clears
    /// the configuration when it names this path (see [`FlagsState::remove`]).
    pub(crate) path: String,
}

/// Settings resolved from the tracer configuration when the tracer starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlagsSettings {
    /// Whether a flag configuration can be delivered at all: the tracer is
    /// initialized and enabled, with Remote Config and feature flags on.
    /// When it is not, provider initialization fails immediately instead of
    /// waiting for a configuration that cannot arrive.
    pub(crate) delivery_active: bool,
    /// How long `initialize` waits for a first configuration.
    pub(crate) initialization_timeout: Duration,
}

impl Default for FlagsSettings {
    /// Settings before the tracer is initialized: nothing can deliver a configuration.
    fn default() -> Self {
        Self {
            delivery_active: false,
            initialization_timeout: DEFAULT_INITIALIZATION_TIMEOUT,
        }
    }
}

/// Shared feature flag state. Use [`FlagsState::global`] outside tests.
pub(crate) struct FlagsState {
    snapshot: ArcSwapOption<FlagsSnapshot>,
    /// Incremented on every apply/remove so waiters can observe changes.
    generation: watch::Sender<u64>,
    settings: Mutex<FlagsSettings>,
    exposures: ExposureQueue,
    /// Whether a tracer currently owns this state (see [`FlagsOwner`]).
    owned: AtomicBool,
}

impl FlagsState {
    pub(crate) fn new() -> Self {
        Self {
            snapshot: ArcSwapOption::empty(),
            generation: watch::Sender::new(0),
            settings: Mutex::new(FlagsSettings::default()),
            exposures: ExposureQueue::new(EXPOSURE_QUEUE_CAPACITY),
            owned: AtomicBool::new(false),
        }
    }

    /// Claims this state for one tracer, or returns `None` if another tracer
    /// already owns it.
    ///
    /// Any configuration left over from a previous owner is cleared, and
    /// delivery stays inactive until [`FlagsOwner::activate_delivery`].
    pub(crate) fn try_acquire(
        self: &Arc<Self>,
        initialization_timeout: Duration,
    ) -> Option<FlagsOwner> {
        self.owned
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        self.clear();
        self.set_settings(FlagsSettings {
            delivery_active: false,
            initialization_timeout,
        });
        Some(FlagsOwner {
            state: Arc::clone(self),
        })
    }

    /// The process-wide state wired to the tracer.
    pub(crate) fn global() -> Arc<FlagsState> {
        Arc::clone(&GLOBAL)
    }

    /// The configuration currently in effect, if any.
    #[cfg(test)]
    pub(crate) fn current(&self) -> Option<Arc<FlagsSnapshot>> {
        self.snapshot.load_full()
    }

    /// The configuration currently in effect, if any, without touching the
    /// shared reference count. Hold the guard only briefly (not across `.await`).
    pub(crate) fn load(&self) -> Guard<Option<Arc<FlagsSnapshot>>> {
        self.snapshot.load()
    }

    /// Installs a configuration received from `path`, replacing any previous one.
    pub(crate) fn apply(&self, path: &str, configuration: Arc<Configuration>) {
        self.snapshot.store(Some(Arc::new(FlagsSnapshot {
            configuration,
            path: path.to_string(),
        })));
        self.generation.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Clears the configuration if it came from `path`, and returns whether it did.
    ///
    /// A configuration replaced by one at a new path is removed after the new
    /// one is applied (the Remote Config client defers feature flag removals),
    /// so a removal for any other path must leave the current configuration in place.
    pub(crate) fn remove(&self, path: &str) -> bool {
        let previous = self.snapshot.rcu(|current| match current {
            Some(snapshot) if snapshot.path == path => None,
            other => other.clone(),
        });
        let removed = previous.is_some_and(|snapshot| snapshot.path == path);
        if removed {
            self.generation.send_modify(|g| *g = g.wrapping_add(1));
        }
        removed
    }

    /// Clears the configuration, whatever path it came from.
    fn clear(&self) {
        if self.snapshot.swap(None).is_some() {
            self.generation.send_modify(|g| *g = g.wrapping_add(1));
        }
    }

    /// Waits until a configuration is available, or `timeout` elapses.
    /// Returns whether a configuration is available.
    ///
    /// Runs on any executor: OpenFeature calls provider initialization on the
    /// caller's executor, which may not be Tokio or may have no Tokio timer,
    /// so the deadline is enforced by a short-lived thread instead of
    /// `tokio::time`.
    pub(crate) async fn wait_for_configuration(self: &Arc<Self>, timeout: Duration) -> bool {
        if self.snapshot.load().is_some() {
            return true;
        }
        let deadline = Instant::now() + timeout;
        // Subscribe before arming the deadline so its wake-up cannot be missed.
        let mut rx = self.generation.subscribe();
        if !self.wake_waiters_after(timeout) {
            return self.snapshot.load().is_some();
        }
        let _ = rx
            .wait_for(|_| self.snapshot.load().is_some() || Instant::now() >= deadline)
            .await;
        self.snapshot.load().is_some()
    }

    /// Notifies configuration waiters once `timeout` has elapsed, from a
    /// detached thread that holds only a weak reference to this state.
    /// Returns whether the thread could be started.
    fn wake_waiters_after(self: &Arc<Self>, timeout: Duration) -> bool {
        let state = Arc::downgrade(self);
        let spawned = thread::Builder::new()
            .name("dd-flags-init-timeout".to_string())
            .spawn(move || {
                thread::sleep(timeout);
                if let Some(state) = state.upgrade() {
                    state.generation.send_modify(|_| {});
                }
            });
        if let Err(e) = &spawned {
            crate::dd_warn!("Feature flags: could not start the initialization timer: {e}");
        }
        spawned.is_ok()
    }

    pub(crate) fn settings(&self) -> FlagsSettings {
        *self.settings.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn set_settings(&self, settings: FlagsSettings) {
        *self.settings.lock().unwrap_or_else(|e| e.into_inner()) = settings;
    }

    pub(crate) fn set_delivery_active(&self, active: bool) {
        self.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .delivery_active = active;
    }

    /// Queue of exposures waiting to be sent by the exposure writer.
    pub(crate) fn exposures(&self) -> &ExposureQueue {
        &self.exposures
    }
}

/// Ownership of a [`FlagsState`] by one tracer, from [`FlagsState::try_acquire`].
///
/// Dropping it stops serving flags (the configuration is cleared and delivery
/// marked inactive) and lets another tracer acquire the state.
pub(crate) struct FlagsOwner {
    state: Arc<FlagsState>,
}

impl FlagsOwner {
    /// The owned state.
    pub(crate) fn state(&self) -> &Arc<FlagsState> {
        &self.state
    }

    /// Marks that a flag configuration can now be delivered (Remote Config runs).
    pub(crate) fn activate_delivery(&self) {
        self.state.set_delivery_active(true);
    }

    /// Stops serving flags while keeping ownership: delivery becomes inactive
    /// and the configuration is cleared, so evaluations return their defaults.
    pub(crate) fn deactivate(&self) {
        self.state.set_delivery_active(false);
        self.state.clear();
    }
}

impl Drop for FlagsOwner {
    fn drop(&mut self) {
        self.deactivate();
        self.state.owned.store(false, Ordering::Release);
    }
}

/// Bounded buffer of exposures between the provider and the exposure writer.
///
/// Exposures are deduplicated on the way in, so repeated evaluations of the
/// same flag for the same subject and variant don't fill the queue.
pub(crate) struct ExposureQueue {
    buffer: Mutex<Vec<FfeExposure>>,
    deduplicator: ExposureDeduplicator,
    capacity: usize,
    dropped: AtomicU64,
    /// Set by the exposure writer once it runs. Until then the provider does
    /// not record exposures, so nothing accumulates without a consumer.
    consumer_active: AtomicBool,
}

impl ExposureQueue {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            buffer: Mutex::new(Vec::new()),
            deduplicator: ExposureDeduplicator::default(),
            capacity,
            dropped: AtomicU64::new(0),
            consumer_active: AtomicBool::new(false),
        }
    }

    /// Adds an exposure, unless it duplicates one already recorded, the queue
    /// is full, or no writer runs.
    #[cfg(test)]
    pub(crate) fn push(&self, exposure: FfeExposure) {
        self.push_with(exposure, |_| {});
    }

    /// Adds an exposure, calling `fill` to populate fields not used for
    /// deduplication only when the exposure will actually be enqueued.
    pub(crate) fn push_with(&self, mut exposure: FfeExposure, fill: impl FnOnce(&mut FfeExposure)) {
        if !self.consumer_active.load(Ordering::Relaxed) {
            return;
        }
        let mut buffer = self.buffer.lock().unwrap_or_else(|e| e.into_inner());
        if buffer.len() >= self.capacity {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // One process reports for a single service, so the deduplication
        // scope does not need the service context.
        if self
            .deduplicator
            .should_send(&FfeTelemetryContext::default(), &exposure)
        {
            fill(&mut exposure);
            buffer.push(exposure);
        }
    }

    /// Takes every buffered exposure.
    pub(crate) fn drain(&self) -> Vec<FfeExposure> {
        std::mem::take(&mut *self.buffer.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Returns and resets the number of exposures dropped because the queue was full.
    pub(crate) fn take_dropped(&self) -> u64 {
        self.dropped.swap(0, Ordering::Relaxed)
    }

    /// Marks whether an exposure writer consumes this queue.
    pub(crate) fn set_consumer_active(&self, active: bool) {
        self.consumer_active.store(active, Ordering::Relaxed);
    }

    pub(crate) fn consumer_active(&self) -> bool {
        self.consumer_active.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libdd_ffe::rules_based::UniversalFlagConfig;

    fn empty_configuration() -> Arc<Configuration> {
        let ufc = UniversalFlagConfig::from_json(
            br#"{"createdAt":"2024-01-01T00:00:00Z","format":"SERVER","environment":{"name":"test"},"flags":{}}"#
                .to_vec(),
        )
        .expect("valid UFC");
        Arc::new(Configuration::from_server_response(ufc))
    }

    fn exposure(flag: &str) -> FfeExposure {
        FfeExposure {
            timestamp_ms: 1,
            flag_key: flag.to_string(),
            subject_id: "user".to_string(),
            subject_attributes_json: "{}".to_string(),
            allocation_key: "alloc".to_string(),
            variant: "on".to_string(),
            serial_id: None,
            features_json: String::new(),
        }
    }

    #[test]
    fn apply_then_remove_same_path_clears() {
        let state = FlagsState::new();
        state.apply("datadog/2/FFE_FLAGS/a/config", empty_configuration());
        assert!(state.current().is_some());
        assert!(state.remove("datadog/2/FFE_FLAGS/a/config"));
        assert!(state.current().is_none());
    }

    #[test]
    fn remove_other_path_keeps_current() {
        let state = FlagsState::new();
        state.apply("datadog/2/FFE_FLAGS/new/config", empty_configuration());
        assert!(!state.remove("datadog/2/FFE_FLAGS/old/config"));
        assert_eq!(
            state.current().map(|s| s.path.clone()).as_deref(),
            Some("datadog/2/FFE_FLAGS/new/config")
        );
    }

    #[tokio::test]
    async fn wait_for_configuration_times_out_then_succeeds() {
        let state = Arc::new(FlagsState::new());
        assert!(
            !state
                .wait_for_configuration(Duration::from_millis(10))
                .await
        );

        let waiter = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.wait_for_configuration(Duration::from_secs(5)).await })
        };
        state.apply("p", empty_configuration());
        assert!(waiter.await.expect("join"));
    }

    /// A runtime without `enable_time`: `tokio::time` would panic on it.
    fn runtime_without_timer() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
    }

    #[test]
    fn wait_for_configuration_does_not_need_a_tokio_timer() {
        let runtime = runtime_without_timer();
        let state = Arc::new(FlagsState::new());

        let started = Instant::now();
        assert!(!runtime.block_on(state.wait_for_configuration(Duration::from_millis(20))));
        assert!(started.elapsed() >= Duration::from_millis(20));

        let applier = {
            let state = Arc::clone(&state);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                state.apply("p", empty_configuration());
            })
        };
        assert!(runtime.block_on(state.wait_for_configuration(Duration::from_secs(5))));
        applier.join().expect("join");
    }

    #[test]
    fn only_one_owner_at_a_time() {
        let state = Arc::new(FlagsState::new());
        let owner = state
            .try_acquire(Duration::from_millis(1234))
            .expect("first owner");
        assert!(state.try_acquire(DEFAULT_INITIALIZATION_TIMEOUT).is_none());
        assert_eq!(
            state.settings(),
            FlagsSettings {
                delivery_active: false,
                initialization_timeout: Duration::from_millis(1234),
            }
        );

        drop(owner);
        assert!(state.try_acquire(DEFAULT_INITIALIZATION_TIMEOUT).is_some());
    }

    #[test]
    fn releasing_ownership_stops_serving_flags() {
        let state = Arc::new(FlagsState::new());
        let owner = state
            .try_acquire(DEFAULT_INITIALIZATION_TIMEOUT)
            .expect("owner");
        owner.activate_delivery();
        state.apply("p", empty_configuration());
        assert!(state.settings().delivery_active);

        owner.deactivate();
        assert!(state.current().is_none());
        assert!(!state.settings().delivery_active);

        state.apply("p", empty_configuration());
        drop(owner);
        assert!(state.current().is_none());
        assert!(!state.settings().delivery_active);
    }

    #[test]
    fn acquiring_clears_a_stale_configuration() {
        let state = Arc::new(FlagsState::new());
        state.apply("stale", empty_configuration());
        let _owner = state
            .try_acquire(DEFAULT_INITIALIZATION_TIMEOUT)
            .expect("owner");
        assert!(state.current().is_none());
    }

    #[test]
    fn exposure_queue_requires_consumer_and_is_bounded() {
        let queue = ExposureQueue::new(2);
        queue.push(exposure("ignored"));
        assert!(queue.drain().is_empty());

        queue.set_consumer_active(true);
        queue.push(exposure("a"));
        queue.push(exposure("b"));
        queue.push(exposure("c"));
        assert_eq!(queue.drain().len(), 2);
        assert_eq!(queue.take_dropped(), 1);
        assert_eq!(queue.take_dropped(), 0);
    }

    #[test]
    fn exposure_queue_deduplicates() {
        let queue = ExposureQueue::new(16);
        queue.set_consumer_active(true);
        queue.push(exposure("a"));
        queue.push(exposure("a"));
        assert_eq!(queue.drain().len(), 1);

        // A new variant for the same subject is a new exposure.
        let mut changed = exposure("a");
        changed.variant = "off".to_string();
        queue.push(changed);
        queue.push(exposure("a"));
        assert_eq!(queue.drain().len(), 2);
    }

    #[test]
    fn set_delivery_active_preserves_timeout() {
        let state = FlagsState::new();
        state.set_settings(FlagsSettings {
            delivery_active: false,
            initialization_timeout: Duration::from_millis(1234),
        });
        state.set_delivery_active(true);
        assert_eq!(
            state.settings(),
            FlagsSettings {
                delivery_active: true,
                initialization_timeout: Duration::from_millis(1234),
            }
        );
        state.set_delivery_active(false);
        assert!(!state.settings().delivery_active);
        assert_eq!(
            state.settings().initialization_timeout,
            Duration::from_millis(1234)
        );
    }

    #[test]
    fn push_with_skips_fill_when_dropped_or_deduplicated() {
        let queue = ExposureQueue::new(1);
        let mut calls = 0;

        // Consumer inactive: fill not called.
        queue.push_with(exposure("a"), |_| calls += 1);
        assert_eq!(calls, 0);

        queue.set_consumer_active(true);
        // First unique exposure: fill called.
        queue.push_with(exposure("a"), |e| {
            calls += 1;
            e.subject_attributes_json = r#"{"k":"v"}"#.to_string();
        });
        assert_eq!(calls, 1);

        // Queue full: fill not called.
        queue.push_with(exposure("b"), |_| calls += 1);
        assert_eq!(calls, 1);

        let drained = queue.drain();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].subject_attributes_json, r#"{"k":"v"}"#);

        // Duplicate after drain: fill not called.
        queue.push_with(exposure("a"), |_| calls += 1);
        assert_eq!(calls, 1);
        assert!(queue.drain().is_empty());
    }
}
