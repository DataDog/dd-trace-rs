// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Event budgeting and grouping for the converter.
//!
//! dial9 emits one pprof sample per event (poll, park, wake), so the profile size grows linearly
//! with the application's event rate. To cap the growth, we use a global sample budget per period
//! of time shared by every event kind (polls, parks, sched-delay intervals and wakes):
//!
//! - The budget is a size budget: each emitted sample is charged a simple estimated contribution to
//!   the window's uncompressed profile ([`estimate_sample_cost`]).
//! - The budget covers `budget_period`, which may be (and by default is) shorter than the upload
//!   window. It is scaled down by `budget_period / upload_window`
//!   ([`GroupingConfig::scale_to_upload_window`]) so that the upload window is still bounded by
//!   roughly one unscaled total budget (`budget_bytes`). At each period boundary, unused surplus is
//!   discarded, while debt carries over into the next period.
//!
//! As long as some budget is left, events are registered individually. Once it is consumed, the
//! profiler enters grouped mode for the remainder of the budget period. Buckets are kept per
//! event type.
//!
//! The budget period is fixed (configured once, see [`GroupingConfig`]). Worker counts are
//! expected to be low, so the number of open buckets stays small.
//! The size bound is carried by the budget itself: grouped samples are charged to it like any
//! other sample.
//!
//! ## Wake events grouping
//!
//! Even while the budget has room, task wakes are coalesced in small bursts. Consecutive wakes
//! issued by the same waking task on the same worker, within the fixed coalescing period, collapse
//! into one aggregated wake sample.

use std::num::{NonZeroU32, NonZeroU64};
use std::time::Duration;

use anyhow::Context as _;
use hashbrown::HashMap;

use super::decode::{TaskId, WorkerId};

/// Estimated size contribution of the fixed parts of a sample. A sample's cost is typically a few
/// hundred to a few thousand bytes, well within `u32`.
const SAMPLE_BASE_COST: u32 = 64;

/// Estimated size contribution of one stack location.
const LOCATION_COST: u32 = 48;

/// Estimated size contribution of one label.
const LABEL_COST: u32 = 32;

const DEFAULT_BUDGET_BYTES: NonZeroU32 = NonZeroU32::new(128 * 1024 * 1024).unwrap();
const DEFAULT_BUDGET_PERIOD_NS: NonZeroU64 = NonZeroU64::new(5_000_000_000).unwrap();
const DEFAULT_BUCKET_PERIOD_NS: NonZeroU64 = NonZeroU64::new(1_000_000).unwrap();
const DEFAULT_GROUPING_THRESHOLD_NS: NonZeroU64 = NonZeroU64::new(1_000_000).unwrap();
const DEFAULT_WAKE_COALESCING_WINDOW_NS: NonZeroU64 = NonZeroU64::new(1_000_000).unwrap();

/// Converts a positive duration to nonzero nanoseconds, saturating at `u64::MAX`, or returns
/// `None` for [`Duration::ZERO`].
fn duration_to_nonzero_nanos(duration: Duration) -> Option<NonZeroU64> {
    NonZeroU64::new(u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX))
}

/// Estimates the contribution of a sample to the uncompressed size of a profile.
pub(super) fn estimate_sample_cost(locations: usize, labels: usize) -> u32 {
    let loc_cost = u32::try_from(locations)
        .unwrap_or(u32::MAX)
        .saturating_mul(LOCATION_COST);
    let label_cost = u32::try_from(labels)
        .unwrap_or(u32::MAX)
        .saturating_mul(LABEL_COST);
    SAMPLE_BASE_COST
        .saturating_add(loc_cost)
        .saturating_add(label_cost)
}

/// The grouping configuration. See [the module doc][self] for the budget and bucket semantics.
///
/// The budget itself is deliberately not a free parameter, because the size cap is an external
/// constraint (libdatadog and the backend). It is calibrated from the defaults or disabled.
///
/// A `GroupingConfig` is guaranteed to be valid by construction: every period and threshold is
/// a [`NonZeroU64`], so the bucketing cannot degenerate (a zero period would align every
/// timestamp onto one bucket, and a zero threshold would silently disable grouping for
/// nonzero-duration events).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupingConfig {
    /// The budget (as an estimated size in bytes), or `None` when grouping is disabled.
    ///
    /// Once this much estimated size has been emitted into the current budget period, grouping
    /// kicks in. This is per budget period, scaled down by
    /// [`scale_to_upload_window`](Self::scale_to_upload_window).
    pub(crate) budget_bytes: Option<NonZeroU32>,
    /// The period over which the budget is computed, at whose end the budget reloads. Ideally a
    /// divisor of the upload window, but a custom value is fine too: everything resets at the
    /// end of an upload window anyway.
    pub(crate) budget_period_ns: NonZeroU64,
    /// The width of a grouping bucket, in nanoseconds of dial9 monotonic time.
    /// Similar to a sampling frequency in spirit. Ideally a divisor of [Self::budget_period_ns],
    /// but doesn't have to.
    pub(crate) bucket_period_ns: NonZeroU64,
    /// Events longer than this are never grouped and get their own sample.
    pub(crate) grouping_duration_threshold_ns: NonZeroU64,
    /// The window within which consecutive wakes issued by the same waking task on the same
    /// worker coalesce into one aggregated wake sample (see [`WakeCoalescer`]).
    /// Wake coalescing is orthogonal to the budget, and is on even while the budget still has
    /// room. One task's poll often wakes several other tasks at once, and one point sample per
    /// wake clutters the timeline view and the profile in general.
    pub(crate) wake_coalescing_window_ns: NonZeroU64,
}

impl GroupingConfig {
    /// Creates a grouping configuration with the given bucket period and grouping duration
    /// threshold, and the calibrated default event-size budget and budget period.
    ///
    /// Errors when `period` or `threshold` is zero.
    pub fn new(period: Duration, threshold: Duration) -> anyhow::Result<Self> {
        Ok(Self {
            bucket_period_ns: duration_to_nonzero_nanos(period)
                .context("grouping bucket period must be greater than zero")?,
            grouping_duration_threshold_ns: duration_to_nonzero_nanos(threshold)
                .context("grouping duration threshold must be greater than zero")?,
            ..Default::default()
        })
    }

    /// Sets the period over which the budget is computed (see the `budget_period_ns` field).
    ///
    /// Errors when `period` is zero. Ideally a divisor of the upload window flush period, but a
    /// custom value is fine: everything resets at the end of an upload window anyway.
    pub fn with_budget_period(mut self, period: Duration) -> anyhow::Result<Self> {
        self.budget_period_ns = duration_to_nonzero_nanos(period)
            .context("grouping budget period must be greater than zero")?;
        Ok(self)
    }

    /// Sets the window within which consecutive same-waker wakes on one worker coalesce while
    /// under budget (see the `wake_coalescing_window_ns` field).
    ///
    /// Errors when `window` is zero.
    pub fn with_wake_coalescing_window(mut self, window: Duration) -> anyhow::Result<Self> {
        self.wake_coalescing_window_ns = duration_to_nonzero_nanos(window)
            .context("wake coalescing window must be greater than zero")?;
        Ok(self)
    }

    /// Disables budget-driven grouping. Polls, parks, and scheduling delays are registered
    /// individually regardless of profile size. Wake coalescing is orthogonal to the budget and
    /// remains active.
    pub fn disabled() -> Self {
        Self {
            budget_bytes: None,
            ..Self::default()
        }
    }

    /// Whether budget-driven grouping is enabled (`false` for [`Self::disabled`]).
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.budget_bytes.is_some()
    }

    /// Scales a full-window budget to a budget-period budget.
    pub(crate) fn scale_to_upload_window(
        unscaled_budget: NonZeroU32,
        period_ns: NonZeroU64,
        window: Duration,
    ) -> NonZeroU32 {
        let window_ns = window.as_nanos();
        let period_ns = u128::from(period_ns.get());

        if window_ns > period_ns {
            let scaled = (u128::from(unscaled_budget.get()) * period_ns / window_ns).max(1);
            u32::try_from(scaled)
                .ok()
                .and_then(NonZeroU32::new)
                .unwrap_or(unscaled_budget)
        } else {
            unscaled_budget
        }
    }

    /// The period over which the budget is computed (see the `budget_period_ns` field).
    #[inline]
    pub fn budget_period(&self) -> Duration {
        Duration::from_nanos(self.budget_period_ns.get())
    }

    /// The width of a grouping bucket (see the `bucket_period_ns` field).
    #[inline]
    pub fn bucket_period(&self) -> Duration {
        Duration::from_nanos(self.bucket_period_ns.get())
    }

    /// The grouping duration threshold (see the `grouping_duration_threshold_ns` field).
    #[inline]
    pub fn grouping_duration_threshold(&self) -> Duration {
        Duration::from_nanos(self.grouping_duration_threshold_ns.get())
    }

    /// The window within which consecutive same-waker wakes on one worker coalesce while under
    /// budget (see the `wake_coalescing_window_ns` field).
    #[inline]
    pub fn wake_coalescing_window(&self) -> Duration {
        Duration::from_nanos(self.wake_coalescing_window_ns.get())
    }
}

impl Default for GroupingConfig {
    fn default() -> Self {
        Self {
            // Budget calibrated against libdatadog's 16 MiB compressed-profile cap: the worst
            // measured compressed/estimated-charge ratio across the scenario baselines is ~11x
            // (range 11x–32x), so 128 MiB of estimated charge bounds the compressed profile at
            // ~11.6 MiB at the measured 11x worst case (and 16 MiB at a conservative 8x
            // assumption; see the sizing test below).
            //
            // A small budget period means that bursts of concurrent tasks easily trigger grouping
            // mode, but grouping mode is also quicker to return to normal. A larger budget period
            // makes it possible to absorb a spike without grouping, but when grouping starts, it
            // stays for longer. There's a tradeoff between reactivity and fidelity. It's been
            // calibrated to avoid grouping for occasionally active services, while still
            // throttling big spikes.
            budget_bytes: Some(DEFAULT_BUDGET_BYTES),
            budget_period_ns: DEFAULT_BUDGET_PERIOD_NS,
            bucket_period_ns: DEFAULT_BUCKET_PERIOD_NS,
            grouping_duration_threshold_ns: DEFAULT_GROUPING_THRESHOLD_NS,
            wake_coalescing_window_ns: DEFAULT_WAKE_COALESCING_WINDOW_NS,
        }
    }
}

/// Which timeline state a grouping bucket aggregates: one of the `rust` family's interval states
/// plus the wake samples. Each state keeps its own accumulators, so interleaved states
/// on one worker (e.g. short polls and parks) never merge into one sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum GroupState {
    /// A poll interval (a task actively polling).
    Polling,
    /// A park interval (the worker idle).
    Parked,
    /// A kernel scheduling delay carved off the tail of a park.
    SchedDelay,
    /// Task wakes issued by one worker (point samples, no state of their own).
    Wake,
}

impl GroupState {
    /// The `rust`-family `state` label value, as used by individual samples. Wakes carry no
    /// state: the backend maps them to the generic `wall` event (point diamonds).
    pub(super) const fn state_label(self) -> Option<&'static str> {
        match self {
            GroupState::Polling => Some(super::pprof::STATE_POLLING),
            GroupState::Parked => Some(super::pprof::STATE_PARKED),
            GroupState::SchedDelay => Some(super::pprof::STATE_SCHED_DELAY),
            GroupState::Wake => None,
        }
    }

    /// The synthetic root frame of the grouped sample. Grouped polls deliberately do not reuse an
    /// individual poll's `spawn_loc` / `polling` root frame: they collapse under a distinct
    /// `aggregated tasks` frame so grouping stands out in flamegraph views.
    ///
    /// Parks and sched delays have no per-task identity to begin with, so they keep their
    /// individual frames. The `grouped events` label and the sub-event count distinguish them.
    ///
    /// Grouped wakes collapse under `aggregated wakes` for the same reason.
    pub(super) const fn frame(self) -> &'static str {
        match self {
            GroupState::Polling => "aggregated tasks",
            GroupState::Parked => "parked",
            GroupState::SchedDelay => "kernel-sched-delay",
            GroupState::Wake => "aggregated wakes",
        }
    }

    /// Whether the grouped sample is an interval state (lives on the worker's lane with its `state`
    /// label) or a wake bucket. Wake buckets and individual wake samples carry no `thread name`:
    /// lane attribution is the backend's decision.
    pub(super) const fn is_interval_state(self) -> bool {
        !matches!(self, GroupState::Wake)
    }
}

/// One retained sub-poll of a polling bucket. Only two candidates are retained per bucket:
///
/// 1. The longest sub-poll overall
/// 2. The longest one carrying a stack
///
/// See [`Bucket`]. The longest sub-poll is kept as a good candidate if a task dump (and thus a
/// stack trace) arrives later. If it matches the longest sub-poll, it gets attached instead of the
/// previous longest stack trace.
#[derive(Debug, Clone)]
pub(super) struct SubPoll {
    pub(super) task_id: TaskId,
    pub(super) start_ns: u64,
    pub(super) end_ns: u64,
    /// Raw callchain attached from a `TaskDumpEvent`, if one landed on this sub-poll.
    pub(super) stack: Option<Vec<u64>>,
}

impl SubPoll {
    fn duration(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }
}

/// One closed grouping bucket, ready to be emitted as a single sample by the profiler.
#[derive(Debug)]
pub(super) struct GroupedSample {
    pub(super) worker: WorkerId,
    pub(super) state: GroupState,
    /// The bucket's period end: the sample's timeline timestamp (monotonic ns), consistent with
    /// individual samples being stamped at interval end.
    pub(super) end_ns: u64,
    /// Summed duration of the bucket's sub-events.
    pub(super) total_wall_ns: u64,
    /// How many sub-events the bucket absorbed.
    pub(super) subevent_count: u64,
    /// The representative callchain (see [`Bucket::into_representative_stack`]), if any. Polling
    /// buckets only.
    pub(super) stack: Option<Vec<u64>>,
}

/// Metadata of the longest sub-poll retained by a [`Bucket`], used as the preferred target for
/// stack trace attachment. Its stack trace, if any, lives in [`Bucket::longest_stacked`].
#[derive(Debug, Clone, Copy)]
struct LongestSubPoll {
    task_id: TaskId,
    start_ns: u64,
    end_ns: u64,
}

impl LongestSubPoll {
    fn duration(&self) -> u64 {
        self.end_ns.saturating_sub(self.start_ns)
    }
}

/// The longest sub-poll carrying a callchain retained by a [`Bucket`].
#[derive(Debug)]
struct StackedSubPoll {
    duration_ns: u64,
    stack: Vec<u64>,
}

/// One open grouping bucket: the sub-events of one `(worker, state)` key accumulated over one
/// grouping interval.
///
/// Polling buckets additionally retain two candidates for selecting a representative stack trace:
/// the longest sub-poll and the longest stacked one. A candidate's interval stays open to task-dump
/// attachment until the bucket closes.
#[derive(Debug)]
struct Bucket {
    period_start_ns: u64,
    period_end_ns: u64,
    /// Summed duration of every sub-event absorbed so far.
    total_wall_ns: u64,
    subevent_count: u64,
    /// Longest sub-poll absorbed so far.
    ///
    /// A dump usually arrives after its sub-poll's `PollEnd` (the capture event rides the task's
    /// next poll), and the only candidate that can still accept a chain then is a stack-less one.
    /// `longest` is therefore the bucket's dump-attachment target. Once a dump lands on it, its
    /// chain is stored in `longest_stacked` as the bucket's representative stack.
    longest: Option<LongestSubPoll>,
    /// Longest sub-poll carrying a stack. Kept apart from `longest` so a stacked (but shorter)
    /// poll can supply the bucket's representative chain when the longest one has none. Because
    /// `longest` only ever grows, whenever `longest` has a stack it is also `longest_stacked`.
    longest_stacked: Option<StackedSubPoll>,
}

impl Bucket {
    fn new(period_start_ns: u64, period_end_ns: u64, duration_ns: u64) -> Self {
        Self {
            period_start_ns,
            period_end_ns,
            total_wall_ns: duration_ns,
            subevent_count: 1,
            longest: None,
            longest_stacked: None,
        }
    }

    fn absorb(&mut self, duration_ns: u64) {
        self.total_wall_ns += duration_ns;
        self.subevent_count += 1;
    }

    /// Absorbs a finished poll as a representative candidate, if it is either longer than the
    /// longest sub-poll, or if it has a stack and is longer than the longest stacked one. No-op
    /// otherwise.
    ///
    /// The duration/count accounting is on `absorb`. This only maintains the representative
    /// candidates.
    fn retain_if_longest(&mut self, sub: SubPoll) {
        let duration = sub.duration();

        if self.longest.is_none_or(|l| duration > l.duration()) {
            self.longest = Some(LongestSubPoll {
                task_id: sub.task_id,
                start_ns: sub.start_ns,
                end_ns: sub.end_ns,
            });
        }

        if let Some(stack) = sub.stack
            && self
                .longest_stacked
                .as_ref()
                .is_none_or(|l| duration > l.duration_ns)
        {
            self.longest_stacked = Some(StackedSubPoll {
                duration_ns: duration,
                stack,
            });
        }
    }

    /// Attaches `callchain` to the longest retained candidate, if its interval contains
    /// `timestamp_ns`, its task is `task_id`, and it carries no chain yet. Returns whether a new
    /// chain was attached.
    ///
    /// Only the longest candidate is tried: the longest stacked one always carries a chain by
    /// construction, so a dump can never attach there, and the duplicate case is not worth
    /// reporting. When nothing attaches here, the caller may try its next rule.
    fn attach_dump(&mut self, timestamp_ns: u64, task_id: TaskId, callchain: &[u64]) -> bool {
        let Some(sub) = self.longest else {
            return false;
        };
        if sub.task_id != task_id
            || sub.start_ns > timestamp_ns
            || timestamp_ns > sub.end_ns
            || self
                .longest_stacked
                .as_ref()
                .is_some_and(|s| s.duration_ns >= sub.duration())
        {
            return false;
        }
        // The longest candidate just became stacked: it is now the longest stacked one too (it
        // already compares as such).
        self.longest_stacked = Some(StackedSubPoll {
            duration_ns: sub.duration(),
            stack: callchain.to_vec(),
        });

        true
    }

    /// The representative chain to emit with the bucket's sample, taken out of the bucket: the
    /// longest stacked sub-poll's chain (which is also `longest`'s chain whenever `longest` is
    /// stacked), else none.
    fn into_representative_stack(self) -> Option<Vec<u64>> {
        self.longest_stacked.map(|s| s.stack)
    }

    /// Converts the closed bucket into the sample the profiler emits, taking ownership of the
    /// representative stack.
    fn into_sample(self, worker: WorkerId, state: GroupState) -> GroupedSample {
        GroupedSample {
            worker,
            state,
            end_ns: self.period_end_ns,
            total_wall_ns: self.total_wall_ns,
            subevent_count: self.subevent_count,
            stack: self.into_representative_stack(),
        }
    }
}

/// The flush of one worker's coalesced wake (see [`WakeCoalescer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CoalescedWake {
    /// A lone wake, never aggregated with another.
    Single {
        /// The worker the wake was issued from (255 = off any worker thread).
        worker: WorkerId,
        timestamp_ns: u64,
        waker_task_id: TaskId,
        woken_task_id: TaskId,
    },
    /// Several wakes issued by one worker, all by the same waking task within the
    /// coalescing window of the first sub-wake.
    Aggregated {
        /// The worker the wakes were issued from (255 = off any worker thread).
        worker: WorkerId,
        /// Timestamp of the *first* sub-wake: the sample's timeline position.
        timestamp_ns: u64,
        waker_task_id: TaskId,
        /// How many sub-wakes the bag absorbed.
        count: u64,
    },
}

impl CoalescedWake {
    fn timestamp(&self) -> u64 {
        match self {
            CoalescedWake::Single { timestamp_ns, .. }
            | CoalescedWake::Aggregated { timestamp_ns, .. } => *timestamp_ns,
        }
    }

    fn worker(&self) -> WorkerId {
        match self {
            CoalescedWake::Single { worker, .. } | CoalescedWake::Aggregated { worker, .. } => {
                *worker
            }
        }
    }
}

/// One entry of the coalesced wake cache, per worker: the last wake seen on that worker, or the
/// coalescing bag it has grown into. The bag keeps the first sub-wake's timestamp (the coalescing
/// window is anchored there) and that sub-wake's woken task.
#[derive(Debug)]
struct CoalescingWake {
    first_timestamp_ns: u64,
    waker_task_id: TaskId,
    first_woken_task_id: TaskId,
    count: u64,
}

impl CoalescingWake {
    fn new(timestamp_ns: u64, waker_task_id: TaskId, woken_task_id: TaskId) -> Self {
        Self {
            first_timestamp_ns: timestamp_ns,
            waker_task_id,
            first_woken_task_id: woken_task_id,
            count: 1,
        }
    }

    /// Whether a wake issued at `timestamp_ns` by `waker_task_id` should coalesce with this entry:
    /// same waking task, within the coalescing window of the entry's first sub-wake.
    fn should_coalesce(&self, timestamp_ns: u64, waker_task_id: TaskId, window_ns: u64) -> bool {
        self.waker_task_id == waker_task_id
            && timestamp_ns
                .checked_sub(self.first_timestamp_ns)
                .is_some_and(|dist| dist < window_ns)
    }

    fn into_coalesced_wake(self, worker: WorkerId) -> CoalescedWake {
        if self.count == 1 {
            CoalescedWake::Single {
                worker,
                timestamp_ns: self.first_timestamp_ns,
                waker_task_id: self.waker_task_id,
                woken_task_id: self.first_woken_task_id,
            }
        } else {
            CoalescedWake::Aggregated {
                worker,
                timestamp_ns: self.first_timestamp_ns,
                waker_task_id: self.waker_task_id,
                count: self.count,
            }
        }
    }
}

/// Wake coalescing (see [the module doc][self]). It's a per-worker cache slot.
///
/// Deliberately minimal: no timers and no eviction. A stale entry simply sits in the cache until a
/// later wake on that worker displaces it or the window's serialization drains it.
#[derive(Debug)]
struct WakeCoalescer {
    window_ns: NonZeroU64,
    entries: HashMap<WorkerId, CoalescingWake>,
}

impl WakeCoalescer {
    fn new(window_ns: NonZeroU64) -> Self {
        Self {
            window_ns,
            entries: HashMap::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    /// Absorbs one wake into the worker's cache entry. If the new entry is from the same waking
    /// task within the coalescing window, it is coalesced. Otherwise, the previous entry is
    /// returned to be flushed and replaced by the new one.
    #[must_use]
    fn push(
        &mut self,
        worker: WorkerId,
        timestamp_ns: u64,
        waker_task_id: TaskId,
        woken_task_id: TaskId,
    ) -> Option<CoalescedWake> {
        use hashbrown::hash_map::Entry;

        let window_ns = self.window_ns.get();
        let entry = CoalescingWake::new(timestamp_ns, waker_task_id, woken_task_id);

        match self.entries.entry(worker) {
            Entry::Occupied(mut occupied)
                if occupied
                    .get()
                    .should_coalesce(timestamp_ns, waker_task_id, window_ns) =>
            {
                // Same waking task, close enough: extend the bag. Nothing to emit.
                occupied.get_mut().count += 1;
                None
            }
            Entry::Occupied(mut occupied) => {
                // Different waking task, or past the window: flush the previous entry and
                // replace it, reusing the slot.
                Some(occupied.insert(entry).into_coalesced_wake(worker))
            }
            Entry::Vacant(vacant) => {
                vacant.insert(entry);
                None
            }
        }
    }

    /// Flushes every open entry, in a deterministic `(timestamp, worker)` order, for the upload
    /// window.
    #[must_use]
    fn drain(&mut self) -> Vec<CoalescedWake> {
        let mut drained: Vec<_> = self
            .entries
            .drain()
            .map(|(worker, entry)| entry.into_coalesced_wake(worker))
            .collect();

        drained.sort_unstable_by_key(|w| (w.timestamp(), w.worker()));
        drained
    }
}

/// The per-window grouping state. One instance per profiler.
#[derive(Debug)]
pub(super) struct GroupingState {
    config: GroupingConfig,
    /// Remaining estimated uncompressed bytes for the current budget period, or `None` when
    /// budget-driven grouping is disabled. Negative values are how
    /// [`should_group`](Self::should_group) stays engaged without a separate mode flag.
    remaining_bytes: Option<i64>,
    /// The trace timestamp (monotonic ns) at which the budget reloads. Anchored on the window's
    /// first event, and cleared on [`reset_window`](Self::reset_window).
    next_budget_rollover_ns: Option<u64>,
    /// Open buckets, keyed by (worker, state).
    buckets: HashMap<(WorkerId, GroupState), Bucket>,
    /// Wake coalescing state (see [`WakeCoalescer`]).
    wake_coalescer: WakeCoalescer,
}

impl GroupingState {
    /// Creates the grouping state for a window. The config is always valid by construction
    /// (see [`GroupingConfig`]).
    pub(super) fn new(config: GroupingConfig) -> Self {
        Self {
            next_budget_rollover_ns: Some(0),
            remaining_bytes: config.budget_bytes.map(|b| i64::from(b.get())),
            config,
            buckets: HashMap::new(),
            wake_coalescer: WakeCoalescer::new(config.wake_coalescing_window_ns),
        }
    }

    /// Whether grouping is currently engaged (without advancing the reload clock).
    #[cfg(test)]
    pub(super) fn grouping_engaged(&self) -> bool {
        self.remaining_bytes.is_some_and(|r| r <= 0)
    }

    /// Returns whether an event at `now_ns` should be grouped.
    ///
    /// The reload schedule is advanced first, so a partially spent budget period never leaks
    /// its remainder into the next one: crossing a period boundary reloads the budget before
    /// the balance is consulted. When budget-driven grouping is disabled, returns `false`
    /// without touching the schedule.
    pub(super) fn should_group(&mut self, now_ns: u64) -> bool {
        if self.remaining_bytes.is_none() {
            return false; // budget-driven grouping disabled
        }
        self.roll_budget_if_due(now_ns);
        self.remaining_bytes.is_some_and(|r| r <= 0)
    }

    pub(super) fn config(&self) -> &GroupingConfig {
        &self.config
    }

    /// The remaining budget. `0` once consumed (or `None` when disabled). Test observability only.
    #[cfg(test)]
    pub(super) fn remaining_budget_bytes(&self) -> Option<u64> {
        self.remaining_bytes.map(|r| u64::try_from(r).unwrap_or(0))
    }

    /// Charges one emitted sample's estimated size to the budget. A sample's cost fits `u32`
    /// (a few hundred to a few thousand bytes), so the conversion is infallible.
    pub(super) fn charge_sample(&mut self, cost: u32) {
        if let Some(remaining) = &mut self.remaining_bytes {
            *remaining -= i64::from(cost);
        }
    }

    /// Resets the budget, reload schedule, and bucket/wake bookkeeping for a new upload window.
    pub(super) fn reset_window(&mut self) {
        self.remaining_bytes = self.config.budget_bytes.map(|b| i64::from(b.get()));
        self.next_budget_rollover_ns = None;
        self.buckets.clear();
        self.wake_coalescer.clear();
    }

    /// Whether any grouping bucket is still open (pending data for the current window).
    pub(super) fn has_open_buckets(&self) -> bool {
        !self.buckets.is_empty()
    }

    /// Whether any under-budget wake-coalescing entry is still open (pending data for the
    /// current window).
    pub(super) fn has_coalesced_wakes(&self) -> bool {
        !self.wake_coalescer.is_empty()
    }

    /// Absorbs one wake while the budget still has room (see [the module doc][self]). The
    /// worker's cache entry aggregates consecutive wakes of the same waking task within the
    /// coalescing window. The flushed previous entry is returned for the profiler to emit.
    #[must_use]
    pub(super) fn push_wake_under_budget(
        &mut self,
        worker: WorkerId,
        timestamp_ns: u64,
        waker_task_id: TaskId,
        woken_task_id: TaskId,
    ) -> Option<CoalescedWake> {
        self.wake_coalescer
            .push(worker, timestamp_ns, waker_task_id, woken_task_id)
    }

    /// Flushes every open coalescing wake entry, in a deterministic `(timestamp, worker)` order,
    /// for the upload window.
    #[must_use]
    pub(super) fn drain_coalesced_wakes(&mut self) -> Vec<CoalescedWake> {
        self.wake_coalescer.drain()
    }

    /// Absorbs one task wake into the bucket. The closed bucket, if any, is returned for the
    /// profiler to emit.
    #[must_use]
    pub(super) fn push_wake(
        &mut self,
        issuing_worker: WorkerId,
        timestamp_ns: u64,
    ) -> Option<GroupedSample> {
        self.push(issuing_worker, GroupState::Wake, timestamp_ns, 1)
    }

    /// Absorbs one finished short poll into the bucket. The closed bucket, if any, is returned for
    /// the profiler to emit.
    #[must_use]
    pub(super) fn push_poll(&mut self, worker: WorkerId, sub: SubPoll) -> Option<GroupedSample> {
        let emission = self.push(worker, GroupState::Polling, sub.end_ns, sub.duration());

        if let Some(bucket) = self.buckets.get_mut(&(worker, GroupState::Polling)) {
            bucket.retain_if_longest(sub);
        }

        emission
    }

    /// Absorbs one park event. The closed bucket, if any, is returned for the profiler to emit.
    #[must_use]
    pub(super) fn push_parked(
        &mut self,
        worker: WorkerId,
        end_ns: u64,
        duration_ns: u64,
    ) -> Option<GroupedSample> {
        self.push(worker, GroupState::Parked, end_ns, duration_ns)
    }

    /// Absorbs one scheduling delay event. The closed bucket, if any, is returned for the profiler
    /// to emit.
    #[must_use]
    pub(super) fn push_sched_delay(
        &mut self,
        worker: WorkerId,
        end_ns: u64,
        duration_ns: u64,
    ) -> Option<GroupedSample> {
        self.push(worker, GroupState::SchedDelay, end_ns, duration_ns)
    }

    /// Absorbs one generic event into the bucket, closing that key's previous bucket first if the
    /// sub-event falls into a later period. The closed bucket, if any, is returned for the profiler
    /// to emit.
    ///
    /// A bucket is emitted exactly once when it closes. A finished park only closes a bucket when
    /// it falls into a new period. Within the same period it is silently absorbed.
    fn push(
        &mut self,
        worker: WorkerId,
        state: GroupState,
        end_ns: u64,
        duration_ns: u64,
    ) -> Option<GroupedSample> {
        use hashbrown::hash_map::Entry;

        let bucket_period_ns = self.config.bucket_period_ns.get();
        let key = (worker, state);
        let period_start = period_start(end_ns, bucket_period_ns);
        let mut closed = None;

        match self.buckets.entry(key) {
            Entry::Occupied(mut occupied) if occupied.get().period_start_ns >= period_start => {
                // Same period (or a late out-of-order event from an earlier period, e.g. on
                // shared worker id 255): absorb into the open bucket rather than closing a newer
                // bucket and thrashing between periods.
                occupied.get_mut().absorb(duration_ns);
                return None;
            }
            Entry::Occupied(mut occupied) => {
                // Later period: close the previous bucket and reuse its slot for the new period.
                closed = occupied
                    .insert(Bucket::new(
                        period_start,
                        period_start.saturating_add(bucket_period_ns),
                        duration_ns,
                    ))
                    .into();
            }
            Entry::Vacant(vacant) => {
                vacant.insert(Bucket::new(
                    period_start,
                    period_start.saturating_add(bucket_period_ns),
                    duration_ns,
                ));
            }
        }

        closed.map(|bucket| bucket.into_sample(worker, state))
    }

    /// Attaches a stack trace to the longest retained candidate of an open polling bucket: the
    /// candidate of any worker whose interval contains the capture timestamp and whose task
    /// matches, and which carries no chain yet. Returns whether a new chain was attached; when
    /// it returns `false`, the caller may try its next attachment rule.
    pub(super) fn attach_dump_to_bucket(
        &mut self,
        timestamp_ns: u64,
        task_id: TaskId,
        callchain: &[u64],
    ) -> bool {
        for (key, bucket) in self.buckets.iter_mut() {
            if key.1 == GroupState::Polling && bucket.attach_dump(timestamp_ns, task_id, callchain)
            {
                return true;
            }
        }
        false
    }

    /// Closes every open bucket, in a deterministic (timestamp, key) order, for the upload window.
    #[must_use]
    pub(super) fn drain_buckets(&mut self) -> Vec<GroupedSample> {
        let mut drained: Vec<_> = self
            .buckets
            .drain()
            .map(|((worker, state), bucket)| bucket.into_sample(worker, state))
            .collect();
        drained.sort_unstable_by_key(|s| (s.end_ns, s.worker, s.state));
        drained
    }

    /// Reloads the budget when the current budget period has elapsed (see
    /// [`GroupingConfig::budget_period`]).
    ///
    /// Unused surplus from the previous period is discarded (so quiet periods cannot pool into
    /// later bursts). Negative debt from overspending carries over.
    ///
    /// Open buckets are deliberately left open: they close on their key's next push,
    /// or at the upload window's drain, so no absorbed sub-event is lost.
    ///
    /// The first call of a window only anchors the schedule (on the window's first event) and
    /// does not reload: the budget is fresh then (see [`GroupingState::new`] and
    /// [`reset_window`](Self::reset_window)), so there is nothing to reload before the first
    /// period ends.
    fn roll_budget_if_due(&mut self, now_ns: u64) {
        let Some(budget) = self.config.budget_bytes else {
            return;
        };

        let period_ns = self.config.budget_period_ns.get();
        let Some(rollover_ns) = self.next_budget_rollover_ns else {
            self.next_budget_rollover_ns = Some(now_ns.saturating_add(period_ns));
            return;
        };

        if now_ns < rollover_ns {
            return;
        }

        let elapsed_periods = (now_ns - rollover_ns) / period_ns + 1;
        let budget = i64::from(budget.get());
        let credit = budget * elapsed_periods as i64;

        if let Some(remaining) = &mut self.remaining_bytes {
            *remaining = ((*remaining).min(0) + credit).min(budget);
        }

        // Advance the previous deadline by the elapsed periods. `now_ns` is the time of the check,
        // but it shouldn't necessarily be the start of the new period, or it could unduly carry
        // more debt over than necessary.
        self.next_budget_rollover_ns =
            Some(rollover_ns.saturating_add(elapsed_periods.saturating_mul(period_ns)));
    }
}

/// The start of the period interval containing `timestamp_ns`.
fn period_start(timestamp_ns: u64, period_ns: u64) -> u64 {
    timestamp_ns - timestamp_ns % period_ns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_grows_with_locations_and_labels() {
        // A synthetic single-frame, two-label sample (the shape of a park): base + 1 location
        // + 2 labels. Stacks and extra labels must each add their own per-item cost.
        let park = estimate_sample_cost(1, 2);
        assert_eq!(park, SAMPLE_BASE_COST + LOCATION_COST + 2 * LABEL_COST);

        // A 20-frame stacked poll costs far more than a stackless one: stacks are the dominant
        // per-event cost, and the budget must track that.
        let stacked = estimate_sample_cost(20, 3);
        assert!(stacked > park * 3, "{stacked} vs {park}");

        assert!(estimate_sample_cost(0, 0) >= SAMPLE_BASE_COST);
    }

    #[test]
    fn defaults_leave_worst_case_compressed_output_under_the_libdatadog_cap() {
        // The cap itself (libdatadog MAX_PROFILE_SIZE, compressed).
        const MAX_PROFILE_SIZE: u64 = 16 * 1024 * 1024;
        // Measured ratio on scenario baselines is 11x–32x; 8x stays the conservative assumption.
        const CONSERVATIVE_RATIO: u64 = 8;

        let config = GroupingConfig::default();
        let budget = config
            .budget_bytes
            .expect("default config has grouping enabled");
        let worst_compressed = u64::from(budget.get()) / CONSERVATIVE_RATIO;
        assert!(
            worst_compressed <= MAX_PROFILE_SIZE,
            "default budget {config:?}: worst-case compressed {worst_compressed} must stay \
             under the {MAX_PROFILE_SIZE} cap (8x conservative ratio)"
        );
    }

    #[test]
    fn grouping_config_rejects_zero_durations_and_scales_budget() {
        assert!(GroupingConfig::new(Duration::ZERO, Duration::from_millis(1)).is_err());
        assert!(GroupingConfig::new(Duration::from_millis(1), Duration::ZERO).is_err());

        let config = GroupingConfig::new(Duration::from_millis(2), Duration::from_micros(500))
            .unwrap()
            .with_budget_period(Duration::from_secs(10))
            .unwrap()
            .with_wake_coalescing_window(Duration::from_micros(250))
            .unwrap();
        assert_eq!(config.bucket_period(), Duration::from_millis(2));
        assert_eq!(
            config.grouping_duration_threshold(),
            Duration::from_micros(500)
        );
        assert_eq!(config.budget_period(), Duration::from_secs(10));
        assert_eq!(config.wake_coalescing_window(), Duration::from_micros(250));
        assert!(config.with_budget_period(Duration::ZERO).is_err());
        assert!(config.with_wake_coalescing_window(Duration::ZERO).is_err());

        // Scaling a 60s window down to a 5s budget period divides by 12.
        let period = NonZeroU64::new(5_000_000_000).unwrap();
        let budget_1200 = NonZeroU32::new(1200).unwrap();
        assert_eq!(
            GroupingConfig::scale_to_upload_window(budget_1200, period, Duration::from_secs(60))
                .get(),
            100
        );
        // A budget period at least as long as the upload window keeps the full budget.
        assert_eq!(
            GroupingConfig::scale_to_upload_window(budget_1200, period, Duration::from_secs(5)),
            budget_1200
        );
        // Large budgets × periods must not overflow u64 intermediate multiplication.
        assert_eq!(
            GroupingConfig::scale_to_upload_window(
                NonZeroU32::MAX,
                period,
                Duration::from_secs(60)
            )
            .get(),
            u32::MAX / 12
        );
        // Very small budgets clamp at 1 rather than 0.
        assert_eq!(
            GroupingConfig::scale_to_upload_window(
                NonZeroU32::MIN,
                period,
                Duration::from_secs(60)
            ),
            NonZeroU32::MIN
        );

        // Disabled config explicitly carries no budget.
        assert!(GroupingConfig::default().is_enabled());
        assert!(!GroupingConfig::disabled().is_enabled());
        assert_eq!(GroupingConfig::disabled().budget_bytes, None);
    }

    #[test]
    fn bucket_tracks_longest_and_longest_stacked_candidates() {
        let mut bucket = Bucket::new(0, 1_000, 100);
        bucket.retain_if_longest(SubPoll {
            task_id: TaskId::from(1),
            start_ns: 100,
            end_ns: 200,
            stack: Some(vec![0x1]),
        });
        // Longer, but stackless: becomes `longest`, while the shorter stacked poll remains
        // `longest_stacked` and supplies the representative stack.
        bucket.absorb(300);
        bucket.retain_if_longest(SubPoll {
            task_id: TaskId::from(2),
            start_ns: 200,
            end_ns: 500,
            stack: None,
        });

        let sample = bucket.into_sample(WorkerId::from(0), GroupState::Polling);
        assert_eq!(sample.total_wall_ns, 400);
        assert_eq!(sample.subevent_count, 2);
        assert_eq!(sample.end_ns, 1_000);
        assert_eq!(sample.stack, Some(vec![0x1]));
    }

    #[test]
    fn bucket_attach_dump_only_targets_longest_unstacked_candidate() {
        let mut bucket = Bucket::new(0, 1_000, 50);
        bucket.retain_if_longest(SubPoll {
            task_id: TaskId::from(7),
            start_ns: 100,
            end_ns: 150,
            stack: None,
        });

        // Mismatched task or out-of-range timestamp does not attach.
        assert!(!bucket.attach_dump(120, TaskId::from(9), &[1, 2]));
        assert!(!bucket.attach_dump(200, TaskId::from(7), &[1, 2]));

        // Matching task and timestamp attaches to `longest` and promotes it to `longest_stacked`.
        assert!(bucket.attach_dump(120, TaskId::from(7), &[1, 2]));
        // A second dump on the now-stacked candidate does not overwrite it.
        assert!(!bucket.attach_dump(120, TaskId::from(7), &[3, 4]));

        let sample = bucket.into_sample(WorkerId::from(3), GroupState::Polling);
        assert_eq!(sample.stack, Some(vec![1, 2]));
    }

    #[test]
    fn bucket_attach_dump_promotes_longer_unstacked_over_shorter_stacked() {
        let mut bucket = Bucket::new(0, 1_000, 100);
        bucket.retain_if_longest(SubPoll {
            task_id: TaskId::from(1),
            start_ns: 100,
            end_ns: 200,
            stack: Some(vec![0x1]),
        });
        bucket.absorb(300);
        bucket.retain_if_longest(SubPoll {
            task_id: TaskId::from(2),
            start_ns: 200,
            end_ns: 500,
            stack: None,
        });

        // A dump landing on the shorter stacked poll does not attach.
        assert!(!bucket.attach_dump(150, TaskId::from(1), &[0x9]));

        // A dump landing on the longer stackless poll attaches and replaces the shorter stack.
        assert!(bucket.attach_dump(350, TaskId::from(2), &[0x2, 0x3]));
        // Once promoted, a subsequent dump on the same poll does not overwrite it.
        assert!(!bucket.attach_dump(350, TaskId::from(2), &[0x4]));

        let sample = bucket.into_sample(WorkerId::from(0), GroupState::Polling);
        assert_eq!(sample.stack, Some(vec![0x2, 0x3]));
    }

    #[test]
    fn budget_consumption_engages_grouping_and_it_stays_engaged() {
        let park = estimate_sample_cost(1, 2);
        let mut state = GroupingState::new(GroupingConfig {
            budget_bytes: NonZeroU32::new(3 * park),
            ..GroupingConfig::default()
        });
        assert!(!state.grouping_engaged());

        state.charge_sample(park);
        assert!(!state.grouping_engaged());
        state.charge_sample(park);
        assert!(!state.grouping_engaged(), "still within budget");

        // Consuming the rest engages grouping...
        state.charge_sample(park);
        assert!(state.grouping_engaged());
        assert_eq!(
            state.remaining_budget_bytes(),
            Some(0),
            "overshoot stays internal"
        );

        // ... and it stays engaged for the remainder of the budget period.
        state.charge_sample(1);
        assert!(state.grouping_engaged());
    }

    #[test]
    fn disabled_config_never_engages_grouping() {
        let mut state = GroupingState::new(GroupingConfig::disabled());
        assert!(!state.grouping_engaged());
        assert_eq!(state.remaining_budget_bytes(), None);

        state.charge_sample(u32::MAX);
        state.charge_sample(u32::MAX);
        assert!(!state.grouping_engaged());
        assert!(!state.should_group(1_000));
        assert_eq!(state.remaining_budget_bytes(), None);
    }

    #[test]
    fn budget_re_arms_on_a_window_reset() {
        let config = GroupingConfig {
            budget_bytes: NonZeroU32::new(50),
            ..GroupingConfig::default()
        };
        let mut state = GroupingState::new(config);
        state.charge_sample(1000);
        assert!(state.grouping_engaged());

        // The reset is what serializes calls per window: the full budget is available again.
        state.reset_window();
        assert!(!state.grouping_engaged());
        assert_eq!(state.remaining_budget_bytes(), Some(50));
    }

    #[test]
    fn budget_reloads_on_a_trace_time_period() {
        // A budget of two wake samples over a 1 µs budget period: exhausting the budget engages
        // grouping until the next period boundary on the anchored schedule, after which
        // `should_group` reloads before entering grouping.
        let cost = estimate_sample_cost(0, 0);
        let mut state = GroupingState::new(GroupingConfig {
            budget_bytes: NonZeroU32::new(2 * cost),
            budget_period_ns: NonZeroU64::new(1_000).unwrap(),
            ..GroupingConfig::default()
        });

        state.charge_sample(cost);
        // The window's first event anchors the reload schedule at 100 + 1_000 = 1_100.
        assert!(!state.should_group(100), "within budget");
        state.charge_sample(cost);
        // One sample more than the budget: the overshoot keeps the state negative.
        state.charge_sample(cost);
        assert!(state.should_group(100), "budget consumed");

        // Before the period end: still grouped.
        assert!(state.should_group(500));

        // Past the period end (100 + 1_000): reloads and avoids entering grouping, carrying over
        // the one-sample overspend from period 1 (`-cost + 2 * cost = cost`).
        assert!(!state.should_group(2_000), "budget reloaded");
        assert_eq!(
            state.remaining_budget_bytes(),
            Some(u64::from(cost)),
            "overspend from period 1 is deducted from period 2"
        );

        // Next reload is one period later (old deadline 1_100 + 1_000 = 2_100), not immediately:
        // a check at 2_050 must not reload a second time within the same period.
        state.charge_sample(cost);
        assert!(state.should_group(2_050), "not due yet (next reload at 2_100)");
        assert!(!state.should_group(2_500), "second period reloaded");
        assert_eq!(
            state.remaining_budget_bytes(),
            Some(u64::from(2 * cost)),
            "no overspend in period 2, so full budget is available in period 3"
        );
    }

    #[test]
    fn heavy_overspend_keeps_grouping_engaged_until_paid_back() {
        let mut state = GroupingState::new(GroupingConfig {
            budget_bytes: NonZeroU32::new(100),
            budget_period_ns: NonZeroU64::new(1_000).unwrap_or(NonZeroU64::MIN),
            ..GroupingConfig::default()
        });

        // Anchor period 1 at t = 100 (rollover at 1_100) and overspend by 250 bytes (remaining =
        // -250).
        assert!(!state.should_group(100));
        state.charge_sample(350);
        assert!(state.should_group(500));

        // Period 2 (1 elapsed period, +100 -> remaining = -150): grouping stays engaged. The
        // schedule advances to 2_100 (the old deadline 1_100 plus one period), not 1_200 + 1_000.
        assert!(state.should_group(1_200));
        assert_eq!(state.remaining_budget_bytes(), Some(0));

        // Idle across 2 periods (rollover at 2_100, now = 3_500 -> 2 elapsed periods, +200 ->
        // remaining = 50).
        assert!(!state.should_group(3_500));
        assert_eq!(state.remaining_budget_bytes(), Some(50));

        // Idle across many periods caps the reloaded balance at one period's budget (no surplus
        // pooling).
        assert!(!state.should_group(50_000));
        assert_eq!(state.remaining_budget_bytes(), Some(100));
    }

    #[test]
    fn a_noop_check_does_not_delay_the_rollover_schedule() {
        // A late check that spends no budget must not push the next deadline back: re-anchoring
        // on the check timestamp defers a full period of credit, so debt that should have been
        // repaid keeps grouping engaged.
        let mut state = GroupingState::new(GroupingConfig {
            budget_bytes: NonZeroU32::new(100),
            budget_period_ns: NonZeroU64::new(1_000).unwrap_or(NonZeroU64::MIN),
            ..GroupingConfig::default()
        });

        // Anchor period 1 at t = 100 (rollover at 1_100) and overspend by 250 bytes (remaining =
        // -250).
        assert!(!state.should_group(100));
        state.charge_sample(350);

        // Extra no-op check at t = 2_000, between the missed deadline (1_100) and its deadline
        // + period (2_100): 1 elapsed period, +100 -> remaining = -150, next rollover at 2_100
        // (not 3_000).
        assert!(state.should_group(2_000));
        assert_eq!(state.remaining_budget_bytes(), Some(0));

        // At t = 3_100 the same state must match the no-extra-check case: 2 elapsed periods
        // since 2_100, +200 -> remaining = 50 (not 50 bytes of debt).
        assert!(!state.should_group(3_100));
        assert_eq!(state.remaining_budget_bytes(), Some(50));
    }

    #[test]
    fn a_partially_spent_period_reloads_at_the_boundary() {
        // A two-sample allowance over a 1 µs budget period: spending one sample in each of two
        // trace-time periods must not pool into a single balance. The second period starts with
        // a fresh budget, so its second event is still emitted individually.
        let cost = estimate_sample_cost(0, 0);
        let mut state = GroupingState::new(GroupingConfig {
            budget_bytes: NonZeroU32::new(2 * cost),
            budget_period_ns: NonZeroU64::new(1_000).unwrap_or(NonZeroU64::MIN),
            ..GroupingConfig::default()
        });

        // Period 1 (t in [0, 1_000)): one sample spent, one remains. The first event anchors
        // the reload schedule at 100 + 1_000 = 1_100.
        assert!(!state.should_group(100));
        state.charge_sample(cost);
        assert_eq!(state.remaining_budget_bytes(), Some(u64::from(cost)));

        // Past the period end (1_100): the rollover check runs while bytes remain, so the
        // boundary reloads the budget before the second sample is spent.
        assert!(!state.should_group(1_500), "reloaded at the boundary");
        assert_eq!(
            state.remaining_budget_bytes(),
            Some(u64::from(2 * cost)),
            "the unspent period-1 remainder must not leak into period 2"
        );
        state.charge_sample(cost);

        // One sample — half the allowance — spent in period 2: still emitted individually.
        assert!(!state.should_group(1_600));
    }

    #[test]
    fn reset_window_clears_stale_reload_deadline() {
        let cost = estimate_sample_cost(0, 0);
        let mut state = GroupingState::new(GroupingConfig {
            budget_bytes: NonZeroU32::new(2 * cost),
            budget_period_ns: NonZeroU64::new(1_000).unwrap_or(NonZeroU64::MIN),
            ..GroupingConfig::default()
        });

        // Window 1: exhaust budget and anchor a deadline at 1_100.
        state.charge_sample(2 * cost);
        assert!(state.should_group(100));

        // Window 2 starts much later: reset_window clears the stale 1_100 deadline so exhausting
        // the new window's budget anchors a fresh deadline at 20_000 + 1_000 instead of
        // immediately reloading.
        state.reset_window();
        state.charge_sample(2 * cost);
        assert!(
            state.should_group(20_000),
            "first exhaustion after reset_window must anchor, not reload"
        );
    }

    #[test]
    fn a_grouped_sample_takes_the_representative_stack_out_without_cloning() {
        let worker = WorkerId::from(2u64);
        let sub = |task_id: u64, start: u64, end: u64, stack: Option<Vec<u64>>| SubPoll {
            task_id: TaskId::from(task_id),
            start_ns: start,
            end_ns: end,
            stack,
        };

        // No retained candidate at all: no stack.
        let mut state = GroupingState::new(GroupingConfig::default());
        assert!(state.push_poll(worker, sub(7, 100, 150, None)).is_none());
        let grouped = state
            .push_poll(worker, sub(8, 1_100_100, 1_100_150, None))
            .expect("closed on a later period");
        assert!(grouped.stack.is_none());

        // A stacked candidate supplies the chain, moved out of the bucket (one allocation).
        let mut state = GroupingState::new(GroupingConfig::default());
        let chain = vec![0xabc, 0xdef];
        assert!(
            state
                .push_poll(worker, sub(7, 100, 150, Some(chain.clone())))
                .is_none()
        );
        let grouped = state
            .push_poll(worker, sub(8, 1_100_100, 1_100_150, None))
            .expect("closed on a later period");
        assert_eq!(grouped.stack, Some(chain));
    }

    #[test]
    fn under_budget_wakes_of_one_waking_task_coalesce_within_the_window() {
        let mut state = GroupingState::new(GroupingConfig::default());
        let worker = WorkerId::from(3u64);

        // The critical-path fan-out: one task wakes several tasks at once (same worker, same
        // waking task, nanoseconds apart). All of it stays pending, nothing to emit yet.
        for i in 0..4u64 {
            assert!(
                state
                    .push_wake_under_budget(worker, 1_000 + i, TaskId::from(5), TaskId::from(7 + i))
                    .is_none(),
                "the burst accumulates in the worker's cache entry"
            );
        }
        assert!(state.has_coalesced_wakes(), "pending data for the window");

        // A wake past the coalescing window of the bag's first sub-wake flushes the bag...
        let flushed = state
            .push_wake_under_budget(worker, 1_000 + 1_000_000, TaskId::from(5), TaskId::from(99))
            .expect("the stale bag is flushed");
        assert_eq!(
            flushed,
            CoalescedWake::Aggregated {
                worker,
                timestamp_ns: 1_000,
                waker_task_id: TaskId::from(5),
                count: 4,
            },
            "stamped at the first sub-wake, keeping the shared waking task"
        );

        // ... and the new wake is the worker's new pending entry, not a sample of its own.
        let drained = state.drain_coalesced_wakes();
        assert_eq!(
            drained,
            vec![CoalescedWake::Single {
                worker,
                timestamp_ns: 1_000 + 1_000_000,
                waker_task_id: TaskId::from(5),
                woken_task_id: TaskId::from(99),
            }],
            "an entry that never aggregated flushes back into an individual wake"
        );
        assert!(!state.has_coalesced_wakes());
    }

    #[test]
    fn a_different_waking_task_or_worker_never_joins_the_pending_entry() {
        let mut state = GroupingState::new(GroupingConfig::default());
        let worker = WorkerId::from(3u64);

        // A different waking task on the same worker, however close: the pending wake is
        // flushed unchanged and replaced.
        let _ = state.push_wake_under_budget(worker, 1_000, TaskId::from(5), TaskId::from(7));
        assert_eq!(
            state.push_wake_under_budget(worker, 1_001, TaskId::from(6), TaskId::from(8)),
            Some(CoalescedWake::Single {
                worker,
                timestamp_ns: 1_000,
                waker_task_id: TaskId::from(5),
                woken_task_id: TaskId::from(7),
            })
        );

        // The same waking task on another worker keeps its own entry: the cache is keyed per
        // issuing worker, so wakes of different workers never merge.
        let _ = state.push_wake_under_budget(
            WorkerId::from(1u64),
            1_002,
            TaskId::from(6),
            TaskId::from(9),
        );
        let drained = state.drain_coalesced_wakes();
        assert_eq!(drained.len(), 2, "one entry per worker");
        // Deterministic timestamp order: the worker-3 entry (1_001) precedes the worker-1 one
        // (1_002).
        assert_eq!(drained[0].timestamp(), 1_001);
        assert_eq!(drained[1].timestamp(), 1_002);
    }

    #[test]
    fn attach_dump_only_targets_the_longest_candidate_and_reports_attachment() {
        let worker = WorkerId::from(3u64);
        let make_state = || {
            let mut state = GroupingState::new(GroupingConfig::default());
            let sub = SubPoll {
                task_id: TaskId::from(7),
                start_ns: 100,
                end_ns: 150,
                stack: None,
            };
            assert!(state.push_poll(worker, sub).is_none());
            state
        };

        // Attach on the longest candidate.
        let mut state = make_state();
        assert!(state.attach_dump_to_bucket(120, TaskId::from(7), &[1, 2]));
        // A second chain for the same interval cannot attach: the candidate is stacked, and no
        // other candidate is ever tried.
        assert!(!state.attach_dump_to_bucket(120, TaskId::from(7), &[3, 4]));
        // Mismatched task or interval: no attachment.
        assert!(!state.attach_dump_to_bucket(120, TaskId::from(9), &[5, 6]));
        let mut state = make_state();
        assert!(!state.attach_dump_to_bucket(200, TaskId::from(7), &[5, 6]));
    }

    #[test]
    fn out_of_order_push_absorbs_into_open_bucket_without_closing_it() {
        let mut state = GroupingState::new(GroupingConfig::default());
        let worker = WorkerId::from(255u64);

        // Open a bucket in period [2_000_000, 3_000_000).
        assert!(state.push_wake(worker, 2_500_000).is_none());
        // A late event from an earlier period [1_000_000, 2_000_000) must absorb into the open
        // bucket rather than closing the newer bucket.
        assert!(state.push_wake(worker, 1_500_000).is_none());

        let drained = state.drain_buckets();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].end_ns, 3_000_000);
        assert_eq!(drained[0].subevent_count, 2);
    }
}
