// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Translation of dial9 events into a libdatadog pprof timeline profile.
//!
//! This converter walks a stream of decoded dial9 wire events and emits one pprof `Sample` per
//! event (or per reconstructed interval). Intervals are reconstructed from event pairs:
//! `PollStart`/`PollEnd` and `WorkerPark`/`WorkerUnpark`. Since pprof has no native interval type,
//! these events get a synthetic stack (for polls, the task's `spawn_loc` falling back to
//! `"polling"`), unless a `TaskDumpEvent` attaches a captured stack trace to the poll. See
//! [`Dial9Profiler::finish_poll`] and [`Dial9Profiler::finish_park`] for more details.
//!
//! For now, CPU and memory profiling are ignored (prefer standard profilers like the Full Host
//! Profiler for that).
//!
//! ## Rust timeline family
//!
//! This converter targets the Datadog `rust` timeline family which defines the vocabulary for this
//! profiler:
//!
//! | dial9 interval          | pprof value | `state` label |
//! |-------------------------|-------------|---------------|
//! | poll (task active)      | `wall-time` | `polling`     |
//! | park (worker idle)      | `wall-time` | `parked`      |
//! | kernel scheduling delay | `wall-time` | `sched_delay` |
//!
//! Self-contained instantaneous events (task wakes, see [`Dial9Profiler::add_wake`]) are emitted as
//! point-in-time samples: a `wall-time` value of 1 ns with no `state` label. The backend maps
//! `wall-time` samples with a missing or unknown state to the generic `wall` event type, which the
//! UI renders as discrete point-in-time diamonds. The `waiting` and `blocked` states are reserved
//! by the backend for future task-level states.
//!
//! ## Symbolization
//!
//! dial9 records raw instruction pointers. A profiler built with
//! [`Dial9Profiler::with_symbolization`] resolves callchain addresses via
//! [`crate::symbolize::Symbolizer`]. Unresolved addresses (or profilers built with
//! [`Dial9Profiler::new`]) fall back to address-only pprof locations.
//!
//! ## Non-worker polls
//!
//! Polls tagged with [`WorkerId::UNKNOWN`] (polling outside a Tokio worker thread) are dropped.
//! Because `PollEndEvent` doesn't carry a `task_id` nor an OS `tid`, concurrent polls from
//! non-worker threads cannot be paired unambiguously (nor be merged meaningfully).

#[allow(dead_code)]
pub(crate) mod decode;
#[allow(dead_code)]
pub(crate) mod grouping;
mod pprof;

use std::num::NonZeroI64;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use decode::{Decode, EventLayouts, TaskId, WorkerId};
use dial9::format::decoder::{Decoder, TryForEachError};
use hashbrown::{HashMap, HashSet};
use libdd_profiling::{api, internal};

use self::pprof::{
    FRAME_PARKED, FRAME_POLLING, FRAME_SCHED_DELAY, LABEL_STATE, LABEL_TASK_ID, LABEL_THREAD_NAME,
    SAMPLE_SLOTS, STATE_PARKED, STATE_POLLING, STATE_SCHED_DELAY, Values, WorkerLaneBuf,
    epoch_ns_to_system_time, id_label, str_label, synthetic_frame, synthetic_location, values,
    wake_labels, wake_leaf_frame, worker_lane_name,
};
use crate::symbolize::{SymbolizedChain, Symbolizer, symbolized_chain};

/// Anchors dial9's monotonic clock to the Unix epoch, derived from a `ClockSyncEvent`.
#[derive(Debug, Clone, Copy)]
struct ClockAnchor {
    monotonic_ns: u64,
    epoch_ns: u64,
}

impl ClockAnchor {
    /// Converts a monotonic timestamp to Unix-epoch nanoseconds using this anchor. The signed
    /// offset from the anchor is exact for any distance under 2^63 ns (~292 years); the sum
    /// saturates instead of wrapping on absurd inputs.
    fn to_epoch_ns(self, monotonic_ns: u64) -> i64 {
        let offset = monotonic_ns.wrapping_sub(self.monotonic_ns) as i64;
        i64::try_from(self.epoch_ns)
            .unwrap_or(i64::MAX)
            .saturating_add(offset)
    }

    /// Approximates the current dial9 monotonic time from wall-clock time elapsed since this
    /// anchor.
    fn now_monotonic_ns(self) -> u64 {
        let now_epoch_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        // Clamp backwards wall-clock steps (e.g. NTP) to zero instead of wrapping to `u64::MAX`.
        let since_anchor = now_epoch_ns.saturating_sub(self.epoch_ns);
        self.monotonic_ns.saturating_add(since_anchor)
    }
}

/// How long a stackless held poll stays eligible to receive its `TaskDumpEvent` across uploads
/// before [`Dial9Profiler::serialize`] flushes it.
const HELD_POLL_DUMP_SURVIVAL_DURATION: Duration = Duration::from_secs(1);

/// A finished poll held back for one poll event so a late `TaskDumpEvent` (emitted during the
/// task's next poll) can still attach to it.
#[derive(Debug)]
struct FinalizedPoll {
    poll: PendingPoll,
    end_ns: u64,
}

/// A poll in progress, awaiting its matching `PollEnd` to form a wall-time interval.
#[derive(Debug)]
struct PendingPoll {
    start_ns: u64,
    task_id: TaskId,
    /// Interned spawn call site, used as the fallback frame for the poll sample.
    spawn_loc: Option<Rc<str>>,
    /// Raw callchain attached from a `TaskDumpEvent`, symbolized on flush.
    stack: Option<Vec<u64>>,
}

/// A compressed pprof profile ready for upload.
pub type EncodedProfile = libdd_profiling::internal::EncodedProfile;

/// Per-upload-window diagnostic counters. All of them reset on
/// [`serialize`](Dial9Profiler::serialize), alongside the accumulator itself.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counters {
    /// Samples added to the current upload window, timestamped or not.
    pub(crate) samples: usize,
    /// Samples added with no usable timeline timestamp (no clock anchor set via `ClockSyncEvent`,
    /// or one that resolves to exactly epoch 0). Such a sample is still added to the profile
    /// (present in aggregate/flamegraph views), but carries no `end_timestamp_ns` label, so the
    /// backend silently drops it from the timeline view with no other visible signal.
    pub(crate) untimestamped_samples: usize,
    /// `TaskDumpEvent`s that attached to no poll (no matching poll, or it already had a stack).
    pub(crate) dropped_task_dumps: usize,
    /// Individual poll samples emitted in the current window.
    pub(crate) poll_samples: usize,
    /// Individual park samples emitted in the current window.
    pub(crate) park_samples: usize,
    /// Individual kernel scheduling delay samples emitted in the current window.
    pub(crate) sched_delay_samples: usize,
    /// Individual wake samples emitted in the current window.
    pub(crate) wake_samples: usize,
}

/// Accumulates dial9 events into libdatadog pprof profiles, one [`internal::Profile`] per upload.
///
/// The profiler is a long-lived object: one instance serves a whole run (typically owned by the
/// uploader thread). [`process_segment`](Self::process_segment) feeds it sealed segment after
/// sealed segment and [`serialize`](Self::serialize) is called once per upload window.
///
/// Interval events (polls and parks) are paired across uploads, so a poll or park that spans a
/// segment or upload boundary is still reconstructed correctly. If a segment fails to decode, its
/// pending pairs are invalidated (see [`process_segment`](Self::process_segment)).
///
/// At the end of the run call [`finish`](Self::finish) to flush held polls, serialize one last
/// time, and consume the profiler.
pub struct Dial9Profiler {
    profile: internal::Profile,
    clock: Option<ClockAnchor>,
    /// Polls awaiting their `PollEnd`, keyed by worker.
    pending_polls: HashMap<WorkerId, PendingPoll>,
    /// Last finished poll, per worker. Kept for one poll event to catch a late `TaskDumpEvent`.
    /// Always empty when the `stack-traces` feature is disabled.
    poll_buffer: HashMap<WorkerId, FinalizedPoll>,
    /// Start timestamp of each worker's in-progress park, awaiting its matching `WorkerUnpark`.
    pending_parks: HashMap<WorkerId, u64>,
    /// Optional in-process symbolizer. `None` emits address-only locations.
    symbolizer: Option<Symbolizer>,
    /// Interned `spawn_loc` strings seen across segments. Cardinality is bounded by the number of
    /// spawn call sites in the binary, so keeping them here avoids allocating a `String` per poll.
    spawn_locs: HashSet<Rc<str>>,
    /// Epoch-nanosecond range covered by the timestamped samples added so far, tracked so we can
    /// build a window `[start, end]` at serialization time.
    epoch_range: Option<(i64, i64)>,
    /// Cached layouts for the event types this converter handles, resolved once on first sight.
    /// See [decode].
    layouts: EventLayouts,
    /// Per-window diagnostic counters (see [`Counters`]).
    counters: Counters,
}

impl Dial9Profiler {
    /// Creates an empty profiler (stacks are emitted unsymbolized).
    pub fn new() -> anyhow::Result<Self> {
        Self::build(false)
    }

    /// Creates an empty profiler that symbolizes callchain addresses via [`Symbolizer`].
    ///
    /// When the `stack-traces` feature is disabled, this behaves like [`Self::new`] and does not
    /// initialize a symbolizer.
    pub fn with_symbolization() -> anyhow::Result<Self> {
        Self::build(cfg!(feature = "stack-traces"))
    }

    fn build(symbolize: bool) -> anyhow::Result<Self> {
        let profile = internal::Profile::try_new(&SAMPLE_SLOTS, None)?;
        let mut symbolizer = symbolize.then(Symbolizer::new);
        if let Some(state) = symbolizer.as_mut() {
            state.warm_up();
        }

        Ok(Self {
            profile,
            clock: None,
            pending_polls: HashMap::new(),
            poll_buffer: HashMap::new(),
            pending_parks: HashMap::new(),
            symbolizer,
            spawn_locs: HashSet::new(),
            epoch_range: None,
            layouts: EventLayouts::default(),
            counters: Counters::default(),
        })
    }

    /// Per-upload-window diagnostic counters (see [`Counters`]), reset on
    /// [`serialize`](Self::serialize).
    pub(crate) fn counters(&self) -> &Counters {
        &self.counters
    }

    /// The trace-time span of the current upload window, in seconds (from the earliest interval
    /// start to the latest sample end). Used to scale short-run diagnostics to a full window.
    pub(crate) fn window_span_secs(&self) -> Option<f64> {
        self.epoch_range
            .map(|(start, end)| end.abs_diff(start) as f64 / 1e9)
    }

    /// Decodes a dial9 trace segment and adds every recognized event to the profile.
    ///
    /// `bytes` must be the decompressed trace payload (as produced by dial9's encoder before any
    /// gzip stage).
    ///
    /// Recognized events are decoded by resolving their schema once per event type via
    /// [`EventLayouts`] and indexing directly into `raw.fields`, instead of deserializing into a
    /// typed enum. Event types the converter ignores (`QueueSampleEvent`, `TaskSpawnEvent`,
    /// `TaskTerminateEvent`, ...) are skipped without any deserialization at all.
    ///
    /// On error, the segment is abandoned: events decoded before the failure are kept, but pending
    /// poll and park pairs are invalidated, since their closing events may sit in the lost part of
    /// the segment.
    pub fn process_segment(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        self.process_segment_inner(bytes).inspect_err(|_| {
            self.pending_polls.clear();
            self.pending_parks.clear();
        })
    }

    fn process_segment_inner(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        let mut decoder = Decoder::new(bytes)
            .ok_or_else(|| anyhow::anyhow!("not a dial9 trace segment (header magic missing)"))?;

        decoder
            .try_for_each_event(|raw| match raw.name {
                "ClockSyncEvent" => {
                    let layout = self.layouts.clock_sync(&raw)?;
                    let realtime_ns = raw.u64_at(layout.realtime_ns)?;

                    self.clock = Some(ClockAnchor {
                        monotonic_ns: raw.timestamp_ns,
                        epoch_ns: realtime_ns,
                    });

                    Ok(())
                }
                "PollStartEvent" => {
                    let layout = self.layouts.poll_start(&raw)?;
                    let worker_id = raw.worker_id_at(layout.worker_id)?;

                    if worker_id == WorkerId::UNKNOWN {
                        return Ok(());
                    }

                    let task_id = raw.task_id_at(layout.task_id)?;
                    let spawn_loc = raw
                        .opt_str_at(layout.spawn_loc)?
                        .map(|loc| self.intern_spawn_loc(loc));

                    // A second `PollStart` while a poll is still open on this worker means the open
                    // poll lost its `PollEnd`. It's possible e.g. when a `block_in_place` is moved
                    // to the a replacement thread but poll the blocking task under the same worker
                    // id, although from a different thread, while the original poll is still in
                    // progress.
                    //
                    // In this case, we discard the pending poll without emitting a sample for it,
                    // mirroring dial9's viewer behavior.
                    self.pending_polls.insert(
                        worker_id,
                        PendingPoll {
                            start_ns: raw.timestamp_ns,
                            task_id,
                            spawn_loc,
                            stack: None,
                        },
                    );

                    Ok(())
                }
                "PollEndEvent" => {
                    let layout = self.layouts.poll_end(&raw)?;
                    let worker_id = raw.worker_id_at(layout.worker_id)?;

                    if worker_id == WorkerId::UNKNOWN {
                        return Ok(());
                    }

                    self.finish_poll(worker_id, raw.timestamp_ns)
                }
                "WorkerParkEvent" => {
                    let layout = self.layouts.worker_park(&raw)?;
                    let worker_id = raw.worker_id_at(layout.worker_id)?;

                    self.pending_parks.insert(worker_id, raw.timestamp_ns);

                    Ok(())
                }
                "WorkerUnparkEvent" => {
                    let layout = self.layouts.worker_unpark(&raw)?;
                    let worker_id = raw.worker_id_at(layout.worker_id)?;
                    let sched_wait_ns = raw.opt_u64_at(layout.sched_wait_ns)?;

                    self.finish_park(worker_id, raw.timestamp_ns, sched_wait_ns)
                }
                // Historical wire name for the wake event ("WakeEventEvent", the name the
                // upstream decode struct carries for serde compatibility).
                "WakeEventEvent" => {
                    let layout = self.layouts.wake(&raw)?;
                    let timestamp_ns = raw.timestamp_ns;
                    let waker_task_id = raw.task_id_at(layout.waker_task_id)?;
                    let woken_task_id = raw.task_id_at(layout.woken_task_id)?;
                    let worker = raw.worker_id_at(layout.target_worker)?;

                    self.add_wake(worker, timestamp_ns, waker_task_id, woken_task_id)
                }
                "TaskDumpEvent" => {
                    let layout = self.layouts.task_dump(&raw)?;
                    let task_id = raw.task_id_at(layout.task_id)?;
                    let callchain = raw.callchain_at(layout.callchain)?;

                    self.attach_task_dump(raw.timestamp_ns, task_id, &callchain);
                    Ok(())
                }
                // Currently ignored by the converter (queue samples, spawn/terminate, runtime
                // metrics, allocs, custom events, future additions).
                _ => Ok(()),
            })
            .map_err(|err| match err {
                TryForEachError::Decode(e) => {
                    anyhow::Error::new(e).context("decoding dial9 segment")
                }
                TryForEachError::User(e) => e,
            })?;

        Ok(())
    }

    /// Serializes the samples accumulated since the previous call into a compressed pprof profile,
    /// then resets the per-upload data.
    ///
    /// Held polls with a stack or older than [`HELD_POLL_DUMP_SURVIVAL_DURATION`] are flushed into
    /// this upload. Younger stackless holds are carried into the next window.
    ///
    /// Errors while stamping the window or resetting the accumulator leave the accumulator intact
    /// so the caller may retry (though held polls flushed earlier in the call have already been
    /// moved into it). The final pprof encoding consumes the accumulator by nature of libdatadog's
    /// API, so a failure there discards this window's samples.
    pub fn serialize(&mut self) -> anyhow::Result<EncodedProfile> {
        self.serialize_inner(false)
    }

    /// End-of-run variant of [`serialize`](Self::serialize): flushes all held polls, serializes
    /// one last time, and consumes the profiler.
    pub fn finish(mut self) -> anyhow::Result<EncodedProfile> {
        self.serialize_inner(true)
    }

    /// Returns `true` when there are no accumulated samples and no held polls pending (including
    /// any carried from a previous [`serialize`](Self::serialize)). Open polls/parks are
    /// deliberately ignored: without their end event they emit no sample.
    pub fn is_empty(&self) -> bool {
        self.counters.samples == 0 && self.poll_buffer.is_empty()
    }

    /// Shared body of [`serialize`](Self::serialize) and [`finish`](Self::finish).
    fn serialize_inner(&mut self, final_flush: bool) -> anyhow::Result<EncodedProfile> {
        // Approximate "now" on the dial9 monotonic clock, for the survival rule below. `None` when
        // no clock anchor is available: ages cannot be computed, so the grace rule is skipped.
        let now_monotonic_ns = self.clock.map(ClockAnchor::now_monotonic_ns);
        for worker_id in self.poll_buffer.keys().copied().collect::<Vec<_>>() {
            if self.poll_buffer.get(&worker_id).is_some_and(|held| {
                final_flush
                    || held.poll.stack.is_some()
                    || now_monotonic_ns.is_some_and(|now| {
                        held.end_ns
                            <= now
                                .saturating_sub(HELD_POLL_DUMP_SURVIVAL_DURATION.as_nanos() as u64)
                    })
            }) {
                self.flush_poll(worker_id)?;
            }
        }

        let (end_time, duration) = self
            .epoch_range
            .map(|(min, max)| -> anyhow::Result<_> {
                self.profile.set_start_time(epoch_ns_to_system_time(min))?;

                Ok((
                    epoch_ns_to_system_time(max),
                    Duration::from_nanos(max.abs_diff(min)),
                ))
            })
            .transpose()?
            .unzip();

        let profile = self.profile.reset_and_return_previous()?;
        self.reset_window();
        profile.serialize_into_compressed_pprof(end_time, duration)
    }

    /// Resets the per-upload-window state after a window's profile has been extracted: the
    /// fresh accumulator's epoch range and diagnostic counters. Called by
    /// [`serialize`](Self::serialize) once the previous window is safely out.
    fn reset_window(&mut self) {
        self.epoch_range = None;
        self.counters = Counters::default();
    }

    /// Runs `f` with `callchain` resolved, temporarily taking `self.symbolizer` so the returned
    /// [`SymbolizedChain`] can borrow its cache alongside `&mut self`.
    fn with_symbolized_callchain<R>(
        &mut self,
        callchain: &[u64],
        f: impl FnOnce(&mut Self, SymbolizedChain<'_>) -> R,
    ) -> R {
        let mut symbolizer = self.symbolizer.take();
        let chain = symbolized_chain(symbolizer.as_mut(), callchain);
        let result = f(self, chain);
        self.symbolizer = symbolizer;

        result
    }

    /// Attaches a `TaskDumpEvent` callchain to the held poll whose interval contains its capture
    /// timestamp, falling back to the task's in-progress poll. Unattached dumps are counted in
    /// [`Counters::dropped_task_dumps`].
    fn attach_task_dump(&mut self, timestamp_ns: u64, task_id: TaskId, callchain: &[u64]) {
        // Rule 1: the held poll of this task whose interval contains the capture timestamp.
        let held = self.poll_buffer.values_mut().find(|held| {
            held.poll.task_id == task_id
                && held.poll.start_ns <= timestamp_ns
                && timestamp_ns <= held.end_ns
        });

        if let Some(slot) = held.map(|held| &mut held.poll.stack) {
            // A matched poll that already carries a chain means this is a later chain of the
            // same capture: drop it rather than re-matching elsewhere.
            if slot.is_some() {
                self.counters.dropped_task_dumps += 1;
            } else {
                *slot = Some(callchain.to_vec());
            }

            return;
        }

        // Rule 2: fall back to the most recently started open poll of this task.
        match self
            .pending_polls
            .values_mut()
            .filter(|poll| poll.task_id == task_id)
            .max_by_key(|poll| poll.start_ns)
            .map(|poll| &mut poll.stack)
        {
            Some(slot) if slot.is_some() => self.counters.dropped_task_dumps += 1,
            Some(slot) => *slot = Some(callchain.to_vec()),
            None => self.counters.dropped_task_dumps += 1,
        }
    }

    /// Interns a `spawn_loc` string across segments so repeated polls from the same spawn call site
    /// share one `Rc<str>` with no per-poll heap allocation.
    fn intern_spawn_loc(&mut self, loc: &str) -> Rc<str> {
        if let Some(existing) = self.spawn_locs.get(loc) {
            return existing.clone();
        }

        let interned: Rc<str> = Rc::from(loc);
        self.spawn_locs.insert(interned.clone());
        interned
    }

    /// Closes a poll interval on `PollEnd`, buffering it when `stack-traces` is enabled. Ignored
    /// if no matching `PollStart` was seen.
    ///
    /// Without a task dump, the stack is reduced to `spawn_loc` (or [`FRAME_POLLING`] when
    /// absent/empty).
    fn finish_poll(&mut self, worker_id: WorkerId, end_ns: u64) -> anyhow::Result<()> {
        let Some(poll) = self.pending_polls.remove(&worker_id) else {
            return Ok(());
        };

        self.flush_poll(worker_id)?;

        if end_ns <= poll.start_ns {
            return Ok(());
        }

        let held = FinalizedPoll { poll, end_ns };
        #[cfg(feature = "stack-traces")]
        self.poll_buffer.insert(worker_id, held);
        #[cfg(not(feature = "stack-traces"))]
        self.flush_held_poll(worker_id, held)?;

        Ok(())
    }

    /// Emits `worker_id`'s held poll, if any.
    fn flush_poll(&mut self, worker_id: WorkerId) -> anyhow::Result<()> {
        let Some(held) = self.poll_buffer.remove(&worker_id) else {
            return Ok(());
        };

        self.flush_held_poll(worker_id, held)
    }

    /// Emits one held poll's wall-time sample.
    fn flush_held_poll(&mut self, worker_id: WorkerId, held: FinalizedPoll) -> anyhow::Result<()> {
        let duration =
            i64::try_from(held.end_ns.saturating_sub(held.poll.start_ns)).unwrap_or(i64::MAX);
        let mut lane_buf = WorkerLaneBuf::default();
        let labels = [
            id_label(
                LABEL_TASK_ID,
                i64::try_from(held.poll.task_id).unwrap_or(i64::MAX),
            ),
            str_label(
                LABEL_THREAD_NAME,
                worker_lane_name(worker_id, &mut lane_buf),
            ),
            str_label(LABEL_STATE, STATE_POLLING),
        ];

        let fallback_frame = held.poll.spawn_loc.as_deref().unwrap_or(FRAME_POLLING);

        let Some(stack) = held.poll.stack else {
            let locations = synthetic_location(fallback_frame);
            self.add_sample(
                held.poll.start_ns,
                held.end_ns,
                locations,
                &values(duration),
                labels,
            )?;
            self.counters.poll_samples += 1;

            return Ok(());
        };

        self.with_symbolized_callchain(&stack, |profiler, chain| {
            let mut locations = chain.locations();
            if locations.is_empty() {
                locations.push(synthetic_frame(fallback_frame));
            }

            profiler.add_sample(
                held.poll.start_ns,
                held.end_ns,
                locations,
                &values(duration),
                labels,
            )?;
            profiler.counters.poll_samples += 1;

            Ok(())
        })
    }

    /// Closes a park interval, emitting a sample positioned at the interval end. Ignored if no
    /// matching `WorkerPark` was seen.
    ///
    /// ## Kernel scheduling delay
    ///
    /// `sched_wait_ns` measures the wait time between unparking and actually being scheduled. A
    /// measurable kernel scheduling delay means the OS, and in particular the CPU, might be under
    /// load.
    ///
    /// The delay is carved off the tail of the park: the park becomes `[start, end - wait]` and the
    /// delay `[end - wait, end]`, so the two don't overlap, which plays better with the profiling
    /// backend.
    fn finish_park(
        &mut self,
        worker_id: WorkerId,
        end_ns: u64,
        sched_wait_ns: Option<u64>,
    ) -> anyhow::Result<()> {
        let Some(start_ns) = self.pending_parks.remove(&worker_id) else {
            return Ok(());
        };
        let span = end_ns.saturating_sub(start_ns);
        // Clamp to the park it was measured across: the two schedstat reads bracket the park, so a
        // longer wait than the span cannot be attributed here (and would push the park's end before
        // its start). No wait measured (`Some(0)`) is dropped along with `None`, since a
        // zero-duration sample renders as nothing and only costs profile space.
        let sched_wait = sched_wait_ns.map(|w| w.min(span)).filter(|w| *w > 0);
        let park_end_ns = end_ns - sched_wait.unwrap_or(0);

        let mut lane_buf = WorkerLaneBuf::default();
        let name = worker_lane_name(worker_id, &mut lane_buf);

        if park_end_ns > start_ns {
            let duration = i64::try_from(park_end_ns - start_ns).unwrap_or(i64::MAX);
            let labels = [
                str_label(LABEL_THREAD_NAME, name),
                str_label(LABEL_STATE, STATE_PARKED),
            ];

            self.add_sample(
                start_ns,
                park_end_ns,
                synthetic_location(FRAME_PARKED),
                &values(duration),
                labels,
            )?;
            self.counters.park_samples += 1;
        }

        let Some(sched_wait) = sched_wait else {
            return Ok(());
        };

        let sched_wait_i64 = i64::try_from(sched_wait).unwrap_or(i64::MAX);
        let labels = [
            str_label(LABEL_THREAD_NAME, name),
            str_label(LABEL_STATE, STATE_SCHED_DELAY),
        ];

        self.add_sample(
            park_end_ns,
            end_ns,
            synthetic_location(FRAME_SCHED_DELAY),
            &values(sched_wait_i64),
            labels,
        )?;
        self.counters.sched_delay_samples += 1;

        Ok(())
    }

    /// Emits one discrete sample for a wake event.
    ///
    /// The sample is keyed to the woken task (`task id`). The waker is stored in the `waker task
    /// id` label where `0` means woken from outside any task (timer wheel, I/O driver, non-task
    /// thread). The worker the wake was issued from is stored in the `waking worker id` label
    /// (`255` means off any worker thread).
    ///
    /// The backend alone decides the wake's lane (currently the issuing worker's lane for a known
    /// issuer).
    fn add_wake(
        &mut self,
        worker: WorkerId,
        timestamp_ns: u64,
        waker_task_id: TaskId,
        woken_task_id: TaskId,
    ) -> anyhow::Result<()> {
        let locations = synthetic_location(wake_leaf_frame(waker_task_id));

        self.add_sample(
            timestamp_ns,
            timestamp_ns,
            locations,
            &values(1),
            wake_labels(woken_task_id, waker_task_id, worker),
        )?;
        self.counters.wake_samples += 1;

        Ok(())
    }

    /// Adds one pprof sample with the given locations, values, and labels. Attaches the timeline
    /// timestamp derived from the monotonic clock (when a clock anchor is available).
    ///
    /// Extend the [`epoch_range`](Self::epoch_range), range of the profile to ensure it includes
    /// `[start, end]`, if required.
    fn add_sample<'a, 'b>(
        &mut self,
        start_ns: u64,
        end_ns: u64,
        locations: Vec<api::Location<'a>>,
        values: &Values,
        labels: impl IntoIterator<Item = api::Label<'b>>,
    ) -> anyhow::Result<()> {
        let epoch = self
            .clock
            .map(|clock| (clock.to_epoch_ns(start_ns), clock.to_epoch_ns(end_ns)));
        let timestamp = epoch.and_then(|(_, end)| NonZeroI64::new(end));

        let sample = api::Sample {
            locations,
            values,
            labels: labels.into_iter().collect(),
        };

        self.profile.try_add_sample(sample, timestamp)?;

        match (epoch, timestamp) {
            (Some((start, _)), Some(end)) => {
                let end = end.get();
                let (start, end) = (start.min(end), start.max(end));
                self.epoch_range = Some(
                    self.epoch_range
                        .map(|(min, max)| (min.min(start), max.max(end)))
                        .unwrap_or((start, end)),
                );
            }
            // No clock anchor, or an end timestamp of exactly epoch 0: the sample is untimestamped
            // (as before) and contributes nothing to the window.
            _ => self.counters.untimestamped_samples += 1,
        }
        self.counters.samples += 1;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::{SystemTime, UNIX_EPOCH};

    use dial9::__trace_format::{
        InternedString, TraceEvent, encoder::Encoder, types::InternedStackFrames,
    };
    use libdd_profiling_protobuf::prost_impls as pproto;

    const TEST_EPOCH_BASE: i64 = 1_700_000_000_000_000_000;

    fn anchored_profiler() -> Dial9Profiler {
        let mut profiler = Dial9Profiler::new().unwrap();
        profiler.clock = Some(ClockAnchor {
            monotonic_ns: 0,
            epoch_ns: TEST_EPOCH_BASE as u64,
        });
        profiler
    }

    /// The epoch timestamp [`anchored_profiler`]'s clock maps `monotonic_ns` to.
    fn anchored(monotonic_ns: i64) -> i64 {
        TEST_EPOCH_BASE + monotonic_ns
    }

    /// The current monotonic timestamp under [`anchored_profiler`]'s clock anchor.
    fn now_monotonic() -> u64 {
        (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64)
            .saturating_sub(TEST_EPOCH_BASE as u64)
    }

    fn system_time_ns(t: SystemTime) -> i64 {
        t.duration_since(UNIX_EPOCH).unwrap().as_nanos() as i64
    }

    /// Decodes a serialized (zstd-compressed pprof) profile into its protobuf form, so tests can
    /// assert on the exact samples emitted.
    fn decode_pprof(encoded: &EncodedProfile) -> pproto::Profile {
        use std::io::Read;

        let mut decoder =
            zstd::Decoder::new(std::io::Cursor::new(&encoded.buffer[..])).expect("zstd decoder");
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).expect("decompress");
        <pproto::Profile as pproto::Message>::decode(&out[..]).expect("decode pprof")
    }

    /// The string table entry for a string-table index.
    fn st(profile: &pproto::Profile, id: i64) -> &str {
        profile.string_table[id as usize].as_str()
    }

    /// The epoch timestamp a decoded sample's `end_timestamp_ns` label carries, if any.
    fn sample_end_timestamp_ns(profile: &pproto::Profile, sample: &pproto::Sample) -> Option<i64> {
        sample
            .labels
            .iter()
            .find(|l| st(profile, l.key) == "end_timestamp_ns")
            .map(|l| l.num)
    }

    fn sample_wall_time(sample: &pproto::Sample) -> i64 {
        sample.values.first().copied().unwrap_or(0)
    }

    fn sample_state<'a>(
        profile: &'a pproto::Profile,
        sample: &'a pproto::Sample,
    ) -> Option<&'a str> {
        sample
            .labels
            .iter()
            .find(|l| st(profile, l.key) == "state")
            .map(|l| st(profile, l.str))
    }

    /// The function names of a sample's stack, in order.
    fn sample_frame_names<'a>(
        profile: &'a pproto::Profile,
        sample: &'a pproto::Sample,
    ) -> Vec<&'a str> {
        sample
            .location_ids
            .iter()
            .map(|id| {
                let loc = profile
                    .locations
                    .iter()
                    .find(|l| l.id == *id)
                    .expect("location");
                let function_id = loc.lines.first().expect("line").function_id;
                st(
                    profile,
                    profile
                        .functions
                        .iter()
                        .find(|f| f.id == function_id)
                        .expect("function")
                        .name,
                )
            })
            .collect()
    }

    // -----------------------------------------------------------------------
    // Wire-format segment fixtures: real encoded dial9 segments built with the
    // same `TraceEvent` derive the producer uses.
    // -----------------------------------------------------------------------

    #[derive(TraceEvent)]
    struct ClockSyncEvent {
        #[traceevent(timestamp)]
        timestamp_ns: u64,
        realtime_ns: u64,
    }

    #[derive(TraceEvent)]
    struct PollStartEvent {
        #[traceevent(timestamp)]
        timestamp_ns: u64,
        worker_id: u64,
        local_queue: u8,
        task_id: u64,
        spawn_loc: InternedString,
    }

    #[derive(TraceEvent)]
    struct PollEndEvent {
        #[traceevent(timestamp)]
        timestamp_ns: u64,
        worker_id: u64,
    }

    #[derive(TraceEvent)]
    struct WorkerParkEvent {
        #[traceevent(timestamp)]
        timestamp_ns: u64,
        worker_id: u64,
        local_queue: u8,
        cpu_time_ns: u64,
        tid: u32,
    }

    #[derive(TraceEvent)]
    struct WorkerUnparkEvent {
        #[traceevent(timestamp)]
        timestamp_ns: u64,
        worker_id: u64,
        local_queue: u8,
        cpu_time_ns: u64,
        sched_wait_ns: Option<u64>,
        tid: u32,
    }

    #[derive(TraceEvent)]
    struct WakeEventEvent {
        #[traceevent(timestamp)]
        timestamp_ns: u64,
        waker_task_id: u64,
        woken_task_id: u64,
        target_worker: u8,
    }

    #[derive(TraceEvent)]
    struct TaskDumpEvent {
        #[traceevent(timestamp)]
        timestamp_ns: u64,
        task_id: u64,
        callchain: InternedStackFrames,
    }

    #[derive(Clone)]
    enum Event {
        PollStart {
            timestamp_ns: u64,
            worker_id: u64,
            task_id: u64,
            spawn_loc: &'static str,
        },
        PollEnd {
            timestamp_ns: u64,
            worker_id: u64,
        },
        Park {
            timestamp_ns: u64,
            worker_id: u64,
            tid: u32,
        },
        Unpark {
            timestamp_ns: u64,
            worker_id: u64,
            sched_wait_ns: Option<u64>,
            tid: u32,
        },
        Wake {
            timestamp_ns: u64,
            waker_task_id: u64,
            woken_task_id: u64,
            target_worker: u8,
        },
        Dump {
            timestamp_ns: u64,
            task_id: u64,
            callchain: Vec<u64>,
        },
    }

    fn poll_start_event(
        timestamp_ns: u64,
        worker_id: u64,
        task_id: u64,
        spawn_loc: &'static str,
    ) -> Event {
        Event::PollStart {
            timestamp_ns,
            worker_id,
            task_id,
            spawn_loc,
        }
    }

    fn poll_end_event(timestamp_ns: u64, worker_id: u64) -> Event {
        Event::PollEnd {
            timestamp_ns,
            worker_id,
        }
    }

    fn park_event(timestamp_ns: u64, worker_id: u64, tid: u32) -> Event {
        Event::Park {
            timestamp_ns,
            worker_id,
            tid,
        }
    }

    fn unpark_event_with_sched_wait(
        timestamp_ns: u64,
        worker_id: u64,
        tid: u32,
        sched_wait_ns: Option<u64>,
    ) -> Event {
        Event::Unpark {
            timestamp_ns,
            worker_id,
            sched_wait_ns,
            tid,
        }
    }

    fn wake_event(timestamp_ns: u64, waker_task_id: u64, woken_task_id: u64) -> Event {
        wake_event_from(timestamp_ns, waker_task_id, woken_task_id, 3)
    }

    /// Like [`wake_event`], but with an explicit issuing worker (`target_worker`).
    fn wake_event_from(
        timestamp_ns: u64,
        waker_task_id: u64,
        woken_task_id: u64,
        target_worker: u8,
    ) -> Event {
        Event::Wake {
            timestamp_ns,
            waker_task_id,
            woken_task_id,
            target_worker,
        }
    }

    fn dump_event(timestamp_ns: u64, task_id: u64, callchain: &[u64]) -> Event {
        Event::Dump {
            timestamp_ns,
            task_id,
            callchain: callchain.to_vec(),
        }
    }

    /// Inserts a held poll directly, standing in for a decoded `PollStart`+`PollEnd` pair.
    fn held_poll(
        profiler: &mut Dial9Profiler,
        worker: WorkerId,
        task_id: u64,
        start_ns: u64,
        end_ns: u64,
        stack: Option<Vec<u64>>,
    ) {
        profiler.poll_buffer.insert(
            worker,
            FinalizedPoll {
                poll: PendingPoll {
                    start_ns,
                    task_id: TaskId::from(task_id),
                    spawn_loc: None,
                    stack,
                },
                end_ns,
            },
        );
    }

    fn encode_segment(events: &[Event]) -> Vec<u8> {
        let mut enc = Encoder::new();
        for event in events {
            match event {
                Event::PollStart {
                    timestamp_ns,
                    worker_id,
                    task_id,
                    spawn_loc,
                } => {
                    let spawn_loc = enc.intern_string_infallible(spawn_loc);
                    enc.write(&PollStartEvent {
                        timestamp_ns: *timestamp_ns,
                        worker_id: *worker_id,
                        local_queue: 0,
                        task_id: *task_id,
                        spawn_loc,
                    })
                    .unwrap();
                }
                Event::PollEnd {
                    timestamp_ns,
                    worker_id,
                } => enc
                    .write(&PollEndEvent {
                        timestamp_ns: *timestamp_ns,
                        worker_id: *worker_id,
                    })
                    .unwrap(),
                Event::Park {
                    timestamp_ns,
                    worker_id,
                    tid,
                } => enc
                    .write(&WorkerParkEvent {
                        timestamp_ns: *timestamp_ns,
                        worker_id: *worker_id,
                        local_queue: 0,
                        cpu_time_ns: 0,
                        tid: *tid,
                    })
                    .unwrap(),
                Event::Unpark {
                    timestamp_ns,
                    worker_id,
                    sched_wait_ns,
                    tid,
                } => enc
                    .write(&WorkerUnparkEvent {
                        timestamp_ns: *timestamp_ns,
                        worker_id: *worker_id,
                        local_queue: 0,
                        cpu_time_ns: 0,
                        sched_wait_ns: *sched_wait_ns,
                        tid: *tid,
                    })
                    .unwrap(),
                Event::Wake {
                    timestamp_ns,
                    waker_task_id,
                    woken_task_id,
                    target_worker,
                } => enc
                    .write(&WakeEventEvent {
                        timestamp_ns: *timestamp_ns,
                        waker_task_id: *waker_task_id,
                        woken_task_id: *woken_task_id,
                        target_worker: *target_worker,
                    })
                    .unwrap(),
                Event::Dump {
                    timestamp_ns,
                    task_id,
                    callchain,
                } => {
                    let callchain = enc.intern_stack_frames(callchain).unwrap();
                    enc.write(&TaskDumpEvent {
                        timestamp_ns: *timestamp_ns,
                        task_id: *task_id,
                        callchain,
                    })
                    .unwrap();
                }
            }
        }
        enc.finish()
    }

    fn add_events(profiler: &mut Dial9Profiler, events: &[Event]) {
        profiler
            .process_segment(&encode_segment(events))
            .expect("test segment decodes");
    }

    fn add_event(profiler: &mut Dial9Profiler, event: Event) {
        add_events(profiler, std::slice::from_ref(&event));
    }

    /// Encodes a segment shaped like a real one: clock anchor, a poll, then a long tail of
    /// park/unpark pairs (so a truncation lands mid-event, after the early events decoded fine).
    fn encoded_segment() -> Vec<u8> {
        let mut enc = Encoder::new();
        let spawn_loc = enc.intern_string_infallible("src/main.rs:10");
        enc.write(&ClockSyncEvent {
            timestamp_ns: 0,
            realtime_ns: TEST_EPOCH_BASE as u64,
        })
        .unwrap();
        enc.write(&PollStartEvent {
            timestamp_ns: 100,
            worker_id: 1,
            local_queue: 0,
            task_id: 7,
            spawn_loc,
        })
        .unwrap();
        for i in 0..2_000u64 {
            enc.write(&WorkerParkEvent {
                timestamp_ns: 1_000 + 2 * i,
                worker_id: 1,
                local_queue: 0,
                cpu_time_ns: 0,
                tid: 42,
            })
            .unwrap();
            enc.write(&WorkerUnparkEvent {
                timestamp_ns: 1_100 + 2 * i,
                worker_id: 1,
                local_queue: 0,
                cpu_time_ns: 0,
                sched_wait_ns: None,
                tid: 42,
            })
            .unwrap();
        }
        enc.finish()
    }

    #[test]
    fn clock_anchor_converts_monotonic_to_epoch() {
        let anchor = ClockAnchor {
            monotonic_ns: 1_000,
            epoch_ns: TEST_EPOCH_BASE as u64,
        };
        // A timestamp 500ns after the anchor maps 500ns past its epoch value.
        assert_eq!(anchor.to_epoch_ns(1_500), TEST_EPOCH_BASE + 500);
        // And one before the anchor maps earlier.
        assert_eq!(anchor.to_epoch_ns(800), TEST_EPOCH_BASE - 200);
        // Absurd inputs saturate rather than wrap around to a negative epoch.
        let far = ClockAnchor {
            monotonic_ns: 0,
            epoch_ns: u64::MAX,
        };
        assert_eq!(far.to_epoch_ns(1_000), i64::MAX);
    }

    #[test]
    fn poll_pair_produces_one_wall_interval() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);

        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 100,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );
        profiler.finish_poll(worker, 250).unwrap();

        assert!(profiler.pending_polls.is_empty());
        #[cfg(not(feature = "stack-traces"))]
        assert_eq!(
            *profiler.counters(),
            Counters {
                samples: 1,
                poll_samples: 1,
                ..Default::default()
            }
        );
        #[cfg(feature = "stack-traces")]
        assert!(profiler.poll_buffer.contains_key(&worker));

        let encoded = profiler.finish().unwrap();
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 1);
        let sample = &profile.samples[0];
        assert_eq!(sample_wall_time(sample), 150);
        assert_eq!(sample_state(&profile, sample), Some("polling"));
        assert_eq!(sample_frame_names(&profile, sample), vec!["polling"]);
        assert_eq!(
            sample_end_timestamp_ns(&profile, sample),
            Some(anchored(250))
        );
    }

    #[test]
    fn a_single_interval_serializes_as_a_window_covering_it() {
        // The window tracks interval starts as well as ends: a single poll from 100 to 250 must
        // serialize as [100, 250] with a nonzero duration, not as the empty [250, 250] that
        // tracking ends alone would produce (which excludes the entire recorded interval).
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 100,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );
        profiler.finish_poll(worker, 250).unwrap();

        let encoded = profiler.serialize().unwrap();
        assert_eq!(system_time_ns(encoded.start), anchored(100));
        assert_eq!(system_time_ns(encoded.end), anchored(250));
    }

    #[test]
    fn poll_end_without_start_is_ignored() {
        let mut profiler = anchored_profiler();
        profiler.finish_poll(WorkerId::from(3u64), 500).unwrap();
        assert!(profiler.pending_polls.is_empty());
        assert_eq!(profiler.counters().samples, 0);
    }

    #[test]
    fn zero_or_negative_duration_poll_is_dropped() {
        for end_ns in [100, 50] {
            let mut profiler = anchored_profiler();
            let worker = WorkerId::from(1u64);
            profiler.pending_polls.insert(
                worker,
                PendingPoll {
                    start_ns: 100,
                    task_id: TaskId::from(7),
                    spawn_loc: None,
                    stack: None,
                },
            );
            profiler.finish_poll(worker, end_ns).unwrap();
            assert!(profiler.pending_polls.is_empty());
            assert!(profiler.poll_buffer.is_empty());
            assert_eq!(*profiler.counters(), Counters::default());
        }
    }

    #[test]
    fn unknown_worker_polls_are_dropped() {
        let mut enc = Encoder::new();
        let spawn_loc = enc.intern_string_infallible("src/main.rs:10");
        enc.write(&ClockSyncEvent {
            timestamp_ns: 0,
            realtime_ns: TEST_EPOCH_BASE as u64,
        })
        .unwrap();
        enc.write(&PollStartEvent {
            timestamp_ns: 100,
            worker_id: u64::from(WorkerId::UNKNOWN),
            local_queue: 0,
            task_id: 7,
            spawn_loc,
        })
        .unwrap();
        enc.write(&PollEndEvent {
            timestamp_ns: 200,
            worker_id: u64::from(WorkerId::UNKNOWN),
        })
        .unwrap();

        let bytes = enc.finish();
        let mut profiler = Dial9Profiler::new().unwrap();
        profiler.process_segment(&bytes).unwrap();
        assert!(profiler.pending_polls.is_empty());
        assert_eq!(*profiler.counters(), Counters::default());
        assert!(profiler.is_empty());
    }

    #[test]
    fn park_pair_produces_one_parked_wall_interval() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(2u64);

        profiler.pending_parks.insert(worker, 1_000);
        profiler.finish_park(worker, 4_000, None).unwrap();

        assert!(profiler.pending_parks.is_empty());
        assert_eq!(
            *profiler.counters(),
            Counters {
                samples: 1,
                park_samples: 1,
                ..Default::default()
            }
        );

        let encoded = profiler.serialize().unwrap();
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 1);
        let sample = &profile.samples[0];
        assert_eq!(sample_wall_time(sample), 3_000);
        assert_eq!(sample_state(&profile, sample), Some("parked"));
        assert_eq!(sample_frame_names(&profile, sample), vec!["parked"]);
    }

    #[test]
    fn unpark_without_park_is_ignored() {
        let mut profiler = anchored_profiler();
        profiler
            .finish_park(WorkerId::from(2u64), 4_000, Some(500))
            .unwrap();
        assert!(profiler.pending_parks.is_empty());
        assert_eq!(profiler.counters().samples, 0);
    }

    #[test]
    fn a_measured_sched_wait_is_carved_off_the_tail_of_the_park() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(2u64);

        profiler.pending_parks.insert(worker, 1_000);
        profiler.finish_park(worker, 4_000, Some(500)).unwrap();

        // Two intervals tiling [1000, 4000]: the park ends 500ns early at 3500 (duration 2500),
        // and the kernel scheduling delay runs [3500, 4000]. They partition the span rather than
        // overlapping, so the lane never stacks two bars over the same instant. The window spans
        // the whole tiling, from the park's start at 1000 to the delay's end at 4000.
        assert_eq!(
            profiler.epoch_range,
            Some((anchored(1_000), anchored(4_000)))
        );
        assert!(profiler.pending_parks.is_empty());
        assert_eq!(
            *profiler.counters(),
            Counters {
                samples: 2,
                park_samples: 1,
                sched_delay_samples: 1,
                ..Default::default()
            }
        );
    }

    #[test]
    fn an_unmeasured_or_zero_sched_wait_leaves_the_park_whole() {
        // `None` is "schedstat was not sampled on this park" (dial9 reads it 1-in-N); `Some(0)` is
        // "sampled, and the kernel had a CPU ready". Neither may shorten the park, and neither is
        // worth a zero-duration sample of its own.
        for sched_wait in [None, Some(0)] {
            let mut profiler = anchored_profiler();
            let worker = WorkerId::from(2u64);
            profiler.pending_parks.insert(worker, 1_000);
            profiler.finish_park(worker, 4_000, sched_wait).unwrap();

            assert_eq!(
                profiler.epoch_range,
                Some((anchored(1_000), anchored(4_000))),
                "one sample, the park, covering [1000, 4000] ({sched_wait:?})"
            );
            assert_eq!(
                *profiler.counters(),
                Counters {
                    samples: 1,
                    park_samples: 1,
                    ..Default::default()
                }
            );
        }
    }

    #[test]
    fn a_sched_wait_longer_than_its_park_is_clamped_to_it() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(2u64);

        // The two schedstat reads bracket the park, so a wait exceeding the span cannot be
        // attributed to it; clamping keeps the park's end from being pushed before its start.
        profiler.pending_parks.insert(worker, 1_000);
        profiler.finish_park(worker, 1_200, Some(5_000)).unwrap();

        // The delay swallows the whole span, leaving a zero-length park that is dropped rather
        // than emitted as a sample the backend would skip anyway. The surviving delay interval is
        // [1000, 1200], so the window covers it from start to end.
        assert_eq!(
            profiler.epoch_range,
            Some((anchored(1_000), anchored(1_200)))
        );
        assert_eq!(
            *profiler.counters(),
            Counters {
                samples: 1,
                sched_delay_samples: 1,
                ..Default::default()
            }
        );
    }

    #[test]
    fn the_unpark_event_carries_its_sched_wait_through() {
        let mut profiler = anchored_profiler();

        add_event(&mut profiler, park_event(1_000, 2, 42));
        add_event(
            &mut profiler,
            unpark_event_with_sched_wait(4_000, 2, 42, Some(500)),
        );

        assert_eq!(
            profiler.epoch_range,
            Some((anchored(1_000), anchored(4_000)))
        );
    }

    #[test]
    fn a_poll_spanning_an_upload_boundary_reconstructs_across_serializes() {
        // Serialize is non-consuming: a poll open at the seal survives into the next upload, and
        // its PollEnd in the next segment emits it with its full duration spanning the boundary.
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);

        add_event(&mut profiler, poll_start_event(100, 1, 7, "src/main.rs:10"));
        profiler.serialize().unwrap();
        assert!(
            profiler.pending_polls.contains_key(&worker),
            "open poll survives the seal"
        );
        assert_eq!(profiler.counters().samples, 0);

        add_event(&mut profiler, poll_end_event(250, 1));
        let encoded = profiler.serialize().unwrap();
        assert_eq!(
            system_time_ns(encoded.start),
            anchored(100),
            "window starts at the interval's start"
        );
        assert_eq!(system_time_ns(encoded.end), anchored(250));
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 1);
        assert_eq!(sample_wall_time(&profile.samples[0]), 150);
        assert_eq!(
            sample_frame_names(&profile, &profile.samples[0]),
            vec!["src/main.rs:10"]
        );
    }

    #[test]
    fn second_poll_start_without_poll_end_overwrites_pending_poll() {
        let mut profiler = anchored_profiler();

        add_events(
            &mut profiler,
            &[
                poll_start_event(100, 1, 7, "src/first.rs:1"),
                poll_start_event(200, 1, 8, "src/second.rs:2"),
                poll_end_event(350, 1),
            ],
        );

        let encoded = profiler.serialize().unwrap();
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 1);
        let sample = &profile.samples[0];
        assert_eq!(sample_wall_time(sample), 150);
        assert_eq!(
            sample_frame_names(&profile, sample),
            vec!["src/second.rs:2"]
        );
        assert!(
            sample
                .labels
                .iter()
                .any(|l| st(&profile, l.key) == "task id" && l.num == 8)
        );
    }

    #[test]
    fn a_park_spanning_an_upload_boundary_reconstructs_across_serializes() {
        // Same as the poll case for parks: the pending park survives the seal, and its sample is
        // emitted (with the full interval duration) by the Unpark in the next upload window.
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);

        profiler.pending_parks.insert(worker, 1_000);
        profiler.serialize().unwrap();
        assert!(
            profiler.pending_parks.contains_key(&worker),
            "open park survives the seal"
        );

        profiler.finish_park(worker, 4_000, None).unwrap();
        let encoded = profiler.serialize().unwrap();
        assert_eq!(
            system_time_ns(encoded.start),
            anchored(1_000),
            "window starts at the interval's start"
        );
        assert_eq!(system_time_ns(encoded.end), anchored(4_000));
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 1);
        assert_eq!(sample_wall_time(&profile.samples[0]), 3_000);
    }

    #[test]
    fn profile_window_spans_the_represented_activity() {
        // The profile's [start, end] must cover the activity the samples represent — interval
        // starts through interval ends — and must come from the samples' epoch timestamps rather
        // than the wall-clock time of serialization, otherwise the backend clips the timeline and
        // renders nothing. With the anchor below, monotonic ns map directly to epoch ns.
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        profiler.pending_parks.insert(worker, 100);
        profiler.finish_park(worker, 1_000, None).unwrap();
        profiler.pending_parks.insert(worker, 2_000);
        profiler.finish_park(worker, 2_500, None).unwrap();

        assert_eq!(profiler.window_span_secs(), Some(2_400.0 / 1e9));

        let encoded = profiler.serialize().unwrap();
        assert_eq!(
            system_time_ns(encoded.start),
            anchored(100),
            "start = earliest interval start"
        );
        assert_eq!(
            system_time_ns(encoded.end),
            anchored(2_500),
            "end = latest interval end"
        );
    }

    #[test]
    fn sample_without_clock_anchor_is_untimestamped() {
        // No clock anchor set: the sample is still added, just without a timeline timestamp — and
        // the drop is counted so callers can detect it instead of samples vanishing unnoticed.
        let mut profiler = Dial9Profiler::new().unwrap();
        assert_eq!(profiler.counters().untimestamped_samples, 0);
        let worker = WorkerId::from(1u64);
        profiler.pending_parks.insert(worker, 10);
        profiler.finish_park(worker, 20, None).unwrap();
        assert_eq!(profiler.counters().untimestamped_samples, 1);
        profiler.pending_parks.insert(worker, 30);
        profiler.finish_park(worker, 40, None).unwrap();
        assert_eq!(profiler.counters().untimestamped_samples, 2);
        assert!(!profiler.serialize().unwrap().buffer.is_empty());
    }

    #[test]
    fn timestamped_samples_do_not_count_as_untimestamped() {
        let mut profiler = anchored_profiler();
        profiler.pending_parks.insert(WorkerId::from(1u64), 10);
        profiler
            .finish_park(WorkerId::from(1u64), 20, None)
            .unwrap();
        assert_eq!(profiler.counters().untimestamped_samples, 0);
    }

    #[test]
    fn a_wake_emits_one_discrete_point_sample_keyed_to_the_woken_task() {
        let mut profiler = anchored_profiler();

        add_event(&mut profiler, wake_event(1_000, 5, 7));
        assert!(profiler.pending_polls.is_empty() && profiler.pending_parks.is_empty());
        assert_eq!(
            *profiler.counters(),
            Counters {
                samples: 1,
                wake_samples: 1,
                ..Default::default()
            }
        );

        let encoded = profiler.serialize().unwrap();
        assert!(!encoded.buffer.is_empty());
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 1, "one sample per wake");
        let sample = &profile.samples[0];
        assert_eq!(sample_wall_time(sample), 1);
        assert_eq!(sample_frame_names(&profile, sample), vec!["wake"]);
        assert_eq!(
            sample_end_timestamp_ns(&profile, sample),
            Some(anchored(1_000)),
            "stamped at the event's own timestamp"
        );
    }

    #[test]
    fn a_wake_without_a_clock_anchor_is_counted_untimestamped() {
        let mut profiler = Dial9Profiler::new().unwrap();
        add_event(&mut profiler, wake_event(1_000, 0, 7));
        assert_eq!(profiler.counters().untimestamped_samples, 1);
        assert_eq!(profiler.counters().samples, 1);
    }

    #[test]
    fn wakes_do_not_disturb_open_intervals_and_serialize_resets_their_count() {
        // A wake decoded between a park and its unpark must not consume or flush either side of
        // the interval, and the per-upload counters must reset like any other sample's.
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(2u64);

        add_event(&mut profiler, park_event(1_000, 2, 42));
        add_event(&mut profiler, wake_event(1_050, 5, 7));
        assert!(
            profiler.pending_parks.contains_key(&worker),
            "park still open"
        );

        add_event(
            &mut profiler,
            unpark_event_with_sched_wait(2_000, 2, 42, None),
        );
        // The wake sits inside the park interval, whose start at 1000 widens the window's lower
        // bound beyond the wake's own end timestamp.
        assert_eq!(
            profiler.epoch_range,
            Some((anchored(1_000), anchored(2_000)))
        );
        assert_eq!(profiler.counters().samples, 2);

        let encoded = profiler.serialize().unwrap();
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 2);
        assert!(
            profile
                .samples
                .iter()
                .any(|s| sample_end_timestamp_ns(&profile, s) == Some(anchored(1_050))),
            "the wake sample sits inside the park's range"
        );
        assert_eq!(*profiler.counters(), Counters::default());
    }

    #[test]
    fn wakes_carry_no_thread_name_and_leave_the_lane_to_the_backend() {
        let mut profiler = anchored_profiler();
        add_event(&mut profiler, wake_event_from(1_000, 5, 7, 3));
        add_event(&mut profiler, wake_event_from(1_050, 9, 7, 255));
        let encoded = profiler.serialize().unwrap();
        let profile = decode_pprof(&encoded);

        assert_eq!(profile.samples.len(), 2);
        for sample in &profile.samples {
            assert!(
                sample
                    .labels
                    .iter()
                    .all(|l| st(&profile, l.key) != "thread name"),
                "wakes carry no thread name; the backend decides the lane"
            );
        }
    }

    #[test]
    fn per_upload_state_resets_between_serializes() {
        // Upload B must contain none of upload A's samples (fresh accumulator), and the per-upload
        // diagnostic counters must reset between serializes.
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);

        profiler.pending_parks.insert(worker, 100);
        profiler.finish_park(worker, 150, None).unwrap();
        let a = profiler.serialize().unwrap();
        assert_eq!(system_time_ns(a.start), anchored(100));

        profiler.pending_parks.insert(worker, 200);
        profiler.finish_park(worker, 250, None).unwrap();
        let b = profiler.serialize().unwrap();
        assert_eq!(
            system_time_ns(b.start),
            anchored(200),
            "upload B starts at its own first interval's start"
        );
        assert_eq!(
            system_time_ns(b.end),
            anchored(250),
            "upload B contains none of upload A's samples"
        );
        assert_eq!(*profiler.counters(), Counters::default());
    }

    #[test]
    fn untimestamped_sample_count_resets_per_upload() {
        let mut profiler = Dial9Profiler::new().unwrap(); // no clock anchor → untimestamped
        profiler.pending_parks.insert(WorkerId::from(1u64), 10);
        profiler
            .finish_park(WorkerId::from(1u64), 20, None)
            .unwrap();
        assert_eq!(profiler.counters().untimestamped_samples, 1);
        profiler.serialize().unwrap();
        assert_eq!(profiler.counters().untimestamped_samples, 0);
    }

    #[test]
    fn is_empty_reflects_the_upload_window() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        assert!(profiler.is_empty());

        profiler.pending_parks.insert(worker, 100);
        profiler.finish_park(worker, 150, None).unwrap();
        assert!(!profiler.is_empty());
        profiler.serialize().unwrap();
        assert!(profiler.is_empty(), "accumulator reset by serialize");
        profiler.finish().unwrap();
    }

    #[test]
    fn untimestamped_samples_make_the_window_non_empty() {
        // No clock anchor: the sample carries no timestamp and leaves `epoch_range` unset, but it
        // is still pending data — `is_empty` must not report the window empty, or the uploader
        // skips the final flush and loses it.
        let mut profiler = Dial9Profiler::new().unwrap();
        profiler.pending_parks.insert(WorkerId::from(1u64), 100);
        profiler
            .finish_park(WorkerId::from(1u64), 150, None)
            .unwrap();
        assert!(profiler.epoch_range.is_none());
        assert!(!profiler.is_empty());
        profiler.serialize().unwrap();
        assert!(profiler.is_empty(), "accumulator reset by serialize");
    }

    #[test]
    fn a_failed_segment_invalidates_pending_interval_pairs() {
        // Decoding stops mid-segment, so the rest of its event stream is lost.
        let mut profiler = anchored_profiler();

        let bytes = encode_segment(&[
            park_event(500, 1, 42),
            unpark_event_with_sched_wait(600, 1, 42, None),
            poll_start_event(1_000, 1, 7, "src/main.rs:10"),
            park_event(2_000, 1, 42),
            poll_end_event(3_000, 1),
        ]);
        let truncated = &bytes[..bytes.len() - 4];
        assert!(
            profiler.process_segment(truncated).is_err(),
            "cut mid-event"
        );

        // The park/unpark pair decoded before the failure survived, but both pending pairs — the
        // park at 2000 and the poll at 1000 — are invalidated.
        assert_eq!(profiler.counters().samples, 1);
        assert!(profiler.pending_polls.is_empty());
        assert!(profiler.pending_parks.is_empty());

        // A later segment's events must not pair with the invalidated pairs: the unpark would
        // otherwise close the abandoned park, and the poll end the abandoned poll.
        add_events(
            &mut profiler,
            &[
                poll_end_event(4_000, 1),
                unpark_event_with_sched_wait(4_000, 1, 42, None),
            ],
        );
        assert_eq!(
            profiler.counters().samples,
            1,
            "no fabricated samples from stale pairs"
        );
        assert_eq!(
            profiler.epoch_range,
            Some((anchored(500), anchored(600))),
            "the completed sample is untouched"
        );
    }

    #[test]
    fn a_decode_failure_keeps_completed_samples_and_invalidates_pending_pairs() {
        // A segment that fails to decode partway must not discard what was decoded before the
        // failure (per-upload policy: the partial accumulator is still serialized and uploaded),
        // and the profiler must stay usable for the next segment. Pending poll/park pairs, on the
        // other hand, are invalidated.
        let bytes = encoded_segment();
        let truncated = &bytes[..bytes.len() - 4];

        let mut profiler = anchored_profiler();
        let result = profiler.process_segment(truncated);
        assert!(result.is_err(), "truncation mid-event must fail to decode");

        let worker = WorkerId::from(1u64);
        assert!(
            profiler.counters().samples > 0,
            "samples decoded before the failure survived"
        );
        assert!(
            profiler.pending_parks.is_empty(),
            "the park pending at the failure is invalidated"
        );

        // The partial accumulator is still serializable, and the profiler continues with the next
        // segment.
        assert!(!profiler.serialize().unwrap().buffer.is_empty());
        profiler.pending_parks.insert(worker, 5_000);
        profiler.finish_park(worker, 5_100, None).unwrap();
        assert!(!profiler.serialize().unwrap().buffer.is_empty());
    }

    #[test]
    fn poll_root_frame_uses_spawn_loc_and_falls_back_to_polling_when_empty() {
        let mut enc = Encoder::new();
        let spawn_loc = enc.intern_string_infallible("src/api/handler.rs:42");
        let empty_loc = enc.intern_string_infallible("");
        enc.write(&ClockSyncEvent {
            timestamp_ns: 0,
            realtime_ns: TEST_EPOCH_BASE as u64,
        })
        .unwrap();
        // Poll 1: has a spawn_loc.
        enc.write(&PollStartEvent {
            timestamp_ns: 100,
            worker_id: 1,
            local_queue: 0,
            task_id: 7,
            spawn_loc,
        })
        .unwrap();
        enc.write(&PollEndEvent {
            timestamp_ns: 200,
            worker_id: 1,
        })
        .unwrap();
        // Poll 2: same spawn_loc on a different task (reuses the interned Rc<str>).
        enc.write(&PollStartEvent {
            timestamp_ns: 300,
            worker_id: 1,
            local_queue: 0,
            task_id: 8,
            spawn_loc,
        })
        .unwrap();
        enc.write(&PollEndEvent {
            timestamp_ns: 400,
            worker_id: 1,
        })
        .unwrap();
        // Poll 3: empty spawn_loc → falls back to "polling".
        enc.write(&PollStartEvent {
            timestamp_ns: 500,
            worker_id: 1,
            local_queue: 0,
            task_id: 9,
            spawn_loc: empty_loc,
        })
        .unwrap();
        enc.write(&PollEndEvent {
            timestamp_ns: 600,
            worker_id: 1,
        })
        .unwrap();

        let bytes = enc.finish();
        let mut profiler = Dial9Profiler::new().unwrap();
        profiler.process_segment(&bytes).unwrap();
        assert_eq!(
            profiler.spawn_locs.len(),
            1,
            "identical spawn_loc strings are interned once across polls"
        );

        let encoded = profiler.finish().unwrap();
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 3);

        let by_task = |tid: i64| {
            profile
                .samples
                .iter()
                .find(|s| {
                    s.labels
                        .iter()
                        .any(|l| st(&profile, l.key) == "task id" && l.num == tid)
                })
                .unwrap_or_else(|| panic!("no sample for task {tid}"))
        };

        assert_eq!(
            sample_frame_names(&profile, by_task(7)),
            vec!["src/api/handler.rs:42"]
        );
        assert_eq!(
            sample_frame_names(&profile, by_task(8)),
            vec!["src/api/handler.rs:42"]
        );
        assert_eq!(sample_frame_names(&profile, by_task(9)), vec!["polling"]);
    }

    #[test]
    fn task_dump_inside_a_poll_attaches_its_stack_to_the_poll_sample() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 100,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );

        // A `TaskDump` for the polled task, decoded between its `PollStart` and `PollEnd`: its
        // callchain (leaf-first) must be attached to the pending poll.
        add_event(&mut profiler, dump_event(150, 7, &[0xabc, 0xdef]));
        let poll = profiler.pending_polls.get(&worker).unwrap();
        let stack = poll.stack.as_ref().expect("dump stack attached to poll");
        assert_eq!(stack, &[0xabc, 0xdef]);

        // The poll sample's locations are only the real dump frames (no synthetic root appended).
        let chain = symbolized_chain(None, stack);
        let locations = chain.locations();
        assert_eq!(locations.len(), 2);
        assert_eq!(locations[0].address, 0xabc);
        assert_eq!(locations[1].address, 0xdef);
        assert_eq!(profiler.counters().dropped_task_dumps, 0);

        profiler.finish_poll(worker, 250).unwrap();
        assert!(profiler.pending_polls.is_empty());
        let encoded = profiler.finish().unwrap();
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 1);
        assert_eq!(profile.samples[0].location_ids.len(), 2);
    }

    #[test]
    fn empty_task_dump_callchain_falls_back_to_synthetic_frame() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        let spawn_loc = profiler.intern_spawn_loc("src/main.rs:42");
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 100,
                task_id: TaskId::from(7),
                spawn_loc: Some(spawn_loc),
                stack: None,
            },
        );

        add_event(&mut profiler, dump_event(150, 7, &[]));
        profiler.finish_poll(worker, 250).unwrap();
        let encoded = profiler.finish().unwrap();
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 1);
        assert_eq!(
            sample_frame_names(&profile, &profile.samples[0]),
            vec!["src/main.rs:42"]
        );
    }

    #[test]
    fn task_dump_without_a_matching_pending_poll_is_ignored() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 100,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );

        // A dump for a *different* task must not attach to task 7's poll — and, since a dump is
        // only ever used to populate a poll's stack, it must not emit any sample of its own.
        add_event(&mut profiler, dump_event(150, 9, &[0xabc]));
        assert!(profiler.pending_polls.get(&worker).unwrap().stack.is_none());
        assert_eq!(profiler.counters().samples, 0);
        assert_eq!(profiler.counters().dropped_task_dumps, 1);
    }

    #[test]
    fn only_the_first_dump_inside_a_poll_is_attached() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 100,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );

        // Several chains for one yield (e.g. a `tokio::join!`) arrive as several `TaskDump`
        // events inside the same poll: the first is attached, the rest are dropped.
        add_event(&mut profiler, dump_event(150, 7, &[0xabc]));
        add_event(&mut profiler, dump_event(160, 7, &[0xdef]));
        let poll = profiler.pending_polls.get(&worker).unwrap();
        let stack = poll.stack.as_ref().expect("first dump attached");
        assert_eq!(stack, &[0xabc]);
        assert_eq!(profiler.counters().dropped_task_dumps, 1);
    }

    #[test]
    fn spurious_wake_dump_attaches_to_the_held_capture_poll() {
        // A giant poll G of task 7 yields at its sleep -> capture stamped with G's start; the
        // immediately following spurious-wake poll T (same task) emits the dump. The dump must
        // land on G — the poll that captured the frames — not on T.
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        held_poll(&mut profiler, worker, 7, 1_000, 51_000, None);

        // The spurious-wake poll opens and the dump (ts = G.start + 2 ns, the capture stamp)
        // arrives inside it.
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 51_002,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );
        add_event(&mut profiler, dump_event(1_002, 7, &[0xabc, 0xdef]));

        let held = profiler.poll_buffer.get(&worker).unwrap();
        let stack = held
            .poll
            .stack
            .as_ref()
            .expect("dump attached to the held capture poll");
        assert_eq!(stack[0], 0xabc);
        assert!(profiler.pending_polls.get(&worker).unwrap().stack.is_none());
        assert_eq!(profiler.counters().dropped_task_dumps, 0);

        // T's own PollEnd flushes G (with the real frames); T itself — stackless — is held for
        // one more poll event with stack traces on, flushed immediately with them off.
        profiler.finish_poll(worker, 51_005).unwrap();
        #[cfg(feature = "stack-traces")]
        {
            let held = profiler.poll_buffer.get(&worker).unwrap();
            assert_eq!(held.poll.start_ns, 51_002);
            assert!(
                held.poll.stack.is_none(),
                "the spurious poll stays stackless"
            );
        }
        #[cfg(not(feature = "stack-traces"))]
        assert!(
            profiler.poll_buffer.is_empty(),
            "nothing is held without stack traces"
        );

        let encoded = profiler.finish().unwrap();
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 2);
        let g = profile
            .samples
            .iter()
            .find(|s| sample_end_timestamp_ns(&profile, s) == Some(anchored(51_000)))
            .expect("capture poll G sample");
        let t = profile
            .samples
            .iter()
            .find(|s| sample_end_timestamp_ns(&profile, s) == Some(anchored(51_005)))
            .expect("spurious-wake poll T sample");
        assert_eq!(g.location_ids.len(), 2, "G carries the 2-frame dump stack");
        assert_eq!(
            sample_frame_names(&profile, t),
            vec!["polling"],
            "T falls back to the synthetic frame"
        );
    }

    #[test]
    fn real_resume_dump_falls_back_to_the_open_poll() {
        // Capture poll G ends -> held; spurious poll T opens and ends -> G is flushed, T held; the
        // next real resume poll P2 opens, and the dump (ts = G.start) arrives inside it.
        // Containment against held T fails (ts < T.start), so the fallback attaches to the open
        // P2 — the real resume at the captured suspension point.
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 100,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );
        profiler.finish_poll(worker, 150).unwrap();
        held_poll(&mut profiler, worker, 7, 200, 250, None);
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 300,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );

        add_event(&mut profiler, dump_event(100, 7, &[0xabc]));

        let open = profiler.pending_polls.get(&worker).unwrap();
        let stack = open
            .stack
            .as_ref()
            .expect("dump fell back to the open poll");
        assert_eq!(stack[0], 0xabc);
    }

    #[test]
    fn second_chain_of_a_capture_is_never_rematched_against_the_open_poll() {
        // Two dumps with the same capture timestamp: the first fills the held poll, the second is
        // a later chain of the same multi-chain capture — it must not fall through to the open
        // poll of the same task, which describes a different suspension.
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        held_poll(&mut profiler, worker, 7, 100, 150, None);
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 200,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );

        add_event(&mut profiler, dump_event(120, 7, &[0xabc]));
        add_event(&mut profiler, dump_event(120, 7, &[0xdef]));

        let held = profiler.poll_buffer.get(&worker).unwrap();
        assert_eq!(held.poll.stack.as_ref().unwrap()[0], 0xabc);
        assert!(profiler.pending_polls.get(&worker).unwrap().stack.is_none());
        assert_eq!(profiler.counters().dropped_task_dumps, 1);
    }

    #[test]
    fn dump_attaches_to_a_held_poll_on_another_worker() {
        // The emission poll migrated to worker B, but the capture poll is still held on worker A:
        // the held scan covers all workers, so the dump lands on A's held poll, not B's open one.
        let mut profiler = anchored_profiler();
        let worker_a = WorkerId::from(1u64);
        let worker_b = WorkerId::from(2u64);
        held_poll(&mut profiler, worker_a, 7, 100, 150, None);
        profiler.pending_polls.insert(
            worker_b,
            PendingPoll {
                start_ns: 200,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );

        add_event(&mut profiler, dump_event(110, 7, &[0xabc]));

        let held = profiler.poll_buffer.get(&worker_a).unwrap();
        assert_eq!(held.poll.stack.as_ref().unwrap()[0], 0xabc);
        assert!(
            profiler
                .pending_polls
                .get(&worker_b)
                .unwrap()
                .stack
                .is_none()
        );
        assert_eq!(profiler.counters().dropped_task_dumps, 0);
    }

    #[test]
    fn serialize_flushes_stacked_holds_but_parks_do_not_flush_any() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        // Use young timestamps (within the grace window) so serialize can only flush the hold
        // because it already carries a stack, not because it is stale.
        let t0 = now_monotonic();
        let t = |off: u64| t0.saturating_add(off);

        held_poll(&mut profiler, worker, 7, t(100), t(250), Some(vec![0xabc]));
        assert_eq!(profiler.counters().samples, 0, "nothing emitted yet");

        profiler.pending_parks.insert(worker, t(300));
        profiler.finish_park(worker, t(400), None).unwrap();
        // The park emits its own sample, but the hold survived.
        assert!(profiler.poll_buffer.contains_key(&worker));

        let encoded = profiler.serialize().unwrap();
        // The stacked hold was flushed by serialize, timestamped at its own interval end; the
        // park sample extends the window to its own end.
        assert!(!encoded.buffer.is_empty());
        assert_eq!(system_time_ns(encoded.start), anchored(t(250) as i64));
        assert_eq!(system_time_ns(encoded.end), anchored(t(400) as i64));
        assert!(!profiler.poll_buffer.contains_key(&worker));
    }

    #[test]
    #[cfg(feature = "stack-traces")]
    fn a_young_poll_spanning_an_upload_boundary_is_carried_until_flushed() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        let t0 = now_monotonic();
        let t = |off: u64| t0.saturating_add(off);

        // Upload A: the poll opened but did not end before the seal — no wall sample for it.
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: t(100),
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );
        profiler.serialize().unwrap();
        assert!(
            profiler.pending_polls.contains_key(&worker),
            "open poll survives the seal"
        );
        assert_eq!(profiler.counters().samples, 0);

        // Upload B: the poll ends; the young stackless hold is carried, not flushed.
        profiler.finish_poll(worker, t(250)).unwrap();
        profiler.serialize().unwrap();
        assert!(
            profiler.poll_buffer.contains_key(&worker),
            "stackless hold carried"
        );
        assert_eq!(profiler.counters().samples, 0);

        // Upload C: the worker's next poll flushes the carried hold at its own end timestamp.
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: t(300),
                task_id: TaskId::from(8),
                spawn_loc: None,
                stack: None,
            },
        );
        profiler.finish_poll(worker, t(350)).unwrap();
        let encoded = profiler.serialize().unwrap();
        assert_eq!(system_time_ns(encoded.start), anchored(t(250) as i64));
        assert_eq!(system_time_ns(encoded.end), anchored(t(250) as i64));
        assert!(
            profiler.poll_buffer.contains_key(&worker),
            "the 300..350 poll is now the held one"
        );

        // finish() flushes the still-carried last hold of the run into a fresh accumulator.
        let encoded = profiler.finish().unwrap();
        assert_eq!(system_time_ns(encoded.start), anchored(t(350) as i64));
        assert_eq!(system_time_ns(encoded.end), anchored(t(350) as i64));
    }

    #[test]
    fn a_dump_arriving_in_the_next_upload_attaches_to_the_carried_hold() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        let t0 = now_monotonic();
        let t = |off: u64| t0.saturating_add(off);

        held_poll(&mut profiler, worker, 7, t(100), t(150), None);
        profiler.serialize().unwrap();
        assert!(profiler.poll_buffer.contains_key(&worker));

        add_event(&mut profiler, dump_event(t(120), 7, &[0xabc]));
        let held = profiler.poll_buffer.get(&worker).unwrap();
        let stack = held
            .poll
            .stack
            .as_ref()
            .expect("dump attached to the carried hold");
        assert_eq!(stack[0], 0xabc);

        // The stacked hold can receive nothing more, so serialize flushes it into upload B.
        let encoded = profiler.serialize().unwrap();
        assert_eq!(system_time_ns(encoded.start), anchored(t(150) as i64));
        assert_eq!(system_time_ns(encoded.end), anchored(t(150) as i64));
        assert!(!profiler.poll_buffer.contains_key(&worker));
        assert_eq!(profiler.counters().dropped_task_dumps, 0);
    }

    #[test]
    fn a_stale_stackless_hold_is_flushed_by_serialize() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        held_poll(&mut profiler, worker, 7, 100, 150, None);
        assert!(!profiler.is_empty(), "the hold is pending data");

        let encoded = profiler.serialize().unwrap();
        assert!(
            !profiler.poll_buffer.contains_key(&worker),
            "a hold past the grace is flushed, not carried"
        );
        assert_eq!(system_time_ns(encoded.start), anchored(150));
        assert_eq!(system_time_ns(encoded.end), anchored(150));
        assert!(profiler.is_empty(), "accumulator and hold both reset");
    }

    #[test]
    fn a_young_stackless_hold_survives_serialize_but_not_the_grace() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        let grace_ns = HELD_POLL_DUMP_SURVIVAL_DURATION.as_nanos() as u64;
        // Start 10 ms old (well inside the grace), then backdate 10 ms past the grace so test
        // execution time cannot flip either side of the boundary.
        let delta_ns = Duration::from_millis(10).as_nanos() as u64;
        let end_ns = now_monotonic().saturating_sub(delta_ns);
        held_poll(&mut profiler, worker, 7, end_ns - 50, end_ns, None);

        profiler.serialize().unwrap();
        assert!(
            profiler.poll_buffer.contains_key(&worker),
            "a hold inside the grace is still carried"
        );

        // Time passes beyond the grace (simulated by backdating the hold's end), and the next
        // serialize — not the worker, which stays idle — finally flushes it.
        profiler.poll_buffer.get_mut(&worker).unwrap().end_ns =
            now_monotonic().saturating_sub(grace_ns + delta_ns);
        profiler.serialize().unwrap();
        assert!(
            !profiler.poll_buffer.contains_key(&worker),
            "a hold past the grace is flushed by the next serialize"
        );
    }

    #[test]
    fn unsymbolized_profiler_emits_address_only_frames() {
        let mut profiler = Dial9Profiler::new().unwrap();
        let chain = symbolized_chain(profiler.symbolizer.as_mut(), &[0x1, 0x2, 0x3]);
        assert!(
            matches!(chain, SymbolizedChain::AddressOnly(_)),
            "without a symbolizer, frames stay address-only"
        );
    }

    #[test]
    #[cfg(feature = "stack-traces")]
    fn symbolizing_profiler_resolves_live_function_address() {
        let mut profiler = Dial9Profiler::with_symbolization().unwrap();
        profiler.clock = Some(ClockAnchor {
            monotonic_ns: 0,
            epoch_ns: TEST_EPOCH_BASE as u64,
        });
        let worker = WorkerId::from(1u64);
        let addr = (symbolizing_profiler_resolves_live_function_address as *const () as usize
            as u64)
            .saturating_add(1);
        held_poll(&mut profiler, worker, 7, 100, 250, Some(vec![addr]));

        let encoded = profiler.finish().unwrap();
        let profile = decode_pprof(&encoded);
        assert_eq!(profile.samples.len(), 1);
        let frames = sample_frame_names(&profile, &profile.samples[0]);
        assert!(
            frames
                .iter()
                .any(|f| f.contains("symbolizing_profiler_resolves_live_function_address")),
            "expected symbolized frame, got {frames:?}"
        );
    }

    #[test]
    #[cfg(not(feature = "stack-traces"))]
    fn without_stack_traces_with_symbolization_skips_symbolizer() {
        let profiler = Dial9Profiler::with_symbolization().unwrap();
        assert!(profiler.symbolizer.is_none());
    }

    #[test]
    #[cfg(not(feature = "stack-traces"))]
    fn without_stack_traces_polls_flush_immediately() {
        let mut profiler = anchored_profiler();
        let worker = WorkerId::from(1u64);
        profiler.pending_polls.insert(
            worker,
            PendingPoll {
                start_ns: 100,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );
        profiler.finish_poll(worker, 250).unwrap();
        assert!(
            profiler.poll_buffer.is_empty(),
            "nothing is held without stack traces"
        );
        assert_eq!(profiler.counters().samples, 1);
    }

    #[test]
    fn open_poll_fallback_prefers_most_recent_start_ns() {
        let mut profiler = anchored_profiler();
        let worker_a = WorkerId::from(1u64);
        let worker_b = WorkerId::from(2u64);
        profiler.pending_polls.insert(
            worker_a,
            PendingPoll {
                start_ns: 100,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );
        profiler.pending_polls.insert(
            worker_b,
            PendingPoll {
                start_ns: 300,
                task_id: TaskId::from(7),
                spawn_loc: None,
                stack: None,
            },
        );

        add_event(&mut profiler, dump_event(250, 7, &[0xabc]));

        assert!(
            profiler
                .pending_polls
                .get(&worker_a)
                .unwrap()
                .stack
                .is_none()
        );
        assert_eq!(
            profiler
                .pending_polls
                .get(&worker_b)
                .unwrap()
                .stack
                .as_deref(),
            Some(&[0xabc][..])
        );
        assert_eq!(profiler.counters().dropped_task_dumps, 0);
    }
}
