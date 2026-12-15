// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! The pprof vocabulary of the converter: the sample-type layout, the Datadog timeline label keys
//! and `rust`-family state strings, the synthetic frame names, and related helpers.

use std::io::Write as _;
use std::str;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libdd_profiling::api;

use super::decode::{TaskId, WorkerId};

/// Datadog timeline label key identifying the worker lane (`"thread name"`).
pub(super) const LABEL_THREAD_NAME: &str = "thread name";
/// Datadog timeline label key carrying the numeric Tokio task id (`"task id"`).
pub(super) const LABEL_TASK_ID: &str = "task id";
/// Selects the Rust timeline event state (colour, idle classification, collation). Only meaningful
/// on `wall-time` samples.
pub(super) const LABEL_STATE: &str = "state";

/// Numeric label carrying the waker of a wake sample. `task id` is the woken task.
pub(super) const LABEL_WAKER_TASK_ID: &str = "waker task id";

/// Numeric label carrying the worker thread the wake was issued from. `255` is dial9's "unknown"
/// sentinel (wake issued off any worker thread).
pub(super) const LABEL_WAKING_WORKER: &str = "waking worker id";

/// Numeric label carrying, on a grouped sample, how many sub-events the bucket aggregated. The
/// count value slot carries the same number for aggregation views; this label makes the
/// degradation visible on the sample itself. Unknown labels are tolerated by the backend (they
/// surface as searchable profile tags).
pub(super) const LABEL_GROUPED_EVENTS: &str = "grouped events";

/// Rust timeline state for an idle, parked worker.
pub(super) const STATE_PARKED: &str = "parked";

/// Rust timeline state for a tokio poll interval.
pub(super) const STATE_POLLING: &str = "polling";

/// Rust timeline state for the kernel scheduling delay at the tail of a park.
pub(super) const STATE_SCHED_DELAY: &str = "sched_delay";

/// Fallback synthetic root frame for a poll whose `spawn_loc` is missing or empty.
pub(super) const FRAME_POLLING: &str = "polling";
/// Synthetic frame name for stackless parked events.
pub(super) const FRAME_PARKED: &str = "parked";
/// Synthetic frame of the kernel-scheduling-delay interval.
pub(super) const FRAME_SCHED_DELAY: &str = "kernel-sched-delay";
/// Synthetic frame for a task wake issued by another task.
pub(super) const FRAME_WAKE: &str = "wake";
/// Synthetic frame for a task wake issued outside any task (timer, I/O driver, etc.).
pub(super) const FRAME_WAKE_BY_RUNTIME: &str = "wake by runtime";

/// pprof value types emitted by this converter, in the order their values appear in
/// [`api::Sample::values`]: a `(wall-time, wall-samples)` pair.
///
/// Interval samples (polls, parks, scheduling delays) carry their duration in nanoseconds;
/// point-in-time samples (task wakes) use the sentinel amount `1` because pprof value `0` is
/// skipped by the backend.
pub(super) const SAMPLE_TYPES: [api::ValueType; 2] = [
    api::ValueType::new("wall-time", "nanoseconds"),
    api::ValueType::new("wall-samples", "count"),
];

/// The libdatadog sample-type slots passed to `Profile::try_new`, positionally matching
/// [`SAMPLE_TYPES`]. `wall-time`/`wall-samples` have dedicated variants in libdatadog's
/// value-type vocabulary.
pub(super) const SAMPLE_SLOTS: [api::SampleType; 2] =
    [api::SampleType::WallTime, api::SampleType::WallSamples];

/// The per-sample values for [`SAMPLE_TYPES`], in order.
pub(super) type Values = [i64; SAMPLE_TYPES.len()];

/// The value vector of one sample: `amount` in the `wall-time` slot and `1` in `wall-samples`.
pub(super) fn values(amount: i64) -> Values {
    values_with_count(amount, 1)
}

/// Like [`values`], but with an explicit `count` in the `wall-samples` slot. Grouped samples use
/// this to report how many sub-events they aggregate: pprof's count slot exists exactly for
/// this, and it keeps aggregate/flamegraph views truthful under grouping.
pub(super) fn values_with_count(amount: i64, count: i64) -> Values {
    [amount, count]
}

/// Builds a numeric pprof label with a non-empty `unit`.
///
/// If `num` can meaningfully be `0` (e.g. ids), `unit` must be non-empty, because pprof's proto3
/// wire format omits default `0` fields, so a numeric label with a zero value and an empty unit is
/// indistinguishable from an unset label. The latter being dropped by `google/pprof`.
pub(super) fn num_label<'a>(key: &'a str, num: i64, unit: &'a str) -> api::Label<'a> {
    debug_assert!(!unit.is_empty(), "num_label requires a non-empty unit");

    api::Label {
        key,
        str: "",
        num,
        num_unit: unit,
    }
}

/// Builds a numeric pprof label carrying an identifier.
pub(super) fn id_label(key: &str, num: i64) -> api::Label<'_> {
    // See [num_label] for why we use a unit.
    num_label(key, num, "id")
}

/// Builds a string pprof label.
///
/// `value` must be non-empty: `libdd-profiling` classifies labels with an empty `str` as numeric
/// (`num = 0`) rather than string labels.
pub(super) fn str_label<'a>(key: &'a str, value: &'a str) -> api::Label<'a> {
    debug_assert!(!value.is_empty(), "str_label requires a non-empty value");
    api::Label {
        key,
        str: value,
        num: 0,
        num_unit: "",
    }
}

/// Maximum length of [`worker_lane_name`]'s output: the `"worker-"` prefix plus 5 digits (see
/// [`worker_lane_name`]'s id cap).
pub(super) const WORKER_LANE_NAME_MAX_LEN: usize =
    "worker-".len() + MAX_WORKER_ID.ilog10() as usize + 1;
// Dial9 assigns global worker IDs across attached runtimes, so it's theoretically unbounded. In
// practice, the worker count is in the order of CPU cores, which is very small. We cap at 5 digit
// worker IDs so that `"worker-{}"` fit in a small buffer.
const MAX_WORKER_ID: u64 = 99_999;

/// Stack buffer sized to hold [`worker_lane_name`]'s output.
pub(super) type WorkerLaneBuf = [u8; WORKER_LANE_NAME_MAX_LEN];

/// Synthesizes a stable timeline lane name for a Tokio worker thread in place of the OS thread's
/// `/proc` comm name. Formats `worker-{id}` into a fixed buffer.
pub(super) fn worker_lane_name(worker_id: WorkerId, buf: &mut WorkerLaneBuf) -> &str {
    let id = u64::from(worker_id).min(MAX_WORKER_ID);

    let original_len = buf.len();
    let written = {
        // Providing `buf` directly here would turn it into a subslice representing the _rest_ of
        // the buffer (not written yet). We use a different slice `tail` alias to record the new
        // cursor non-destructively, and reconstruct the subslice of stuff that actually got
        // written.
        let mut tail: &mut [u8] = buf;
        // the write should never fail, as the buffer is sized for `id`.
        let _ = write!(&mut tail, "worker-{id}");
        original_len - tail.len()
    };

    // unwrap(): the worker lane name worker-{id} is pure ASCII
    str::from_utf8(&buf[..written]).unwrap()
}

/// Converts Unix-epoch nanoseconds to a [`SystemTime`], for the profile `[start, end]` window.
/// Negative values (before the epoch) clamp to [`UNIX_EPOCH`] (they cannot occur for real traces).
pub(super) fn epoch_ns_to_system_time(epoch_ns: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_nanos(epoch_ns.max(0) as u64)
}

/// Builds one synthetic pprof location with `name` as its function name.
pub(super) fn synthetic_frame(name: &str) -> api::Location<'_> {
    api::Location {
        function: api::Function {
            name,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Builds a single-frame synthetic stack for a stackless event using `name` as the pprof
/// function name.
pub(super) fn synthetic_location(name: &str) -> Vec<api::Location<'_>> {
    vec![synthetic_frame(name)]
}

/// Leaf frame of a wake sample: `"wake by runtime"` for the `0` sentinel or `"wake"` otherwise.
pub(super) fn wake_leaf_frame(waker_task_id: TaskId) -> &'static str {
    if u64::from(waker_task_id) == 0 {
        FRAME_WAKE_BY_RUNTIME
    } else {
        FRAME_WAKE
    }
}

/// Labels of a wake point sample: the lane key (`task id` = woken task), the causal edge (`waker
/// task id`, 0 = woken from outside any task) and the issuing worker (`waking worker id`, 255 = off
/// any worker thread).
///
/// Deliberately no `thread name`: lane attribution is the backend's decision alone.
pub(super) fn wake_labels(
    woken_task_id: TaskId,
    waker_task_id: TaskId,
    waking_worker: WorkerId,
) -> [api::Label<'static>; 3] {
    [
        id_label(
            LABEL_TASK_ID,
            i64::try_from(woken_task_id).unwrap_or(i64::MAX),
        ),
        id_label(
            LABEL_WAKER_TASK_ID,
            i64::try_from(waker_task_id).unwrap_or(i64::MAX),
        ),
        id_label(
            LABEL_WAKING_WORKER,
            i64::try_from(waking_worker).unwrap_or(i64::MAX),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_lane_name_is_derived_from_worker_id() {
        let mut buf = WorkerLaneBuf::default();
        assert_eq!(worker_lane_name(WorkerId::from(3u64), &mut buf), "worker-3");
        // Single- and multi-digit ids.
        assert_eq!(worker_lane_name(WorkerId::from(0u64), &mut buf), "worker-0");
        assert_eq!(
            worker_lane_name(WorkerId::from(12345u64), &mut buf),
            "worker-12345"
        );
        // Ids beyond the 5-digit budget are clamped rather than overflowing the buffer.
        assert_eq!(
            worker_lane_name(WorkerId::from(1234567u64), &mut buf),
            "worker-99999"
        );
        assert_eq!(
            worker_lane_name(WorkerId::from(u64::MAX), &mut buf),
            "worker-99999"
        );
    }

    #[test]
    fn wake_leaf_frame_distinguishes_task_wakes_from_runtime_wakes() {
        assert_eq!(wake_leaf_frame(TaskId::from(42)), "wake");
        // 0 is the "woken from outside any task" sentinel (timer, I/O driver, ...).
        assert_eq!(wake_leaf_frame(TaskId::from(0)), "wake by runtime");
    }

    #[test]
    fn wake_labels_key_the_woken_task_and_claim_no_thread() {
        let labels = wake_labels(TaskId::from(9), TaskId::from(42), WorkerId::from(3));
        let find = |key: &str| {
            labels
                .iter()
                .find(|l| l.key == key)
                .unwrap_or_else(|| panic!("no `{key}` label"))
        };

        // The lane key is the *woken* task; the waker rides its own numeric label (0 = runtime).
        assert_eq!(find("task id").num, 9);
        assert_eq!(find("waker task id").num, 42);
        // The issuing worker is the backend's input for the lane decision, not a lane claim here.
        assert_eq!(find("waking worker id").num, 3);
        // The 255 sentinel passes through raw (wake issued off any worker thread).
        let unknown_worker_labels =
            wake_labels(TaskId::from(9), TaskId::from(42), WorkerId::from(255));
        assert_eq!(
            unknown_worker_labels
                .iter()
                .find(|l| l.key == "waking worker id")
                .unwrap()
                .num,
            255
        );
        // No `thread name` on any wake, whatever the issuer: lane attribution is the backend's
        // decision alone (and this is what removes the old synthetic `task events` lane).
        assert!(labels.iter().all(|l| l.key != LABEL_THREAD_NAME));
        assert!(
            unknown_worker_labels
                .iter()
                .all(|l| l.key != LABEL_THREAD_NAME)
        );
        // No `state` label → the backend emits the `wake` point event type, which the UI renders
        // as a point-in-time diamond.
        assert!(labels.iter().all(|l| l.key != LABEL_STATE));

        // Zero-valued IDs (runtime wakes, worker 0) carry a non-empty unit so pprof decoders
        // preserve `0` rather than dropping the label or decoding it as an empty string.
        let zero_labels = wake_labels(TaskId::from(9), TaskId::from(0), WorkerId::from(0));
        for label in &zero_labels {
            assert_eq!(label.num_unit, "id");
            assert_eq!(label.str, "");
        }
        assert_eq!(
            zero_labels
                .iter()
                .find(|l| l.key == LABEL_WAKER_TASK_ID)
                .unwrap()
                .num,
            0
        );
        assert_eq!(
            zero_labels
                .iter()
                .find(|l| l.key == LABEL_WAKING_WORKER)
                .unwrap()
                .num,
            0
        );

        // Ids above i64::MAX saturate to i64::MAX rather than wrapping negative.
        let clamped = wake_labels(
            TaskId::from(u64::MAX),
            TaskId::from(u64::MAX),
            WorkerId::from(u64::MAX),
        );
        assert!(clamped.iter().all(|l| l.num == i64::MAX));
    }

    #[test]
    fn value_constructors_have_expected_layout() {
        assert_eq!(values(150), [150, 1]);

        // Grouped samples report their sub-event count in the count slot instead of the
        // hard-coded 1.
        assert_eq!(values_with_count(150, 7), [150, 7]);
        assert_eq!(SAMPLE_SLOTS.map(api::ValueType::from), SAMPLE_TYPES);
    }

    #[test]
    fn epoch_ns_to_system_time_clamps_negative_and_handles_max() {
        assert_eq!(epoch_ns_to_system_time(-1), UNIX_EPOCH);
        assert_eq!(epoch_ns_to_system_time(i64::MIN), UNIX_EPOCH);
        assert_eq!(epoch_ns_to_system_time(0), UNIX_EPOCH);
        assert_eq!(
            epoch_ns_to_system_time(1_234_567_890),
            UNIX_EPOCH + Duration::from_nanos(1_234_567_890)
        );
        assert_eq!(
            epoch_ns_to_system_time(i64::MAX),
            UNIX_EPOCH + Duration::from_nanos(i64::MAX as u64)
        );
    }

    #[test]
    fn synthetic_location_builds_single_named_frame() {
        let stack = synthetic_location(FRAME_PARKED);
        assert_eq!(stack.len(), 1);
        assert_eq!(stack[0].function.name, "parked");
        assert_eq!(stack[0].address, 0);
        assert_eq!(stack[0].line, 0);
    }
}
