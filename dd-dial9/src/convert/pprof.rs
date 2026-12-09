// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! The pprof vocabulary of the converter: the sample-type layout, the Datadog timeline label keys
//! and `rust`-family state strings, the synthetic frame names, and related helpers

use super::decode::{TaskId, WorkerId};
use libdd_profiling::api;
use std::io::Write as _;

/// Well-known Datadog timeline label keys (exact strings expected by the backend).
pub(super) const LABEL_THREAD_NAME: &str = "thread name";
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

/// What a sample measures. Every kind owns a pair of consecutive pprof value types in
/// [`SAMPLE_TYPES`].
#[derive(Debug, Clone, Copy)]
pub(super) enum Kind {
    /// A reconstructed poll/park interval: `wall-time` nanoseconds. Also carries the
    /// point-in-time samples of self-contained events (task wakes), which use the sentinel amount
    /// `1` — pprof value 0 is unrepresentable (`NonZeroI64` timestamp) and would be skipped by the
    /// backend.
    Wall,
}

/// pprof value types emitted by this converter, in the order their values appear in
/// [`api::Sample::values`]: one `(amount, count)` pair per [`Kind`].
pub(super) const SAMPLE_TYPES: [api::ValueType; 2] = [
    api::ValueType::new("wall-time", "nanoseconds"),
    api::ValueType::new("wall-samples", "count"),
];

/// The libdatadog sample-type slots passed to `Profile::try_new`, positionally matching
/// [`SAMPLE_TYPES`]. `wall-time`/`wall-samples` have dedicated variants in libdatadog's
/// value-type vocabulary.
pub(super) const SAMPLE_SLOTS: [api::SampleType; 2] =
    [api::SampleType::WallTime, api::SampleType::WallSamples];

// Exactly one value pair per `Kind`: this is what makes the indexing in `values` infallible.
const _: () = assert!(SAMPLE_TYPES.len() == 2 * (Kind::Wall as usize + 1));

/// The per-sample values for the [`SAMPLE_TYPES`], in order.
pub(super) type Values = [i64; SAMPLE_TYPES.len()];

/// The value vector of one sample of `kind`: `amount` in the kind's amount slot, `1` in its
/// count slot, zero everywhere else.
pub(super) fn values(kind: Kind, amount: i64) -> Values {
    values_with_count(kind, amount, 1)
}

/// Like [`values`], but with an explicit `count` in the kind's count slot. Grouped samples use
/// this to report how many sub-events they aggregate: pprof's count slot exists exactly for
/// this, and it keeps aggregate/flamegraph views truthful under grouping.
pub(super) fn values_with_count(kind: Kind, amount: i64, count: i64) -> Values {
    let mut v = [0; SAMPLE_TYPES.len()];
    let i = 2 * kind as usize;
    v[i] = amount;
    v[i + 1] = count;
    v
}

/// Builds a numeric pprof label with no string component or unit.
pub(super) fn num_label(key: &str, num: i64) -> api::Label<'_> {
    api::Label {
        key,
        str: "",
        num,
        num_unit: "",
    }
}

/// Builds a string pprof label.
pub(super) fn str_label<'a>(key: &'a str, value: &'a str) -> api::Label<'a> {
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
// Tokio caps the number of runtime workers, so anything above this value is unexpected. This let us
// use a fixed-size buffer with a reasonable size.
const MAX_WORKER_ID: u64 = 99_999;

/// Stack buffer sized to hold [`worker_lane_name`]'s output.
pub(super) type WorkerLaneBuf = [u8; WORKER_LANE_NAME_MAX_LEN];

/// Synthesizes a stable timeline lane name for a Tokio worker thread in place of the OS thread's
/// `/proc` comm name. Formats `worker-{id}` into a fixed buffer.
pub(super) fn worker_lane_name(worker_id: WorkerId, buf: &mut [u8]) -> &str {
    let id = u64::from(worker_id).min(MAX_WORKER_ID);

    let original_len = buf.len();
    let written = {
        // Providing `buf` directly here would turn it into a subslice representing the _rest_ of
        // the buffer (not written yet). We use a different slice `tail` alias to record the new
        // cursor non-destructively, and reconstruct the subslice of stuff that actually got
        // written.
        let mut tail: &mut [u8] = buf;
        // unwrap: the buffer is sized for `"worker-"` plus the number of digits of MAX_WORKER_ID,
        // so the write can't fail.
        write!(&mut tail, "worker-{}", id).unwrap();
        original_len - tail.len()
    };

    // unwrap: the output is the ASCII prefix plus ASCII digits, so this cannot fail.
    std::str::from_utf8(&buf[..written]).unwrap()
}

/// Converts Unix-epoch nanoseconds to a [`SystemTime`](std::time::SystemTime), for the profile
/// `[start, end]` window. Negative values (before the epoch) clamp to
/// [`UNIX_EPOCH`](std::time::UNIX_EPOCH) (they cannot occur for real traces).
pub(super) fn epoch_ns_to_system_time(epoch_ns: i64) -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_nanos(epoch_ns.max(0) as u64)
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
    waking_worker: u8,
) -> [api::Label<'static>; 3] {
    [
        num_label(LABEL_TASK_ID, u64::from(woken_task_id) as i64),
        num_label(LABEL_WAKER_TASK_ID, u64::from(waker_task_id) as i64),
        num_label(LABEL_WAKING_WORKER, waking_worker as i64),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_lane_name_is_derived_from_worker_id() {
        let mut buf = WorkerLaneBuf::default();
        assert_eq!(worker_lane_name(WorkerId::from(3u64), &mut buf), "worker-3");
        // Zero-padded digit handling: 0 and a value longer than one digit.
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
        let labels = wake_labels(TaskId::from(9), TaskId::from(42), 3);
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
        assert_eq!(
            wake_labels(TaskId::from(9), TaskId::from(42), 255)[2].num,
            255
        );
        // No `thread name` on any wake, whatever the issuer: lane attribution is the backend's
        // decision alone (and this is what removes the old synthetic `task events` lane).
        assert!(labels.iter().all(|l| l.key != LABEL_THREAD_NAME));
        assert!(
            wake_labels(TaskId::from(9), TaskId::from(42), 255)
                .iter()
                .all(|l| l.key != LABEL_THREAD_NAME)
        );
        // No `state` label → the backend emits the `wake` point event type, which the UI renders
        // as a point-in-time diamond.
        assert!(labels.iter().all(|l| l.key != LABEL_STATE));
    }

    #[test]
    fn value_constructors_have_expected_layout() {
        assert_eq!(values(Kind::Wall, 150), [150, 1]);

        // Grouped samples report their sub-event count in the count slot instead of the
        // hard-coded 1.
        assert_eq!(values_with_count(Kind::Wall, 150, 7), [150, 7]);

        // Each kind's pair lines up with the matching value-type names.
        let pairs = [(Kind::Wall, "wall-time", "wall-samples")];
        for (kind, amount, count) in pairs {
            let i = 2 * kind as usize;
            assert_eq!(SAMPLE_TYPES[i].r#type, amount, "{kind:?}");
            assert_eq!(SAMPLE_TYPES[i + 1].r#type, count, "{kind:?}");
        }
    }
}
