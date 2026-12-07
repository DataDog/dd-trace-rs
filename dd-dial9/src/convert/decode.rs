// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Field decoding for raw dial9 trace events.
//!
//! The dial9 pipeline hands us events encoded in the dial9 binary format. We used to deserialize
//! them into nice typed structure through `serde`. However, this proved expansive.
//!
//! This module provides helper to read specific fields of a binary encoded event directly and thus
//! cheaply. The precise layout of dial9 events isn't known statically, but we can get a dynamic
//! representation (that typically tells us: if you're looking for field "task_id", read at offset
//! XXX). Each recognized event type has a fixed wire schema for the lifetime of a process.
//! [`EventLayouts`] resolves the field indices for each event type once on first sight and caches
//! them in a fixed-size struct, so per-event decoding indexes directly into [`RawEvent::fields`] in
//! `O(1)`.
//!
//! We replicate the wire's identifier types ([`WorkerId`], [`TaskId`]) instead of pulling
//! upstream's typed decode structs (which would keep the whole serde-based decode path that we
//! don't use for performance reasons).
use std::borrow::Cow;

use anyhow::anyhow;

use dial9::format::decoder::RawEvent;
use dial9::format::types::FieldValueRef;

/// Worker thread identifier, as encoded on the dial9 wire. `255` marks non-worker threads and `254`
/// the blocking pool
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct WorkerId(pub(crate) u64);

impl From<WorkerId> for u64 {
    fn from(w: WorkerId) -> Self {
        w.0
    }
}

// This does not handle sentinels (255, 254) in any special way.
impl From<u64> for WorkerId {
    fn from(v: u64) -> Self {
        WorkerId(v)
    }
}

/// Task identifier as encoded on the dial9 wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct TaskId(pub(crate) u64);

impl From<TaskId> for u64 {
    fn from(t: TaskId) -> Self {
        t.0
    }
}

impl From<u64> for TaskId {
    fn from(v: u64) -> Self {
        TaskId(v)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ClockSyncLayout {
    pub(crate) realtime_ns: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PollStartLayout {
    pub(crate) worker_id: usize,
    pub(crate) task_id: usize,
    pub(crate) spawn_loc: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct WorkerOnlyLayout {
    pub(crate) worker_id: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct WorkerUnparkLayout {
    pub(crate) worker_id: usize,
    pub(crate) sched_wait_ns: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct WakeLayout {
    pub(crate) waker_task_id: usize,
    pub(crate) woken_task_id: usize,
    pub(crate) target_worker: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TaskDumpLayout {
    pub(crate) task_id: usize,
    pub(crate) callchain: usize,
}

/// Fixed-size cache of resolved positional field indices for the event types this converter
/// handles.
///
/// Assumes one fixed field layout per event name for the lifetime of the process (which holds for
/// dial9's `#[derive(TraceEvent)]` structs). Each layout is resolved by field name once on first
/// sight, so future wire-format additions appended to a schema never shift existing lookups.
#[derive(Default)]
pub(crate) struct EventLayouts {
    clock_sync: Option<ClockSyncLayout>,
    poll_start: Option<PollStartLayout>,
    poll_end: Option<WorkerOnlyLayout>,
    worker_park: Option<WorkerOnlyLayout>,
    worker_unpark: Option<WorkerUnparkLayout>,
    wake: Option<WakeLayout>,
    task_dump: Option<TaskDumpLayout>,
}

impl EventLayouts {
    #[inline]
    pub(crate) fn clock_sync(&mut self, raw: &RawEvent<'_, '_>) -> anyhow::Result<ClockSyncLayout> {
        get_or_resolve(&mut self.clock_sync, raw, |raw| {
            Ok(ClockSyncLayout {
                realtime_ns: require_field(raw, "realtime_ns")?,
            })
        })
    }

    #[inline]
    pub(crate) fn poll_start(&mut self, raw: &RawEvent<'_, '_>) -> anyhow::Result<PollStartLayout> {
        get_or_resolve(&mut self.poll_start, raw, |raw| {
            Ok(PollStartLayout {
                worker_id: require_field(raw, "worker_id")?,
                task_id: require_field(raw, "task_id")?,
                spawn_loc: find_field(raw, "spawn_loc"),
            })
        })
    }

    #[inline]
    pub(crate) fn poll_end(&mut self, raw: &RawEvent<'_, '_>) -> anyhow::Result<WorkerOnlyLayout> {
        get_or_resolve(&mut self.poll_end, raw, |raw| {
            Ok(WorkerOnlyLayout {
                worker_id: require_field(raw, "worker_id")?,
            })
        })
    }

    #[inline]
    pub(crate) fn worker_park(
        &mut self,
        raw: &RawEvent<'_, '_>,
    ) -> anyhow::Result<WorkerOnlyLayout> {
        get_or_resolve(&mut self.worker_park, raw, |raw| {
            Ok(WorkerOnlyLayout {
                worker_id: require_field(raw, "worker_id")?,
            })
        })
    }

    #[inline]
    pub(crate) fn worker_unpark(
        &mut self,
        raw: &RawEvent<'_, '_>,
    ) -> anyhow::Result<WorkerUnparkLayout> {
        get_or_resolve(&mut self.worker_unpark, raw, |raw| {
            Ok(WorkerUnparkLayout {
                worker_id: require_field(raw, "worker_id")?,
                sched_wait_ns: find_field(raw, "sched_wait_ns"),
            })
        })
    }

    #[inline]
    pub(crate) fn wake(&mut self, raw: &RawEvent<'_, '_>) -> anyhow::Result<WakeLayout> {
        get_or_resolve(&mut self.wake, raw, |raw| {
            Ok(WakeLayout {
                waker_task_id: require_field(raw, "waker_task_id")?,
                woken_task_id: require_field(raw, "woken_task_id")?,
                target_worker: require_field(raw, "target_worker")?,
            })
        })
    }

    #[inline]
    pub(crate) fn task_dump(&mut self, raw: &RawEvent<'_, '_>) -> anyhow::Result<TaskDumpLayout> {
        get_or_resolve(&mut self.task_dump, raw, |raw| {
            Ok(TaskDumpLayout {
                task_id: require_field(raw, "task_id")?,
                callchain: require_field(raw, "callchain")?,
            })
        })
    }
}

#[inline]
fn get_or_resolve<T: Copy>(
    slot: &mut Option<T>,
    raw: &RawEvent<'_, '_>,
    resolve: impl FnOnce(&RawEvent<'_, '_>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    if let Some(layout) = *slot {
        return Ok(layout);
    }
    resolve_cold(slot, raw, resolve)
}

#[cold]
fn resolve_cold<T: Copy>(
    slot: &mut Option<T>,
    raw: &RawEvent<'_, '_>,
    resolve: impl FnOnce(&RawEvent<'_, '_>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let layout = resolve(raw)?;
    *slot = Some(layout);
    Ok(layout)
}

fn find_field(raw: &RawEvent<'_, '_>, name: &str) -> Option<usize> {
    raw.field_names().position(|field_name| field_name == name)
}

fn require_field(raw: &RawEvent<'_, '_>, name: &str) -> anyhow::Result<usize> {
    find_field(raw, name).ok_or_else(|| anyhow!("{} event is missing its `{name}` field", raw.name))
}

/// Typed positional field readers for a decoded dial9 trace event.
///
/// Field positions are resolved once per event type by [`EventLayouts`] and passed into these
/// readers so per-event decoding indexes directly into [`RawEvent::fields`].
pub(crate) trait Decode {
    /// Reads a required unsigned-integer field at pre-resolved index `idx`.
    fn u64_at(&self, idx: usize, name: &str) -> anyhow::Result<u64>;

    /// Reads an optional unsigned-integer field at pre-resolved index `idx`.
    /// Returns `None` both when the schema omits the field and when the wire value is null.
    fn opt_u64_at(&self, idx: Option<usize>, name: &str) -> anyhow::Result<Option<u64>>;

    /// Reads a callchain field at pre-resolved index `idx`: borrows directly from the stack pool
    /// when pooled, or collects inline delta-encoded frames.
    fn callchain_at(&self, idx: usize, name: &str) -> anyhow::Result<Cow<'_, [u64]>>;

    /// Reads an optional non-empty string field (inline or pooled) at pre-resolved index `idx`.
    /// Returns `None` when the field is absent, explicitly null, or empty.
    fn opt_str_at(&self, idx: Option<usize>, name: &str) -> anyhow::Result<Option<&str>>;

    /// Reads the `worker_id` field at pre-resolved index `idx` as a [`WorkerId`].
    fn worker_id_at(&self, idx: usize) -> anyhow::Result<WorkerId>;
}

impl<'a, 'f> Decode for RawEvent<'a, 'f> {
    #[inline]
    fn u64_at(&self, idx: usize, name: &str) -> anyhow::Result<u64> {
        match self.fields.get(idx) {
            Some(FieldValueRef::Varint(v)) => Ok(*v),
            Some(other) => Err(anyhow!(
                "field `{name}` of a {} event has an unexpected value: {other:?}",
                self.name
            )),
            None => Err(anyhow!("{} event is missing its `{name}` field", self.name)),
        }
    }

    #[inline]
    fn opt_u64_at(&self, idx: Option<usize>, name: &str) -> anyhow::Result<Option<u64>> {
        let Some(idx) = idx else {
            return Ok(None);
        };
        match self.fields.get(idx) {
            None | Some(FieldValueRef::None) => Ok(None),
            Some(FieldValueRef::Varint(v)) => Ok(Some(*v)),
            Some(other) => Err(anyhow!(
                "field `{name}` of a {} event has an unexpected value: {other:?}",
                self.name
            )),
        }
    }

    #[inline]
    fn callchain_at(&self, idx: usize, name: &str) -> anyhow::Result<Cow<'_, [u64]>> {
        match self.fields.get(idx) {
            Some(FieldValueRef::PooledStackFrames(id)) => {
                self.stack_pool.get(*id).map(Cow::Borrowed).ok_or_else(|| {
                    anyhow!(
                        "stack-frames id {id:?} of a {} event not found in the stack pool",
                        self.name
                    )
                })
            }
            Some(FieldValueRef::StackFrames(frames)) => Ok(Cow::Owned(frames.iter().collect())),
            Some(other) => Err(anyhow!(
                "field `{name}` of a {} event has an unexpected value: {other:?}",
                self.name
            )),
            None => Err(anyhow!("{} event is missing its `{name}` field", self.name)),
        }
    }

    #[inline]
    fn opt_str_at(&self, idx: Option<usize>, name: &str) -> anyhow::Result<Option<&str>> {
        let Some(idx) = idx else {
            return Ok(None);
        };
        match self.fields.get(idx) {
            None | Some(FieldValueRef::None) => Ok(None),
            Some(FieldValueRef::String(s)) => Ok((!s.is_empty()).then_some(*s)),
            Some(FieldValueRef::PooledString(id)) => self
                .string_pool
                .get(*id)
                .map(|s| (!s.is_empty()).then_some(s))
                .ok_or_else(|| {
                    anyhow!(
                        "string id {id:?} of a {} event not found in the string pool",
                        self.name
                    )
                }),
            Some(other) => Err(anyhow!(
                "field `{name}` of a {} event has an unexpected value: {other:?}",
                self.name
            )),
        }
    }

    #[inline]
    fn worker_id_at(&self, idx: usize) -> anyhow::Result<WorkerId> {
        Ok(WorkerId::from(self.u64_at(idx, "worker_id")?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dial9::__trace_format::encoder::Encoder;
    use dial9::__trace_format::schema::FieldDef;
    use dial9::__trace_format::types::{FieldType, FieldValue};
    use dial9::format::decoder::Decoder;

    #[test]
    fn event_layouts_handles_mid_segment_reset_with_reassigned_type_id() {
        // Batch 1: type_id 0 is PollEndEvent (worker_id at index 0).
        let mut enc1 = Encoder::new();
        let s1 = enc1
            .register_schema(
                "PollEndEvent",
                vec![FieldDef::new("worker_id", FieldType::Varint)],
            )
            .unwrap();
        enc1.write_event(&s1, 1_000, &[FieldValue::Varint(3)])
            .unwrap();

        // Batch 2 (concatenated with reset header): type_id 0 is now WorkerParkEvent with
        // worker_id at index 1 (different event type, same WireTypeId).
        let mut enc2 = Encoder::new();
        let s2 = enc2
            .register_schema(
                "WorkerParkEvent",
                vec![
                    FieldDef::new("extra", FieldType::Varint),
                    FieldDef::new("worker_id", FieldType::Varint),
                ],
            )
            .unwrap();
        enc2.write_event(&s2, 2_000, &[FieldValue::Varint(99), FieldValue::Varint(7)])
            .unwrap();

        let mut combined = enc1.finish();
        combined.extend_from_slice(&enc2.finish());

        let mut decoder = Decoder::new(&combined).unwrap();
        let mut layouts = EventLayouts::default();
        let mut seen = Vec::new();

        decoder
            .try_for_each_event(|raw| -> anyhow::Result<()> {
                match raw.name {
                    "PollEndEvent" => {
                        let layout = layouts.poll_end(&raw)?;
                        seen.push(("PollEndEvent", raw.worker_id_at(layout.worker_id)?.into()));
                    }
                    "WorkerParkEvent" => {
                        let layout = layouts.worker_park(&raw)?;
                        seen.push((
                            "WorkerParkEvent",
                            raw.worker_id_at(layout.worker_id)?.into(),
                        ));
                    }
                    other => panic!("unexpected event: {other}"),
                }
                Ok(())
            })
            .unwrap();

        assert_eq!(seen, vec![("PollEndEvent", 3), ("WorkerParkEvent", 7)]);
    }

    #[test]
    fn event_layouts_reports_missing_required_field() {
        let mut enc = Encoder::new();
        let s = enc
            .register_schema(
                "PollStartEvent",
                vec![FieldDef::new("worker_id", FieldType::Varint)],
            )
            .unwrap();
        enc.write_event(&s, 1_000, &[FieldValue::Varint(1)])
            .unwrap();

        let bytes = enc.finish();
        let mut decoder = Decoder::new(&bytes).unwrap();
        let mut layouts = EventLayouts::default();

        let err = decoder
            .try_for_each_event(|raw| layouts.poll_start(&raw).map(|_| ()))
            .unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("PollStartEvent event is missing its `task_id` field"),
            "unexpected error: {msg}"
        );
    }
}
