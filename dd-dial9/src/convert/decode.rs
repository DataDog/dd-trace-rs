// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Field decoding for raw dial9 trace events.
//!
//! The dial9 pipeline hands us events encoded in the dial9 binary format. We used to deserialize
//! them into nice typed structure through `serde`. However, this proved expensive.
//!
//! This module provides helpers to read specific fields of a binary encoded event directly and thus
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
use std::fmt;
use std::num::TryFromIntError;

use anyhow::anyhow;

use dial9::__trace_format::types::InternedStackFrames;
use dial9::format::decoder::RawEvent;
use dial9::format::types::{FieldValueRef, InternedString};

/// Worker thread identifier, as encoded on the dial9 wire. `255` marks non-worker threads and `254`
/// the blocking pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct WorkerId(pub(crate) u64);

impl WorkerId {
    /// Sentinel ID of events issued from non-worker threads (e.g. `block_on` outside the worker
    /// pool).
    pub(crate) const UNKNOWN: Self = Self(255);
}

impl From<WorkerId> for u64 {
    fn from(w: WorkerId) -> Self {
        w.0
    }
}

impl TryFrom<WorkerId> for i64 {
    type Error = TryFromIntError;

    fn try_from(w: WorkerId) -> Result<Self, Self::Error> {
        i64::try_from(w.0)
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

impl TryFrom<TaskId> for i64 {
    type Error = TryFromIntError;

    fn try_from(t: TaskId) -> Result<Self, Self::Error> {
        i64::try_from(t.0)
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

/// A field-level decode failure reported by the [`Decode`] readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FieldDecodeError {
    /// The event's field list has no entry at the resolved index.
    Missing { idx: usize },
    /// The field at the resolved index holds a value of an unexpected wire type.
    UnexpectedValue { idx: usize, actual: &'static str },
    /// A pooled string id has no entry in the segment's string pool.
    StringPoolMiss { id: InternedString },
    /// A pooled stack-frames id has no entry in the segment's stack pool.
    StackPoolMiss { id: InternedStackFrames },
}

impl fmt::Display for FieldDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FieldDecodeError::Missing { idx } => write!(f, "no field at index {idx}"),
            FieldDecodeError::UnexpectedValue { idx, actual } => {
                write!(f, "unexpected value at index {idx}: found {actual}")
            }
            FieldDecodeError::StringPoolMiss { id } => {
                write!(f, "string id {id:?} not found in the string pool")
            }
            FieldDecodeError::StackPoolMiss { id } => {
                write!(f, "stack-frames id {id:?} not found in the stack pool")
            }
        }
    }
}

impl std::error::Error for FieldDecodeError {}

/// Short name of the wire type a field value carries, for error reporting.
fn wire_value_kind(value: &FieldValueRef<'_>) -> &'static str {
    match value {
        FieldValueRef::I64(_) => "i64",
        FieldValueRef::F64(_) => "f64",
        FieldValueRef::Bool(_) => "bool",
        FieldValueRef::String(_) => "string",
        FieldValueRef::Bytes(_) => "bytes",
        FieldValueRef::PooledString(_) => "pooled string",
        FieldValueRef::StackFrames(_) => "stack frames",
        FieldValueRef::PooledStackFrames(_) => "pooled stack frames",
        FieldValueRef::Varint(_) => "varint",
        FieldValueRef::StringMap(_) => "string map",
        FieldValueRef::List(_) => "list",
        FieldValueRef::Map(_) => "map",
        FieldValueRef::None => "null",
        // `FieldValueRef` is `#[non_exhaustive]` upstream; new wire types surface as "unknown".
        _ => "unknown",
    }
}

/// Typed positional field readers for a decoded dial9 trace event.
///
/// Field positions are resolved once per event type by [`EventLayouts`] and passed into these
/// readers so per-event decoding indexes directly into [`RawEvent::fields`].
pub(crate) trait Decode {
    /// Reads a required unsigned-integer field at pre-resolved index `idx`.
    fn u64_at(&self, idx: usize) -> Result<u64, FieldDecodeError>;

    /// Reads an optional unsigned-integer field at pre-resolved index `idx`.
    /// Returns `None` both when the schema omits the field and when the wire value is null.
    fn opt_u64_at(&self, idx: Option<usize>) -> Result<Option<u64>, FieldDecodeError>;

    /// Reads a callchain field at pre-resolved index `idx`: borrows directly from the stack pool
    /// when pooled, or collects inline frames.
    fn callchain_at(&self, idx: usize) -> Result<Cow<'_, [u64]>, FieldDecodeError>;

    /// Reads an optional non-empty string field (inline or pooled) at pre-resolved index `idx`.
    /// Returns `None` when the field is absent, explicitly null, or empty.
    fn opt_str_at(&self, idx: Option<usize>) -> Result<Option<&str>, FieldDecodeError>;

    /// Reads the `worker_id` field at pre-resolved index `idx` as a [`WorkerId`].
    fn worker_id_at(&self, idx: usize) -> Result<WorkerId, FieldDecodeError>;

    /// Reads a task ID field at pre-resolved index `idx` as a [`TaskId`].
    fn task_id_at(&self, idx: usize) -> Result<TaskId, FieldDecodeError>;
}

impl<'a, 'f> Decode for RawEvent<'a, 'f> {
    #[inline]
    fn u64_at(&self, idx: usize) -> Result<u64, FieldDecodeError> {
        match self.fields.get(idx) {
            Some(FieldValueRef::Varint(v)) => Ok(*v),
            Some(other) => Err(FieldDecodeError::UnexpectedValue {
                idx,
                actual: wire_value_kind(other),
            }),
            None => Err(FieldDecodeError::Missing { idx }),
        }
    }

    #[inline]
    fn opt_u64_at(&self, idx: Option<usize>) -> Result<Option<u64>, FieldDecodeError> {
        let Some(idx) = idx else {
            return Ok(None);
        };
        match self.fields.get(idx) {
            None | Some(FieldValueRef::None) => Ok(None),
            Some(FieldValueRef::Varint(v)) => Ok(Some(*v)),
            Some(other) => Err(FieldDecodeError::UnexpectedValue {
                idx,
                actual: wire_value_kind(other),
            }),
        }
    }

    #[inline]
    fn callchain_at(&self, idx: usize) -> Result<Cow<'_, [u64]>, FieldDecodeError> {
        match self.fields.get(idx) {
            Some(FieldValueRef::PooledStackFrames(id)) => self
                .stack_pool
                .get(*id)
                .map(Cow::Borrowed)
                .ok_or(FieldDecodeError::StackPoolMiss { id: *id }),
            Some(FieldValueRef::StackFrames(frames)) => Ok(Cow::Owned(frames.iter().collect())),
            Some(other) => Err(FieldDecodeError::UnexpectedValue {
                idx,
                actual: wire_value_kind(other),
            }),
            None => Err(FieldDecodeError::Missing { idx }),
        }
    }

    #[inline]
    fn opt_str_at(&self, idx: Option<usize>) -> Result<Option<&str>, FieldDecodeError> {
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
                .ok_or(FieldDecodeError::StringPoolMiss { id: *id }),
            Some(other) => Err(FieldDecodeError::UnexpectedValue {
                idx,
                actual: wire_value_kind(other),
            }),
        }
    }

    #[inline]
    fn worker_id_at(&self, idx: usize) -> Result<WorkerId, FieldDecodeError> {
        Ok(WorkerId::from(self.u64_at(idx)?))
    }

    #[inline]
    fn task_id_at(&self, idx: usize) -> Result<TaskId, FieldDecodeError> {
        Ok(TaskId::from(self.u64_at(idx)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dial9::__trace_format::encoder::Encoder;
    use dial9::__trace_format::schema::FieldDef;
    use dial9::__trace_format::types::{
        FieldType, FieldValue, InternedStackFrames, InternedString, StackFrames,
    };
    use dial9::format::decoder::{Decoder, TryForEachError};

    #[test]
    fn event_layouts_handles_mid_segment_reset_with_reassigned_type_id() {
        // Batch 1: type_id STATIC_WIRE_ID_LIMIT (some dial9 constant) is PollEndEvent (worker_id at
        // index 0).
        let mut enc1 = Encoder::new();
        let s1 = enc1
            .register_schema(
                "PollEndEvent",
                vec![FieldDef::new("worker_id", FieldType::Varint)],
            )
            .unwrap();
        enc1.write_event(&s1, 1_000, &[FieldValue::Varint(3)])
            .unwrap();

        // Batch 2 (concatenated with reset header): type_id WIRE_STATIC_WIRE_LIMIT is now
        // WorkerParkEvent with worker_id at index 1 (different event type, same WireTypeId).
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

    /// Encodes events against a single schema, decodes the segment, and hands each raw
    /// event (with a fresh layout cache) to `f`.
    fn with_decoded_events(
        event_name: &str,
        fields: &[(&str, FieldType)],
        events: &[&[FieldValue]],
        f: &mut dyn FnMut(&mut EventLayouts, &RawEvent<'_, '_>),
    ) {
        let mut enc = Encoder::new();
        let schema = enc
            .register_schema(
                event_name,
                fields
                    .iter()
                    .map(|(name, ty)| FieldDef::new(*name, *ty))
                    .collect(),
            )
            .unwrap();

        for values in events {
            enc.write_event(&schema, 1_000, values).unwrap();
        }

        let bytes = enc.finish();
        let mut decoder = Decoder::new(&bytes).unwrap();
        let mut layouts = EventLayouts::default();

        decoder
            .try_for_each_event(|raw| -> Result<(), TryForEachError<()>> {
                f(&mut layouts, &raw);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn opt_u64_at_reads_present_null_and_absent_optional_varints() {
        // A present optional varint reads through as `Some`.
        with_decoded_events(
            "WorkerUnparkEvent",
            &[
                ("worker_id", FieldType::Varint),
                ("sched_wait_ns", FieldType::OptionalVarint),
            ],
            &[&[FieldValue::Varint(2), FieldValue::Varint(500)]],
            &mut |layouts, raw| {
                let layout = layouts.worker_unpark(raw).unwrap();
                assert_eq!(raw.opt_u64_at(layout.sched_wait_ns).unwrap(), Some(500));
            },
        );

        // An explicitly null optional (`FieldValue::None` on the wire) reads as `None`.
        with_decoded_events(
            "WorkerUnparkEvent",
            &[
                ("worker_id", FieldType::Varint),
                ("sched_wait_ns", FieldType::OptionalVarint),
            ],
            &[&[FieldValue::Varint(2), FieldValue::None]],
            &mut |layouts, raw| {
                let layout = layouts.worker_unpark(raw).unwrap();
                assert_eq!(raw.opt_u64_at(layout.sched_wait_ns).unwrap(), None);
            },
        );

        // A schema that never carried the field at all resolves to no index, which the
        // reader reports as `None` without touching the field list.
        with_decoded_events(
            "WorkerUnparkEvent",
            &[("worker_id", FieldType::Varint)],
            &[&[FieldValue::Varint(2)]],
            &mut |layouts, raw| {
                let layout = layouts.worker_unpark(raw).unwrap();
                assert!(layout.sched_wait_ns.is_none());
                assert_eq!(raw.opt_u64_at(layout.sched_wait_ns).unwrap(), None);
            },
        );
    }

    #[test]
    fn opt_str_at_reads_inline_empty_and_null_strings() {
        with_decoded_events(
            "PollStartEvent",
            &[
                ("worker_id", FieldType::Varint),
                ("task_id", FieldType::Varint),
                ("spawn_loc", FieldType::OptionalString),
            ],
            &[
                // A plain inline string reads through...
                &[
                    FieldValue::Varint(1),
                    FieldValue::Varint(7),
                    FieldValue::String("src/main.rs:10".into()),
                ],
                // ...an empty one is reported as `None` (no spawn location)...
                &[
                    FieldValue::Varint(1),
                    FieldValue::Varint(8),
                    FieldValue::String(String::new()),
                ],
                // ...and so is an explicitly null one.
                &[
                    FieldValue::Varint(1),
                    FieldValue::Varint(9),
                    FieldValue::None,
                ],
            ],
            &mut |layouts, raw| {
                let layout = layouts.poll_start(raw).unwrap();
                let task_id = raw.u64_at(layout.task_id).unwrap();
                let loc = raw.opt_str_at(layout.spawn_loc).unwrap();
                match task_id {
                    7 => assert_eq!(loc, Some("src/main.rs:10")),
                    8 => assert_eq!(loc, None, "empty strings read as absent"),
                    9 => assert_eq!(loc, None, "null strings read as absent"),
                    other => panic!("unexpected task id {other}"),
                }
            },
        );
    }

    #[test]
    fn opt_str_at_resolves_pooled_strings_and_reports_pool_misses() {
        let mut enc = Encoder::new();
        let schema = enc
            .register_schema(
                "PollStartEvent",
                vec![
                    FieldDef::new("worker_id", FieldType::Varint),
                    FieldDef::new("task_id", FieldType::Varint),
                    FieldDef::new("spawn_loc", FieldType::OptionalPooledString),
                ],
            )
            .unwrap();

        let loc = enc.intern_string_infallible("src/api/handler.rs:42");
        enc.write_event(
            &schema,
            1_000,
            &[
                FieldValue::Varint(1),
                FieldValue::Varint(7),
                FieldValue::PooledString(loc),
            ],
        )
        .unwrap();

        // A pooled id with no entry in this segment's string pool is a decode error,
        // not a silent `None`.
        enc.write_event(
            &schema,
            2_000,
            &[
                FieldValue::Varint(1),
                FieldValue::Varint(8),
                FieldValue::PooledString(InternedString::from_raw(999)),
            ],
        )
        .unwrap();

        let bytes = enc.finish();
        let mut decoder = Decoder::new(&bytes).unwrap();
        let mut layouts = EventLayouts::default();
        let mut seen: Vec<(u64, Option<String>)> = Vec::new();

        let result = decoder.try_for_each_event(|raw| -> anyhow::Result<()> {
            let layout = layouts.poll_start(&raw)?;
            seen.push((
                raw.u64_at(layout.task_id)?,
                raw.opt_str_at(layout.spawn_loc)?.map(str::to_owned),
            ));
            Ok(())
        });

        // Iteration stops at the pool miss, but the interned string before it decoded fine.
        let err = match result.unwrap_err() {
            TryForEachError::User(err) => err,
            other => panic!("unexpected decode error: {other:?}"),
        };
        assert_eq!(
            err.downcast_ref::<FieldDecodeError>(),
            Some(&FieldDecodeError::StringPoolMiss {
                id: InternedString::from_raw(999)
            })
        );
        assert!(
            err.to_string().contains("not found in the string pool"),
            "unexpected error: {err}"
        );
        assert_eq!(seen, vec![(7, Some("src/api/handler.rs:42".to_owned()))]);
    }

    #[test]
    fn callchain_at_borrows_pooled_and_collects_inline_frames() {
        // Inline frames (declared `FieldType::StackFrames`) are collected into an owned
        // `Cow`, preserving their order.
        with_decoded_events(
            "TaskDumpEvent",
            &[
                ("task_id", FieldType::Varint),
                ("callchain", FieldType::StackFrames),
            ],
            &[&[
                FieldValue::Varint(7),
                FieldValue::StackFrames(StackFrames::from(vec![0xabc, 0xdef])),
            ]],
            &mut |layouts, raw| {
                let layout = layouts.task_dump(raw).unwrap();
                match raw.callchain_at(layout.callchain).unwrap() {
                    Cow::Owned(frames) => assert_eq!(frames, vec![0xabc, 0xdef]),
                    other => panic!("expected owned inline frames, got {other:?}"),
                }
            },
        );

        // Pooled frames (declared `FieldType::PooledStackFrames`) borrow from the
        // segment's stack pool; an id with no pool entry is a decode error.
        let mut enc = Encoder::new();
        let schema = enc
            .register_schema(
                "TaskDumpEvent",
                vec![
                    FieldDef::new("task_id", FieldType::Varint),
                    FieldDef::new("callchain", FieldType::PooledStackFrames),
                ],
            )
            .unwrap();
        let frames = enc.intern_stack_frames_infallible(&[0x123, 0x456]);

        enc.write_event(
            &schema,
            1_000,
            &[FieldValue::Varint(7), FieldValue::PooledStackFrames(frames)],
        )
        .unwrap();

        enc.write_event(
            &schema,
            2_000,
            &[
                FieldValue::Varint(8),
                FieldValue::PooledStackFrames(InternedStackFrames::from_raw(999)),
            ],
        )
        .unwrap();

        let bytes = enc.finish();
        let mut decoder = Decoder::new(&bytes).unwrap();
        let mut layouts = EventLayouts::default();
        let mut seen = Vec::new();

        let result = decoder.try_for_each_event(|raw| -> anyhow::Result<()> {
            let layout = layouts.task_dump(&raw)?;
            seen.push((
                raw.u64_at(layout.task_id)?,
                raw.callchain_at(layout.callchain)?.into_owned(),
            ));
            Ok(())
        });

        let err = match result.unwrap_err() {
            TryForEachError::User(err) => err,
            other => panic!("unexpected decode error: {other:?}"),
        };
        assert_eq!(
            err.downcast_ref::<FieldDecodeError>(),
            Some(&FieldDecodeError::StackPoolMiss {
                id: InternedStackFrames::from_raw(999)
            })
        );
        assert!(
            err.to_string().contains("not found in the stack pool"),
            "unexpected error: {err}"
        );
        assert_eq!(seen, vec![(7, vec![0x123, 0x456])]);
    }

    #[test]
    fn readers_reject_unexpected_value_types() {
        // A string where the optional-varint reader expects a varint is an error, not a
        // silent zero or `None`.
        with_decoded_events(
            "WorkerUnparkEvent",
            &[
                ("worker_id", FieldType::Varint),
                ("sched_wait_ns", FieldType::OptionalString),
            ],
            &[&[FieldValue::Varint(2), FieldValue::String("oops".into())]],
            &mut |layouts, raw| {
                let layout = layouts.worker_unpark(raw).unwrap();
                let err = raw.opt_u64_at(layout.sched_wait_ns).unwrap_err();
                assert_eq!(
                    err,
                    FieldDecodeError::UnexpectedValue {
                        idx: 1,
                        actual: "string"
                    }
                );
                assert_eq!(err.to_string(), "unexpected value at index 1: found string");
            },
        );

        // Same for a required varint reader pointed at a string field.
        with_decoded_events(
            "WorkerParkEvent",
            &[("worker_id", FieldType::String)],
            &[&[FieldValue::String("oops".into())]],
            &mut |layouts, raw| {
                let layout = layouts.worker_park(raw).unwrap();
                assert_eq!(
                    raw.u64_at(layout.worker_id).unwrap_err(),
                    FieldDecodeError::UnexpectedValue {
                        idx: 0,
                        actual: "string"
                    }
                );
            },
        );

        // And for the optional-string reader pointed at a varint field.
        with_decoded_events(
            "PollStartEvent",
            &[
                ("worker_id", FieldType::Varint),
                ("task_id", FieldType::Varint),
                ("spawn_loc", FieldType::Varint),
            ],
            &[&[
                FieldValue::Varint(1),
                FieldValue::Varint(7),
                FieldValue::Varint(5),
            ]],
            &mut |layouts, raw| {
                let layout = layouts.poll_start(raw).unwrap();
                assert_eq!(
                    raw.opt_str_at(layout.spawn_loc).unwrap_err(),
                    FieldDecodeError::UnexpectedValue {
                        idx: 2,
                        actual: "varint"
                    }
                );
            },
        );

        // A reader pointed past the end of the field list reports the missing field.
        with_decoded_events(
            "WorkerParkEvent",
            &[("worker_id", FieldType::Varint)],
            &[&[FieldValue::Varint(1)]],
            &mut |layouts, raw| {
                let layout = layouts.worker_park(raw).unwrap();
                assert_eq!(
                    raw.u64_at(layout.worker_id + 1).unwrap_err(),
                    FieldDecodeError::Missing { idx: 1 }
                );
            },
        );
    }

    #[test]
    fn layout_cache_serves_repeat_resolutions_from_the_slot() {
        // Two events of the same type in one segment: the first resolution is cold, the
        // second must come from the cache slot and yield identical indices.
        let mut enc = Encoder::new();
        let schema = enc
            .register_schema(
                "WorkerUnparkEvent",
                vec![
                    FieldDef::new("worker_id", FieldType::Varint),
                    FieldDef::new("sched_wait_ns", FieldType::OptionalVarint),
                ],
            )
            .unwrap();

        enc.write_event(
            &schema,
            1_000,
            &[FieldValue::Varint(2), FieldValue::Varint(500)],
        )
        .unwrap();

        enc.write_event(&schema, 2_000, &[FieldValue::Varint(3), FieldValue::None])
            .unwrap();

        let bytes = enc.finish();
        let mut decoder = Decoder::new(&bytes).unwrap();
        let mut layouts = EventLayouts::default();
        let mut seen = Vec::new();

        decoder
            .try_for_each_event(|raw| -> anyhow::Result<()> {
                let layout = layouts.worker_unpark(&raw)?;
                seen.push((
                    layout.worker_id,
                    layout.sched_wait_ns,
                    raw.opt_u64_at(layout.sched_wait_ns)?,
                ));
                Ok(())
            })
            .unwrap();

        assert_eq!(
            seen,
            vec![(0, Some(1), Some(500)), (0, Some(1), None)],
            "both events must resolve to identical cached indices"
        );
    }
}
