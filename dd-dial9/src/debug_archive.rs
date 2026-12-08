// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! A debug, write-only local archive of sealed trace segments.
//!
//! Production profiling runs in memory, nothing is ever persisted to disk in production/release.
//!
//! [`DebugArchive`] restores on-disk archive as a debugging log. It writes each sealed segment's
//! raw bytes into a fresh `mktemp`-style directory under the system temp dir
//! (`$TMPDIR/dial9-trace-<pid>-<nanos>-<n>`), created anew for every process. The path is meant to
//! be logged once at startup (see [`DebugArchive::dir`]) so it can be inspected while the process
//! runs.
//!
//! Nothing ever reads the archive back, it's a pure debugging feature. Every run gets its own
//! directory, and failures never break the pipeline.
//!
//! [DebugArchive] implements [SegmentProcessor]. To enable it, explicitly add it to a dial9
//! processing pipeline.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Instant,
};

use dial9::core::pipeline::{Payload, ProcessError, SegmentData, SegmentProcessor};
use tracing::warn;

/// How often a failed archive write may produce a `warn!`, so a persistently broken archive (full
/// disk, vanished directory) cannot flood the application's log.
const WARN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// How many times [`DebugArchive::new`] retries directory creation when the generated
/// `mktemp`-style name is already taken. A collision needs a same-pid same-nanosecond
/// coincidence, so in practice the first attempt always succeeds.
const DIR_CREATE_ATTEMPTS: usize = 8;

/// A [`SegmentProcessor`] that writes each sealed segment's raw bytes into a fresh
/// `mktemp`-style directory under the system temp dir. See the [module docs](self).
///
/// The written files use dial9's sealed-segment naming (`trace.<index>.bin`) and contain the raw,
/// undecorated segment payload.
pub struct DebugArchive {
    /// The directory files are written into, created (and made unique) in [`Self::new`].
    dir: PathBuf,
    /// When a failed write last produced a `warn!`, for rate limiting.
    last_warn: Option<Instant>,
    /// Total failed writes since construction, reported alongside each rate-limited warning.
    failed_writes: u64,
}

impl DebugArchive {
    /// Creates the unique archive directory and returns the stage.
    pub fn new() -> io::Result<Self> {
        let pid = std::process::id();
        let base = std::env::temp_dir();
        let mut last_err = None;

        for attempt in 0..DIR_CREATE_ATTEMPTS {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            // The attempt counter breaks ties if two directories are generated within the same
            // nanosecond (only possible if `new` is called in a tight loop).
            let dir = base.join(format!("dial9-trace-{pid}-{nanos}-{attempt}"));
            let mut builder = fs::DirBuilder::new();
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            match builder.create(&dir) {
                Ok(()) => {
                    return Ok(Self {
                        dir,
                        last_warn: None,
                        failed_writes: 0,
                    });
                }
                // Name already taken: regenerate with a fresh suffix.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last_err = Some(e),
                // The temp dir itself is unwritable: the archive is unusable, surface it.
                Err(e) => return Err(e),
            }
        }

        Err(last_err.unwrap_or_else(|| {
            io::Error::other("could not generate a unique debug-archive directory name")
        }))
    }

    /// The archive directory this stage writes into. Log this once at startup (as the examples
    /// do) so the run can be inspected afterwards.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// How many writes have failed since construction (for tests and diagnostics).
    pub fn failed_writes(&self) -> u64 {
        self.failed_writes
    }

    /// Convenience wrapper around [Self::archive_impl] that takes a `&self` for tests.
    #[cfg(test)]
    fn archive(&mut self, index: u32, payload: &Payload) {
        if let Err(e) = Self::archive_impl(self.dir.clone(), index, payload) {
            self.record_failure(index, e);
        }
    }

    fn archive_name(index: u32) -> String {
        format!("trace.{index}.bin")
    }

    /// Archives one segment's payload, best-effort. A failure is counted and warned about
    /// (rate-limited) but never propagated: the archive must not be able to break recording.
    ///
    /// This function doesn't borrow from `&self` to avoid issues when calling this method in
    /// [tokio::task::spawn_blocking]. We can copy the necessary data out of [DebugArchive] as
    /// needed.
    fn archive_impl(dir: PathBuf, index: u32, payload: &Payload) -> Result<(), io::Error> {
        let mut path = dir;
        path.push(Self::archive_name(index));
        let mut file = fs::File::create(&path)?;

        for chunk in payload.chunks() {
            std::io::Write::write_all(&mut file, chunk)?;
        }

        Ok(())
    }

    /// Counts a failed write and emits a rate-limited `warn!`.
    fn record_failure(&mut self, index: u32, error: io::Error) {
        self.failed_writes += 1;
        let recently_warned = self.last_warn.is_some_and(|t| t.elapsed() < WARN_INTERVAL);
        let path = self.dir.join(Self::archive_name(index));

        if !recently_warned {
            self.last_warn = Some(Instant::now());
            warn!(
                "dial9-profiler: debug archive write failed ({} failures so far, \
                 further failures silenced for {:?}): {error}: {}",
                self.failed_writes,
                WARN_INTERVAL,
                path.display()
            );
        }
    }
}

impl SegmentProcessor for DebugArchive {
    fn name(&self) -> &'static str {
        "debug-archive"
    }

    fn process(
        &mut self,
        data: SegmentData,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<SegmentData, ProcessError>> + Send + '_>,
    > {
        let index = data.segment().index();
        let payload = data.payload().clone();
        let path = self.dir.clone();

        Box::pin(async move {
            if let Ok(Err(e)) =
                tokio::task::spawn_blocking(move || Self::archive_impl(path, index, &payload)).await
            {
                self.record_failure(index, e);
            }
            // Always pass the segment on unchanged: the archive is a pure side channel.
            Ok(data)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `new()` must produce a directory that exists and whose name encodes the pid, and two
    /// instances must never share a directory (each run gets its own).
    #[test]
    fn creates_a_unique_existing_directory() {
        let archive = DebugArchive::new().expect("temp dir creation must succeed");
        assert!(archive.dir().is_dir());
        assert!(
            archive
                .dir()
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&format!("dial9-trace-{}-", std::process::id()))),
            "unexpected dir name: {}",
            archive.dir().display()
        );
        let other = DebugArchive::new().expect("second temp dir must succeed");
        assert_ne!(archive.dir(), other.dir());
    }

    /// A segment's payload must land in `trace.<index>.bin`, byte-for-byte, and a second
    /// segment (different index) must not clobber the first.
    #[test]
    fn archives_payloads_under_dial9_file_names() {
        let mut archive = DebugArchive::new().expect("temp dir creation must succeed");
        let payload = Payload::from_vec(vec![1, 2, 3, 4, 5]);
        archive.archive(7, &payload);
        let written =
            fs::read(archive.dir().join("trace.7.bin")).expect("archived file must exist");
        assert_eq!(written, vec![1, 2, 3, 4, 5]);

        archive.archive(8, &Payload::from_vec(vec![9]));
        assert!(archive.dir().join("trace.8.bin").is_file());
        assert_eq!(
            fs::read(archive.dir().join("trace.7.bin")).unwrap(),
            vec![1, 2, 3, 4, 5],
            "a later segment must not overwrite an earlier one"
        );
        assert_eq!(archive.failed_writes(), 0);
    }

    /// A write failure (archive directory removed behind the stage's back) must be swallowed
    /// and counted, never propagated: the archive must not be able to break recording.
    #[test]
    fn write_failures_are_counted_not_propagated() {
        let mut archive = DebugArchive::new().expect("temp dir creation must succeed");
        fs::remove_dir(archive.dir()).expect("removing the archive dir must succeed");

        archive.archive(7, &Payload::from_vec(vec![1, 2, 3]));
        assert_eq!(archive.failed_writes(), 1);
    }
}
