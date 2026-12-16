// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Asynchronous Datadog profile uploader pipeline stage.

use std::time::Duration;

mod builder;

#[allow(unused_imports)]
pub use builder::Dial9UploaderBuilder;

/// Default byte cap for the upload queue (32 MiB).
pub(crate) const DEFAULT_QUEUE_BYTE_LIMIT: usize = 32 * 1024 * 1024;
/// Per-upload HTTP timeout.
pub(crate) const UPLOAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Default interval between periodic profile flushes (60 s).
pub(crate) const DEFAULT_FLUSH_PERIOD: Duration = Duration::from_secs(60);
/// Default time to wait for the uploader thread to drain and flush on shutdown (5 s).
pub(crate) const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
