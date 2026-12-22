// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Optional in-process exporter integration with `dd-test-rs` (Datadog Test Optimization).
//!
//! When a test binary is instrumented by `dd-test-wrapper`, `dd-test-harness` exports
//! versioned C-ABI symbols into the test process:
//!
//! - `dd_test_rs_harness_v1_register_flush(abi_version, flush_fn) -> bool`
//! - `dd_test_rs_harness_v1_trace_agent_url(abi_version, url_out, url_len_out) -> bool`
//!
//! Per-test span correlation lives in [`datadog_telemetry_api::test_context`] via standard
//! OpenTelemetry remote-parent context propagation (`dd_test_rs_harness_v1_current_context`), so
//! this module handles only automatic billing-safe routing to the `dd-test-agent` loopback
//! receiver and automatic exporter flushing before the test process exits.
//!
//! Symbols are resolved lazily once via `dlsym(RTLD_DEFAULT, ...)` with zero compile-time
//! coupling and zero pre-`main` initialization (`#[ctor::ctor]`).

use std::sync::Weak;
#[cfg(unix)]
use std::sync::{Mutex, Once, OnceLock};
#[cfg(unix)]
use std::time::Duration;

use crate::span_exporter::DatadogExporter;

#[cfg(unix)]
const ABI_VERSION: u32 = 1;
#[cfg(unix)]
const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(unix)]
type RegisterFlushFn = unsafe extern "C" fn(abi_version: u32, flush_fn: extern "C" fn()) -> bool;
#[cfg(unix)]
type TraceAgentUrlFn = unsafe extern "C" fn(
    abi_version: u32,
    url_out: *mut *const u8,
    url_len_out: *mut usize,
) -> bool;

#[cfg(unix)]
struct Symbols {
    register_flush: Option<RegisterFlushFn>,
    trace_agent_url: Option<TraceAgentUrlFn>,
}

#[cfg(unix)]
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();

#[cfg(unix)]
fn symbols() -> &'static Symbols {
    SYMBOLS.get_or_init(|| {
        // SAFETY: `dlsym(RTLD_DEFAULT, ...)` with NUL-terminated static C strings is safe;
        // each non-null pointer is transmuted to the exact versioned C-ABI signature
        // exported by `dd-test-harness`.
        unsafe {
            let register_flush = {
                let ptr = libc::dlsym(
                    libc::RTLD_DEFAULT,
                    c"dd_test_rs_harness_v1_register_flush".as_ptr(),
                );
                (!ptr.is_null())
                    .then(|| std::mem::transmute::<*mut libc::c_void, RegisterFlushFn>(ptr))
            };
            let trace_agent_url = {
                let ptr = libc::dlsym(
                    libc::RTLD_DEFAULT,
                    c"dd_test_rs_harness_v1_trace_agent_url".as_ptr(),
                );
                (!ptr.is_null())
                    .then(|| std::mem::transmute::<*mut libc::c_void, TraceAgentUrlFn>(ptr))
            };
            Symbols {
                register_flush,
                trace_agent_url,
            }
        }
    })
}

/// Returns the local APM trace receiver URL served by `dd-test-agent`, if running under
/// `dd-test-rs` with an active receiver.
#[cfg(unix)]
pub(crate) fn trace_agent_url() -> Option<String> {
    let f = symbols().trace_agent_url?;
    let mut ptr: *const u8 = std::ptr::null();
    let mut len: usize = 0;
    // SAFETY: callee writes pointer + length to `'static` UTF-8 bytes when returning `true`.
    let ok = unsafe { f(ABI_VERSION, &mut ptr, &mut len) };
    if !ok || ptr.is_null() || len == 0 {
        return None;
    }
    // SAFETY: `dd-test-harness` guarantees valid UTF-8 bytes in a `'static` `OnceLock<String>`.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).ok().map(str::to_string)
}

#[cfg(not(unix))]
pub(crate) fn trace_agent_url() -> Option<String> {
    None
}

#[cfg(unix)]
static EXPORTERS: Mutex<Vec<Weak<DatadogExporter>>> = Mutex::new(Vec::new());
#[cfg(unix)]
static FLUSH_REGISTERED: Once = Once::new();

#[cfg(unix)]
extern "C" fn flush_all_exporters() {
    let live: Vec<std::sync::Arc<DatadogExporter>> = {
        let mut list = EXPORTERS.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|weak| weak.strong_count() > 0);
        list.iter().filter_map(Weak::upgrade).collect()
    };
    for exporter in live {
        let _ = exporter.flush_and_wait(FLUSH_TIMEOUT);
    }
}

/// Registers an exporter to be flushed right before `dd-test-harness` finishes the test session.
/// No-op when not running under `dd-test-rs`.
#[cfg(unix)]
pub(crate) fn register_exporter(exporter: Weak<DatadogExporter>) {
    let Some(register_fn) = symbols().register_flush else {
        return;
    };
    {
        let mut list = EXPORTERS.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|weak| weak.strong_count() > 0);
        list.push(exporter);
    }
    FLUSH_REGISTERED.call_once(|| {
        // SAFETY: `flush_all_exporters` matches `extern "C" fn()` and catches/ignores errors.
        unsafe {
            let _ = register_fn(ABI_VERSION, flush_all_exporters);
        }
    });
}

#[cfg(not(unix))]
pub(crate) fn register_exporter(_exporter: Weak<DatadogExporter>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inactive_outside_dd_test_harness() {
        assert_eq!(trace_agent_url(), None);
    }
}
