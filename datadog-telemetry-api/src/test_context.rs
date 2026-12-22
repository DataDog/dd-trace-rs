// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Explicit OpenTelemetry remote-parent context helpers for `dd-test-rs` (Datadog Test
//! Optimization).
//!
//! When a test binary is instrumented by `dd-test-wrapper`, `dd-test-harness` exports the
//! versioned C-ABI symbol `dd_test_current_context(abi_version, trace_id_out, span_id_out) -> u8`.
//! This module resolves that symbol lazily once via `dlsym(RTLD_DEFAULT, ...)` with zero
//! compile-time dependency on `dd-test-rs` and zero dependency on `datadog-opentelemetry`.
//!
//! Because it returns a standard OpenTelemetry remote-parent [`opentelemetry::Context`], it works
//! with both `datadog-opentelemetry` (which decorates the context with `_dd.origin = "ciapp-test"`
//! and `AUTO_KEEP` via [`crate::DatadogTelemetryApi::decorate_test_context`]) and the stock
//! `opentelemetry_sdk`.
//!
//! ## Sync usage
//!
//! ```rust,no_run
//! #[test]
//! fn sync_test() {
//!     let _guard = datadog_telemetry_api::test_context::enter();
//!     // Spans created here and outbound `inject_context` calls attach to the active test span.
//! }
//! ```
//!
//! ## Async usage
//!
//! Do not hold the RAII guard returned by [`enter`] across `.await` points on a multi-threaded
//! runtime; wrap the async block with [`with_context`] or
//! [`TestContextFutureExt::with_test_context`] instead:
//!
//! ```rust,no_run
//! # async fn do_work() {}
//! # async fn example() {
//! datadog_telemetry_api::test_context::with_context(async {
//!     do_work().await;
//! })
//! .await;
//! # }
//! ```

use std::future::Future;
#[cfg(unix)]
use std::sync::OnceLock;

use opentelemetry::trace::{
    FutureExt as _, SpanContext, SpanId, TraceContextExt as _, TraceFlags, TraceId, TraceState,
    WithContext,
};
use opentelemetry::{Context, ContextGuard};

#[cfg(unix)]
const ABI_VERSION: u32 = 1;

#[cfg(unix)]
type CurrentContextFn = unsafe extern "C" fn(u32, *mut u64, *mut u64) -> u8;

#[cfg(unix)]
static CURRENT_CONTEXT_FN: OnceLock<Option<CurrentContextFn>> = OnceLock::new();

#[cfg(unix)]
fn current_context_fn() -> Option<CurrentContextFn> {
    *CURRENT_CONTEXT_FN.get_or_init(|| {
        // SAFETY: `dlsym(RTLD_DEFAULT, ...)` with a NUL-terminated static C string is safe;
        // a non-null pointer matches the versioned C-ABI exported by `dd-test-harness`.
        unsafe {
            let ptr = libc::dlsym(libc::RTLD_DEFAULT, c"dd_test_current_context".as_ptr());
            (!ptr.is_null())
                .then(|| std::mem::transmute::<*mut libc::c_void, CurrentContextFn>(ptr))
        }
    })
}

/// Returns the `(trace_id, span_id)` of the active `dd-test-rs` test on the current thread, or
/// `None` when not running inside an instrumented test.
#[cfg(unix)]
pub fn current_ids() -> Option<(u64, u64)> {
    let f = current_context_fn()?;
    let mut trace_id: u64 = 0;
    let mut span_id: u64 = 0;
    // SAFETY: valid non-null writable pointers; callee checks `ABI_VERSION`.
    let active = unsafe { f(ABI_VERSION, &mut trace_id, &mut span_id) };
    (active != 0 && trace_id != 0 && span_id != 0).then_some((trace_id, span_id))
}

/// Returns the `(trace_id, span_id)` of the active `dd-test-rs` test on the current thread, or
/// `None` on platforms without dynamic symbol resolution implemented yet.
#[cfg(not(unix))]
pub fn current_ids() -> Option<(u64, u64)> {
    None
}

/// Builds a standard OpenTelemetry remote-parent [`Context`] from a `dd-test-rs`
/// `(trace_id, span_id)` pair, decorated by the installed [`crate::DatadogTelemetryApi`] global
/// if one is present.
pub fn context_from_ids(trace_id: u64, span_id: u64) -> Context {
    let span_ctx = SpanContext::new(
        TraceId::from(trace_id as u128),
        SpanId::from(span_id),
        TraceFlags::SAMPLED,
        true,
        TraceState::NONE,
    );
    let cx = Context::current().with_remote_span_context(span_ctx);
    crate::decorate_test_context(cx)
}

/// Returns an OpenTelemetry [`Context`] with the active `dd-test-rs` test span attached as a
/// sampled remote parent, or `None` when not running inside an instrumented test.
pub fn current_context() -> Option<Context> {
    let (trace_id, span_id) = current_ids()?;
    Some(context_from_ids(trace_id, span_id))
}

/// RAII guard returned by [`enter`]. Restores the previous OpenTelemetry [`Context`] on drop.
pub struct TestContextGuard {
    _guard: Option<ContextGuard>,
}

impl TestContextGuard {
    /// Returns `true` if a `dd-test-rs` test context was active and attached by [`enter`].
    pub fn is_active(&self) -> bool {
        self._guard.is_some()
    }
}

/// Attaches the active `dd-test-rs` test span as a sampled remote parent on the current thread's
/// OpenTelemetry [`Context`] until the returned [`TestContextGuard`] is dropped.
///
/// Outside `dd-test-rs`, this is a no-op and [`TestContextGuard::is_active`] returns `false`.
/// Do not hold the returned guard across `.await` points; use [`with_context`] or
/// [`TestContextFutureExt::with_test_context`] in async tests instead.
pub fn enter() -> TestContextGuard {
    TestContextGuard {
        _guard: current_context().map(Context::attach),
    }
}

/// Wraps `future` so the active `dd-test-rs` test span (captured on the calling thread before
/// the first poll) is attached as a remote OpenTelemetry parent across every `.await` boundary.
///
/// Outside `dd-test-rs`, preserves the caller's current OpenTelemetry [`Context`].
pub fn with_context<F: Future>(future: F) -> WithContext<F> {
    let cx = current_context().unwrap_or_else(Context::current);
    future.with_context(cx)
}

/// Extension trait adding [`with_test_context`](Self::with_test_context) to any [`Future`].
pub trait TestContextFutureExt: Future + Sized {
    /// Attaches the active `dd-test-rs` test span as a remote OpenTelemetry parent for this
    /// future across `.await` boundaries.
    fn with_test_context(self) -> WithContext<Self> {
        with_context(self)
    }
}

impl<F: Future> TestContextFutureExt for F {}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context as TaskContext, Poll, RawWaker, RawWakerVTable, Waker};

    use opentelemetry::trace::{
        SpanContext, SpanId, TraceContextExt, TraceId, Tracer, TracerProvider,
    };
    use opentelemetry::Context;
    use opentelemetry_sdk::error::OTelSdkResult;
    use opentelemetry_sdk::trace::{SdkTracerProvider, Span, SpanData, SpanProcessor};

    use super::*;

    #[derive(Debug, Default, Clone)]
    struct CollectingProcessor {
        spans: Arc<Mutex<Vec<SpanData>>>,
    }

    impl SpanProcessor for CollectingProcessor {
        fn on_start(&self, _span: &mut Span, _cx: &Context) {}

        fn on_end(&self, span: SpanData) {
            self.spans.lock().unwrap().push(span);
        }

        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }

        fn shutdown_with_timeout(&self, _timeout: std::time::Duration) -> OTelSdkResult {
            Ok(())
        }
    }

    #[test]
    fn inactive_outside_dd_test_harness() {
        assert_eq!(current_ids(), None);
        assert!(current_context().is_none());
        let guard = enter();
        assert!(!guard.is_active());
    }

    #[test]
    fn context_from_ids_works_with_stock_opentelemetry_sdk() {
        let processor = CollectingProcessor::default();
        let spans = Arc::clone(&processor.spans);
        let provider = SdkTracerProvider::builder()
            .with_span_processor(processor)
            .build();
        let tracer = provider.tracer("stock-otel-test");

        let test_trace_id = 0x1122_3344_5566_7788u64;
        let test_span_id = 0xAABB_CCDD_EEFF_0011u64;
        let _guard = context_from_ids(test_trace_id, test_span_id).attach();

        tracer.in_span("outer", |_cx| {
            tracer.in_span("inner", |_cx| {});
        });
        provider.force_flush().unwrap();

        let recorded = spans.lock().unwrap();
        assert_eq!(recorded.len(), 2);

        let outer = recorded.iter().find(|s| s.name == "outer").unwrap();
        let inner = recorded.iter().find(|s| s.name == "inner").unwrap();

        assert_eq!(
            outer.span_context.trace_id(),
            TraceId::from(test_trace_id as u128)
        );
        assert_eq!(outer.parent_span_id, SpanId::from(test_span_id));
        assert!(outer.parent_span_is_remote);
        assert!(outer.span_context.is_sampled());

        assert_eq!(
            inner.span_context.trace_id(),
            TraceId::from(test_trace_id as u128)
        );
        assert_eq!(inner.parent_span_id, outer.span_context.span_id());
        assert!(!inner.parent_span_is_remote);
    }

    #[test]
    fn with_context_attaches_context_on_poll() {
        let test_trace_id = 0x0102_0304_0506_0708u64;
        let test_span_id = 0x1112_1314_1516_1718u64;
        let cx = context_from_ids(test_trace_id, test_span_id);
        let mut fut = Box::pin(
            async {
                let current = Context::current();
                let span = current.span();
                let sc = span.span_context();
                (sc.trace_id(), sc.span_id(), sc.is_remote(), sc.is_sampled())
            }
            .with_context(cx),
        );

        fn noop(_: *const ()) {}
        fn clone_waker(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_waker, noop, noop, noop);
        // SAFETY: no-op vtable never dereferences the null data pointer.
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut task_cx = TaskContext::from_waker(&waker);

        let Poll::Ready((tid, sid, is_remote, is_sampled)) =
            Pin::as_mut(&mut fut).poll(&mut task_cx)
        else {
            panic!("future should resolve immediately");
        };
        assert_eq!(tid, TraceId::from(test_trace_id as u128));
        assert_eq!(sid, SpanId::from(test_span_id));
        assert!(is_remote);
        assert!(is_sampled);
    }

    #[test]
    fn decorate_test_context_trait_default_returns_context_unchanged() {
        use crate::DatadogTelemetryApi as _;

        struct NoopTelemetry;
        impl crate::DatadogTelemetryApi for NoopTelemetry {
            fn set_sampling_decision(
                &self,
                _span: &SpanContext,
                _decision: crate::SamplingDecision,
            ) {
            }
        }

        let cx = Context::new().with_remote_span_context(SpanContext::new(
            TraceId::from(42u128),
            SpanId::from(7u64),
            TraceFlags::SAMPLED,
            true,
            TraceState::NONE,
        ));
        let decorated = NoopTelemetry.decorate_test_context(cx);
        assert_eq!(
            decorated.span().span_context().trace_id(),
            TraceId::from(42u128)
        );
        assert_eq!(
            decorated.span().span_context().span_id(),
            SpanId::from(7u64)
        );
    }
}
