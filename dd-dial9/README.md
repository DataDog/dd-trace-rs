# dd-dial9

> [!WARNING]
> **Experimental / Work in Progress**
>
> `dd-dial9` is an experimental Tokio profiler integration that is currently in the process of
> being merged into `dd-trace-rs`. It is **not** a supported Datadog product yet, its API and
> behavior may change without notice, and the crate in this workspace is still being populated
> incrementally.

Datadog integration for [dial9](https://github.com/dial9-rs/dial9), a flight
recorder for the Tokio async runtime.

`dd-dial9` makes it possible to instrument a Rust async program run by
Tokio and populate Datadog's profiling thread timeline view.

## Events

`dd-dial9` processes dial9 runtime events and convert them to the pprof
format expected by the Datadog backend for profiles. The core events that
populate the timeline view are:

- **Poll**: a given worker thread is polling a task. Polls issued outside a
  Tokio worker thread (marked with dial9's unknown worker sentinel `255`, e.g.
  from external `block_on` threads) are currently dropped because dial9's
  `PollEnd` events do not carry enough information to be paired with a poll
  start unambiguously in this case.
- **Parked**: a worker thread is parked, waiting on an event to be woken up by `tokio`.
- **Kernel scheduling delay**: `tokio` requested to wake a parked worker thread
  up, but the kernel hasn't scheduled it yet. Those are usually invisible but
  might show up in case the host OS is under high load.
- **Task wake**: one task woke another. Emitted as discrete events carrying the
  woken task's id, the waker's (0 means woken by the runtime, e.g. timer, I/O
  driver, etc.) and the worker running the waker task.

More events might be added later.

## Event rate limiting (grouping)

By default, the converter emits one pprof sample per event, so a profile grows
with the application's event rate. A burst of short-lived tasks (e.g. the
`concurrency_overload` example) can push a single upload window's compressed
profile past libdatadog's 16 MiB cap, dropping the data.

The profiler therefore keeps a sample budget per `budget_period` (default to
5s):

- While the budget lasts, every event is registered individually, with one
  exception: consecutive task wakes issued by the same waking task on the same
  worker within `wake_coalescing_window` (default to 1ms) coalesce into a
  single sample even under budget. One task's poll might wake several other
  tasks at once. This groups all those events to avoid cluttering the event
  lane.
- Once consumed, grouping begins. Short events are grouped into buckets
  over `bucket_period` (default to 1ms) of trace time. Each bucket translates
  to only one sample carrying the summed wall-time and the sub-event count.
  Grouped polls keep the longest sub-poll's stack as a representative (if
  present)
- Long events (polls and parks) are not grouped, because they are usually
  relevant and their contribution to the size is also bounded (a poll at least
  as long as `bucket_period` consumes less size than a grouped bucket).
- The budget resets on every `budget_period` of trace time, so a short burst
  cannot spend the whole upload window's budget at once and force low-fidelity
  grouping for the rest of it. It also resets on every upload window.

The uploader builder provides knobs to configure the periods or disable
grouping altogether. The event-size budget itself is calibrated against the
compressed profile cap and only tunable through the `budget_bytes` builder knob
for calibration/experiment purposes.

## Stack traces

Stack traces are occasionally attached to poll events when the `stack-traces`
feature is enabled. To make it work, make sure to build your executable with
proper DWARF symbols (TODO: small detailed guide).

Not all poll events will have stack traces, as poll events can be very short
and frequent. `dial9` performs Poisson sampling with a 10 milliseconds period
per default, so long polls are very likely to get a trace attached.

Raw Rust symbols are heavily monomorphized, making flamegraphs hard to read (e.g.
`<alloc::vec::Vec<u8, alloc::alloc::Global> as core::fmt::Debug>::fmt`). Resolved frames are
therefore curated through `src/stack_curation.rs`, a port of the dial9 trace viewer's
own curator.

Note that stack trace capture is not free: when enabled, every task yield pays
an extra inner re-poll to record the stack trace, and there's a startup time
penalty to initialize the symbolizer as well. In general, the overhead is still
expected to be small.

## Requirements

- Linux only (dial9 requirement)
- `--cfg tokio_unstable` (dial9 requirement). This crate sets the flag in
  `.cargo/config.toml`, so a plain `cargo build` works.
- Rust 1.91.1 (matching `dd-trace-rs` MSRV).

## Usage

### 1. Enable Tokio's unstable hooks

dial9 needs `--cfg tokio_unstable`. Add it to your project's `.cargo/config.toml`:

```toml
[build]
rustflags = ["--cfg", "tokio_unstable"]
```

### 2. Add the dependencies

```toml
[dependencies]
tokio = "1"
dial9 = { version = "0.5", features = ["tokio", "analysis"] }
dd-dial9 = { git = "https://github.com/DataDog/dd-trace-rs" }

[profile.release]
debug = true  # keep DWARF symbols so release builds symbolize
```

### 3. Wire the pipeline

`Dial9Recorder` packs the writer, the uploader and the dial9 recorder behind
one builder. Build it, attach a Tokio runtime and point the `#[dial9::main]`
macro to your configuration for a quick start setup:

```rust
use dd_dial9::Dial9Recorder;

fn telemetry_config() -> std::io::Result<dial9::AttachedRuntime> {
    Dial9Recorder::builder()
        .service("my-service")
        .env("prod")
        .version("1.0.0")
        .build()?
        .attach(tokio::runtime::Builder::new_multi_thread())
}

#[dial9::main(config = telemetry_config)]
async fn main() {
    // your workload. Spawn through dial9's handle so tasks are tracked:
    // dial9::Dial9TokioHandle::current().spawn(...)
}
```

Instead of (or mixed with) the setters, the builder can pick its values up from
the standard Datadog environment variables: `DD_SERVICE`, `DD_ENV`,
`DD_VERSION`, and the upload target from `DD_TRACE_AGENT_URL` (or
`DD_AGENT_HOST`/`DD_TRACE_AGENT_PORT`), or `DD_SITE`/`DD_API_KEY` for
agentless:

```rust
use dd_dial9::Dial9Recorder;

fn telemetry_config() -> std::io::Result<dial9::AttachedRuntime> {
    Dial9Recorder::builder()
        .from_env()
        .build()?
        .attach(tokio::runtime::Builder::new_multi_thread())
}
```

`from_env()` can be called anywhere in the builder chain: environment values
win over earlier setters, and later setters win over the environment.

See the documentation of `Dial9RecorderBuilder` for all the supported options.
By default, profiles are uploaded to the local Datadog Agent standard endpoint
(`http://127.0.0.1:8126`). For agentless upload (no local agent), point the
endpoint at a Datadog site and API key instead:

```rust
use dd_dial9::{Dial9Recorder, Endpoint};

let builder = Dial9Recorder::builder().endpoint(Endpoint::Agentless {
    site: "datadoghq.com".into(),
    api_key: "<API key>".into(),
});
```

### 3b. Wire the pipeline: custom settings

`Dial9Recorder`'s only role is to hide dial9 components in the simple case, but
you can build and assemble the pieces manually, if you need to tune the writer
(`MemoryBuffer` sizes, rotation), add extra pipeline stages (e.g. a debug
archive), or control the attach options.

```rust
use dd_dial9::{Dial9Uploader, Endpoint};
use dial9::{recorder_or_disabled, MemoryBuffer, RecorderPipelineExt, TokioAttachOptions};
use std::time::Duration;

fn telemetry_config() -> std::io::Result<dial9::AttachedRuntime> {
    let uploader = Dial9Uploader::builder()
        .endpoint(Endpoint::Agent { url: "http://127.0.0.1:8126".into() })
        .service("my-service")
        .env("prod")
        .version("1.0.0")
        .build()?;

    let writer = MemoryBuffer::builder()
        .max_total_size(32 * 1024 * 1024)
        .max_segment_size(512 * 1024)
        .rotation_period(Duration::from_secs(3))
        .build();

    let recorder = recorder_or_disabled(writer)
        .with_custom_pipeline(move |p| p.pipe(uploader))
        .build();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all();
    recorder.handle().attach_tokio_runtime(
        runtime,
        TokioAttachOptions::builder().task_tracking_enabled(true).build(),
    )
}

#[dial9::main(config = telemetry_config)]
async fn main() {
    // your workload. Spawn through dial9's handle so tasks are tracked:
    // dial9::Dial9TokioHandle::current().spawn(...)
}
```

### 4. Build and run

```sh
cargo run --release
```

### 5. See it in Datadog

1. Open *Datadog -> Profiling -> Search Profiles* and filter by `service:my-service`.
2. Select the *Timeline* tab.
3. Profiles arrive periodically every minute; give it a few minutes.
4. Open a profile: the timeline shows one lane per worker thread and
   flamegraphs show symbolized Rust frames.

### 6. Optional: real stacks on the timeline

Enable the `stack-traces` feature to attach async backtraces to polls (see the
dedicated section above):

```sh
cargo run --release --features stack-traces
```

## License

Apache-2.0. See [LICENSE](../LICENSE).
