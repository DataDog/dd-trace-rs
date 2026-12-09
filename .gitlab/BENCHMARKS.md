# Benchmarks

GitLab CI configuration for the benchmarks that run on the
[Benchmarking Platform](https://datadoghq.atlassian.net/wiki/spaces/APMINT/pages/2419261562/Benchmarking+Platform),
plus the macrobenchmarks from the Speedlab project.

## Layout

- `rust-axum-realworld-parallel` stages: included in the root `.gitlab-ci.yml` from
  [apm-sdks-benchmarks](https://github.com/DataDog/apm-sdks-benchmarks/tree/main/.gitlab)
  (`ci-rust-axum-realworld-parallel.yml`).
  - `FLAKY_BENCHMARKS_REGEX` for this suite lives there. Change it there.
- Speedlab macrobenchmarks: included in the root `.gitlab-ci.yml` from
  [speedlab](https://gitlab.ddbuild.io/DataDog/apm-reliability/speedlab)
  (`ci-sdk-rust-axum-realworld.yml`), in the `rust-axum-realworld-parallel` stage. See below.

## Macrobenchmarks: Speedlab

The Speedlab jobs measure this pipeline's commit: `speedlab-rust-axum-realworld` builds the Axum
RealWorld app against `CI_COMMIT_SHA` on its own EC2 host and runs it next to a no-tracer
baseline, `speedlab-convert-rust-axum-realworld` turns the results into Benchmarking Platform
format, and `speedlab-check-rust-axum-realworld` compares the Datadog runs with the
`axum-realworld-datadog` thresholds committed in Speedlab.

The jobs are allowed to fail. Setting `SPEEDLAB_RUN=true` on a pipeline starts the benchmark job;
the `workflow:rules` in `.gitlab-ci.yml` set it per pipeline:

| Pipeline | `speedlab-rust-axum-realworld` |
| --- | --- |
| `main` (pushes and schedules) | starts |
| `X.Y.x` maintenance branches | starts |
| PRs and other branches, `mq-working-branch-main-*`, tags, `performance/flaky-benchmarks-monitoring` | manual |

The convert and check jobs run after the benchmark job succeeds.

To start it on another pipeline, run that pipeline with the pipeline variable `SPEEDLAB_RUN=true`.

Suites, conditions and thresholds are maintained in Speedlab; see its `docs/sdk-ci.md`.

## Marking a benchmark as flaky

The regex matches anywhere in the scenario name.

- `axum-realworld` quarantines every `axum-realworld` scenario.
- Anchor with `^...$` to target one scenario.

```yaml
FLAKY_BENCHMARKS_REGEX: "^webserver--axum-realworld--datadog--tracing--high_load$"
```

Open a ticket to fix or remove it. See
[Flaky Benchmarks Monitoring](https://datadoghq.atlassian.net/wiki/spaces/APMINT/pages/7223313012/Flaky+Benchmarks+Monitoring).
