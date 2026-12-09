# Benchmarks

GitLab CI configuration for the macrobenchmarks from the Speedlab project.

## Layout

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
