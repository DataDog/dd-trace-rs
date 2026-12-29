// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! # dd-dial9
//!
//! Datadog profiling integration for [dial9](https://github.com/dial9-rs/dial9), a flight recorder
//! for the Tokio async runtime. dial9 records low-level runtime events (task polls, parks, wakes).
//! This crate plugs into a dial9 telemetry pipeline, translates those events, and uploads them to
//! the Datadog backend so dial9-instrumented programs surface as profiles and flamegraphs in the
//! Datadog app.

#![cfg(target_os = "linux")]

#[allow(dead_code)]
mod bounded_channel;
#[allow(dead_code)]
mod convert;
#[allow(dead_code)]
mod debug_archive;
#[allow(dead_code)]
mod export;
#[allow(dead_code)]
mod sink;
#[allow(dead_code)]
mod stack_curation;
#[allow(dead_code)]
mod symbolize;
