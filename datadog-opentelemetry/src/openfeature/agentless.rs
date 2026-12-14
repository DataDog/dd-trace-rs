// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Agentless flag delivery: polls the Datadog flag configuration CDN with
//! libdd-ffe's fetcher and publishes each accepted configuration.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use libdd_ffe::cdn::{ApplyError, CdnConfig, CdnEndpoint, CdnFetcher, ConfigurationSink};
use libdd_ffe::rules_based::Configuration;
use libdd_shared_runtime::{BasicRuntime, SharedRuntime, Worker};
use tokio_util::sync::CancellationToken;

use super::state::FlagsState;
use crate::core::configuration::Config;

/// The CDN delivers one configuration, published under this fixed path.
const AGENTLESS_PATH: &str = "agentless";

struct StateSink(Arc<FlagsState>);

impl ConfigurationSink for StateSink {
    fn apply(&self, configuration: Configuration) -> Result<(), ApplyError> {
        self.0.apply(AGENTLESS_PATH, Arc::new(configuration));
        Ok(())
    }
}

pub(crate) struct AgentlessSource {
    fetcher: CdnFetcher<StateSink>,
}

impl fmt::Debug for AgentlessSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentlessSource").finish_non_exhaustive()
    }
}

impl AgentlessSource {
    /// Starts polling on the tracer runtime.
    pub(crate) fn start(
        config: &Config,
        state: Arc<FlagsState>,
        runtime: &Arc<BasicRuntime>,
    ) -> Result<(), String> {
        let endpoint = match config.feature_flags_agentless_base_url() {
            Some(url) => CdnEndpoint::custom(url),
            None => {
                let api_key = config
                    .api_key()
                    .ok_or("DD_API_KEY is required for agentless flag delivery")?;
                CdnEndpoint::managed(config.site(), config.env().unwrap_or_default(), api_key)
            }
        }
        .map_err(|e| format!("invalid flag configuration endpoint: {e}"))?;
        let cdn_config = CdnConfig {
            endpoint,
            poll_interval: config.feature_flags_agentless_poll_interval(),
            request_timeout: config.feature_flags_agentless_request_timeout(),
            language: config.language().to_string(),
            version: config.tracer_version().to_string(),
            service: Some(config.service().to_string()),
        };
        let fetcher = CdnFetcher::new(cdn_config, StateSink(state))
            .map_err(|e| format!("invalid agentless configuration: {e}"))?;
        runtime
            .spawn_worker(Self { fetcher }, false)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Worker for AgentlessSource {
    async fn run(&mut self) {}

    /// The fetcher polls in a loop. Running it in `trigger`, the worker's
    /// cancellation point, lets runtime shutdown and fork stop it at any time.
    async fn trigger(&mut self) {
        self.fetcher.run(CancellationToken::new()).await;
    }
}
