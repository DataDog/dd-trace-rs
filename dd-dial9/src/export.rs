// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Upload-target and profile-tag data for the Datadog uploader.

use anyhow::Context as _;
use http::Uri;
use libdd_common::Endpoint as DatadogEndpoint;
use libdd_common::tag::Tag;
use libdd_profiling::exporter::config;

/// The default local Datadog Agent base URL, used by the builders when no [`Endpoint`] is set:
/// `http://127.0.0.1:8126` (the default endpoint for a local agent)
pub const DEFAULT_AGENT_URL: &str = "http://127.0.0.1:8126";

/// The upload target for sealed-segment profiles.
///
/// The [`Debug`] implementation redacts the agentless `api_key`, so logging an endpoint (or a
/// [`Dial9UploaderBuilder`](crate::Dial9UploaderBuilder) holding one) never leaks the credential.
#[derive(Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// A Datadog Agent running at this base URL (without the `/profiling/v1/input`), e.g.
    /// `http://127.0.0.1:8126`.
    Agent {
        /// The agent's base URL.
        url: String,
    },
    /// POST agentless, straight to the profiling intake of `site`, authenticating with `api_key`.
    Agentless {
        /// The Datadog site to post to, e.g. `datadoghq.com` or `us5.datadoghq.com`.
        site: String,
        /// The Datadog API key the intake authenticates.
        ///
        /// Never rendered by [`Debug`] (see the enum-level documentation).
        api_key: String,
    },
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Agent { url } => f.debug_struct("Agent").field("url", url).finish(),
            Self::Agentless { site, .. } => f
                .debug_struct("Agentless")
                .field("site", site)
                .field("api_key", &"[redacted]")
                .finish(),
        }
    }
}

/// Everything needed to build a Datadog
/// [`ProfileExporter`](libdd_profiling::exporter::ProfileExporter): a fully-built upload target,
/// the profile tags, and the timeline family.
///
/// A config is a bare struct and is assumed to hold reasonable values. Validation is done ahead of
/// [UploaderConfig] construction, typically in builders.
pub(crate) struct UploaderConfig {
    /// The upload target, already parsed into a libdatadog endpoint.
    pub(crate) endpoint: EndpointSpec,
    /// The profile tags stamped onto every upload (service, env, version, language, …).
    pub(crate) tags: Vec<Tag>,
    /// The timeline family the backend collates this converter's samples under.
    pub(crate) family: String,
}

/// The upload target, in parsed form, ready to be handed to
/// [`ProfileExporter::new`](libdd_profiling::exporter::ProfileExporter::new).
pub(crate) enum EndpointSpec {
    /// POST to a Datadog Agent at the parsed URL (without the `/profiling/v1/input`).
    Agent(DatadogEndpoint),
    /// POST straight to the profiling intake (`https://intake.profile.{site}/api/v2/profile`),
    /// authenticating with the API key held inside the endpoint.
    Agentless(DatadogEndpoint),
}

impl EndpointSpec {
    /// Builds the agent target for `uri` (the agent's base URL).
    pub(crate) fn agent(uri: Uri) -> anyhow::Result<Self> {
        Ok(Self::Agent(
            config::agent(uri).context("building agent upload endpoint")?,
        ))
    }

    /// Validates and builds the agentless target for `site`, authenticating with `api_key`.
    ///
    /// Fails when either value is empty or when the composed intake URL does not parse (e.g. the
    /// site contains a path, scheme, or whitespace).
    pub(crate) fn agentless(site: String, api_key: String) -> anyhow::Result<Self> {
        anyhow::ensure!(!site.is_empty(), "agentless `site` must not be empty");
        anyhow::ensure!(!api_key.is_empty(), "agentless `api_key` must not be empty");
        let endpoint = config::agentless(&site, api_key)
            .with_context(|| format!("invalid agentless site {site:?}"))?;
        Ok(Self::Agentless(endpoint))
    }
}
