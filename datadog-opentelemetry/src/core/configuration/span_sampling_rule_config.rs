// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Display;
use std::ops::Deref;
use std::str::FromStr;

use crate::configuration::sources::ConfigParser;

/// Configuration of a single span sampling rule, an element of `DD_SPAN_SAMPLING_RULES`. A span
/// matches the rule if it matches all its patterns.
//
// This is the public-facing type, converted to [`libdd_sampling::SpanSamplingRuleConfig`] when
// the sampler is built, so that a change of the libdd-sampling type doesn't change this API.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SpanSamplingRuleConfig {
    /// Glob pattern of the service name, any service if `None`. An empty pattern only matches
    /// an empty service.
    #[serde(default)]
    pub service: Option<String>,

    /// Glob pattern of the operation name, any name if `None`. An empty pattern only matches an
    /// empty name.
    #[serde(default)]
    pub name: Option<String>,

    /// Glob pattern of the resource name, any resource if `None`. An empty pattern only matches
    /// an empty resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,

    /// Glob patterns of tag values, by tag key: a span matches if it has all the tags, with
    /// matching values, like for a trace sampling rule.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub tags: HashMap<String, String>,

    /// The fraction of the matching spans to keep, from 0.0 to 1.0
    #[serde(default = "default_sample_rate")]
    pub sample_rate: f64,

    /// The maximum number of matching spans to keep per second, no limit if `None` or not
    /// positive
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_per_second: Option<f64>,
}

fn default_sample_rate() -> f64 {
    1.0
}

impl Default for SpanSamplingRuleConfig {
    /// A rule keeping every span, without limit
    fn default() -> Self {
        Self {
            service: None,
            name: None,
            resource: None,
            tags: HashMap::new(),
            sample_rate: default_sample_rate(),
            max_per_second: None,
        }
    }
}

impl From<SpanSamplingRuleConfig> for libdd_sampling::SpanSamplingRuleConfig {
    fn from(public: SpanSamplingRuleConfig) -> Self {
        Self {
            service: public.service,
            name: public.name,
            resource: public.resource,
            tags: public.tags,
            sample_rate: public.sample_rate,
            max_per_second: public.max_per_second,
        }
    }
}

/// `DD_SPAN_SAMPLING_RULES`: a JSON array of [`SpanSamplingRuleConfig`]
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct ParsedSpanSamplingRules {
    /// The rules, in the order they are applied
    pub(crate) rules: Vec<SpanSamplingRuleConfig>,
}

impl Deref for ParsedSpanSamplingRules {
    type Target = [SpanSamplingRuleConfig];

    fn deref(&self) -> &Self::Target {
        &self.rules
    }
}

impl ConfigParser for ParsedSpanSamplingRules {
    type Parsed = Self;
    type ParseError = serde_json::Error;

    fn parse(s: &str) -> Result<Self, Self::ParseError> {
        if s.trim().is_empty() {
            return Ok(Self::default());
        }
        // A rule must be an object: serde would also take the fields of a rule written as an
        // array, making `[[]]` a rule that keeps every span
        let _: Vec<serde_json::Map<String, serde_json::Value>> = serde_json::from_str(s)?;
        Ok(Self {
            rules: serde_json::from_str(s)?,
        })
    }
}

impl FromStr for ParsedSpanSamplingRules {
    type Err = <Self as ConfigParser>::ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Display for ParsedSpanSamplingRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            serde_json::to_string(&self.rules).unwrap_or_default()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The defaults are copied from libdd-sampling: check that they still match.
    #[test]
    fn test_defaults_match_libdd_sampling() {
        assert_eq!(
            libdd_sampling::SpanSamplingRuleConfig::from(SpanSamplingRuleConfig::default()),
            libdd_sampling::SpanSamplingRuleConfig::default()
        );

        for rules in [
            "[{}]",
            r#"[{"service":"web","max_per_second":5}]"#,
            r#"[{"name":"op","resource":"res","tags":{"team":"a"},"sample_rate":0.5}]"#,
        ] {
            let local: Vec<libdd_sampling::SpanSamplingRuleConfig> = rules
                .parse::<ParsedSpanSamplingRules>()
                .unwrap()
                .rules
                .into_iter()
                .map(Into::into)
                .collect();
            let libdd: libdd_sampling::ParsedSpanSamplingRules = rules.parse().unwrap();
            assert_eq!(local, libdd.rules, "{rules}");
        }
    }
}
