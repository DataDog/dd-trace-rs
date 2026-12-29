// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Datadog OTel Sampler

use opentelemetry::trace::{TraceContextExt, TraceState};
use opentelemetry_sdk::{trace::ShouldSample, Resource};
use std::{
    borrow::Cow,
    sync::{Arc, RwLock},
};

use libdd_sampling::OtelConsistentSampling;

use crate::{
    core::{
        configuration::Config, constants::SAMPLING_DECISION_MAKER_TAG_KEY,
        sampling::SamplingDecision,
    },
    propagation::{
        context::PropagationTags,
        tracecontext::{ot_extract_rv, ot_sanitize, ot_set_rv_th},
    },
    sampling::{DatadogSampler, OtelSamplingData, SamplingRule, SamplingRulesCallback},
    span_processor::{RegisterTracePropagationResult, TracePropagationData},
    text_map_propagator::{self, DatadogExtractData},
    TraceRegistry,
};

#[derive(Clone, Copy)]
enum OtDecision {
    Probability(OtelConsistentSampling),
    NonProbability,
    Inherited,
}

/// Resolves the outbound OTel `ot` member from the effective sampling decision.
fn resolve_outbound_ot(decision: OtDecision, inbound: Option<String>) -> Option<String> {
    match decision {
        OtDecision::Probability(ocs) => {
            ot_set_rv_th(inbound.as_deref(), Some(ocs.rv), Some(ocs.th))
        }
        OtDecision::NonProbability => inbound
            .as_deref()
            .and_then(|raw| ot_set_rv_th(Some(raw), ot_extract_rv(raw), None)),
        OtDecision::Inherited => inbound.as_deref().and_then(ot_sanitize),
    }
}

/// OpenTelemetry sampler implementation for Datadog tracing.
///
/// Implements the `ShouldSample` trait to make sampling decisions for traces based on
/// Datadog's sampling rules, rate limits, and service-based sampling rates.
#[derive(Debug, Clone)]
pub struct Sampler {
    sampler: DatadogSampler,
    resource: Arc<RwLock<Resource>>,
    trace_registry: Option<TraceRegistry>,
    cfg: Arc<Config>,
}

impl Sampler {
    /// Creates a new Datadog sampler.
    ///
    /// # Arguments
    ///
    /// * `cfg` - Configuration containing sampling rules and rate limits
    /// * `resource` - OpenTelemetry resource with service information
    /// * `trace_registry` - Optional trace registry for managing in-flight traces (None for
    ///   benchmarking)
    pub fn new(
        cfg: Arc<Config>,
        resource: Arc<RwLock<Resource>>,
        // This is an Option to allow benchmarking different parts of sampling
        trace_registry: Option<TraceRegistry>,
    ) -> Self {
        let rules = SamplingRule::from_configs(cfg.effective_initial_rules());
        let sampler = DatadogSampler::new(rules, cfg.trace_rate_limit());
        Self {
            cfg,
            sampler,
            resource,
            trace_registry,
        }
    }

    /// Returns a callback for processing agent responses.
    ///
    /// The callback updates service-based sampling rates based on the agent's response.
    pub fn on_agent_response(&self) -> Box<dyn for<'a> Fn(&'a str) + Send + Sync> {
        self.sampler.on_agent_response()
    }

    /// Get the callback for updating sampling rules
    pub fn on_rules_update(&self) -> SamplingRulesCallback {
        self.sampler.on_rules_update()
    }
}

impl ShouldSample for Sampler {
    fn should_sample(
        &self,
        parent_context: Option<&opentelemetry::Context>,
        trace_id: opentelemetry::trace::TraceId,
        name: &str,
        span_kind: &opentelemetry::trace::SpanKind,
        attributes: &[opentelemetry::KeyValue],
        _links: &[opentelemetry::trace::Link],
    ) -> opentelemetry_sdk::trace::SamplingResult {
        // If the library has been disabled, we make every span take a Drop decision
        // This way they will not store any data (attributes, name, errors, ...) and will not be
        // passed to span processors
        if !self.cfg.enabled() {
            return opentelemetry_sdk::trace::SamplingResult {
                decision: opentelemetry_sdk::trace::SamplingDecision::Drop,
                attributes: vec![],
                trace_state: TraceState::NONE,
            };
        }

        // If we have a deferred sampling decision on the parent span, we ignored the parent
        // sampling decision and let the sampler decide.
        let is_parent_deferred = parent_context
            .map(|c| {
                c.span().span_context().trace_flags() == text_map_propagator::TRACE_FLAG_DEFERRED
            })
            .unwrap_or(false);

        let is_parent_sampled = parent_context
            .filter(|c| !is_parent_deferred && c.has_active_span())
            .map(|c| c.span().span_context().trace_flags().is_sampled());

        let trace_id_u128 = u128::from_be_bytes(trace_id.to_bytes());

        let data = OtelSamplingData::new(
            is_parent_sampled,
            &trace_id,
            name,
            span_kind.clone(),
            attributes,
            self.resource.as_ref(),
        );
        let result = self.sampler.sample(&data);
        let trace_propagation_data = if let Some(trace_root_info) =
            result.get_trace_root_sampling_info()
        {
            let inbound_ot = parent_context
                .and_then(|c| c.get::<DatadogExtractData>())
                .and_then(|data| data.ot.clone());
            // If the parent was deferred, we try to merge propagation tags with what we extracted
            let (tags, origin) = if is_parent_deferred {
                if let Some(DatadogExtractData {
                    internal_tags,
                    origin,
                    ..
                }) = parent_context.and_then(|c| c.get())
                {
                    (Some((**internal_tags).clone()), origin.clone())
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
            let mechanism = trace_root_info.mechanism();
            let consistent_sampling = trace_root_info.otel_consistent_sampling(&trace_id_u128);
            let mut tags = tags.unwrap_or_else(|| PropagationTags::with_capacity(1));
            tags.insert(
                Cow::Borrowed(SAMPLING_DECISION_MAKER_TAG_KEY),
                mechanism.to_cow().into_owned(),
            );

            let ot_decision =
                consistent_sampling.map_or(OtDecision::NonProbability, OtDecision::Probability);
            Some(TracePropagationData {
                sampling_decision: SamplingDecision {
                    priority: Some(result.get_priority()),
                    mechanism: Some(mechanism),
                },
                origin,
                tags: Some(Arc::new(tags)),
                ot: resolve_outbound_ot(ot_decision, inbound_ot),
                inherited_ot: matches!(ot_decision, OtDecision::Inherited),
            })
        } else if let Some(remote_ctx) =
            parent_context.filter(|c| c.span().span_context().is_remote())
        {
            if let Some(DatadogExtractData {
                sampling,
                origin,
                internal_tags,
                ot,
                ..
            }) = remote_ctx.get()
            {
                let sampling_decision = SamplingDecision {
                    priority: sampling.priority,
                    mechanism: sampling.mechanism,
                };
                Some(TracePropagationData {
                    origin: origin.clone(),
                    sampling_decision,
                    tags: (!internal_tags.is_empty()).then(|| Arc::clone(internal_tags)),
                    ot: resolve_outbound_ot(OtDecision::Inherited, ot.clone()),
                    inherited_ot: ot.is_some(),
                })
            } else {
                None
            }
        } else {
            None
        };
        if let Some(trace_propagation_data) = trace_propagation_data {
            if let Some(trace_registry) = &self.trace_registry {
                match trace_registry.register_local_root_trace_propagation_data(
                    trace_id.to_bytes(),
                    trace_propagation_data,
                ) {
                    RegisterTracePropagationResult::Existing(sampling_decision) => {
                        return opentelemetry_sdk::trace::SamplingResult {
                            // If at this point the sampling decision is still None, we will
                            // end up sending the span to the agent without a sampling priority,
                            // which will later take a decision.
                            // So the span is marked as RecordAndSample because we treat it as such
                            decision: if sampling_decision.priority.is_none_or(|p| p.is_keep()) {
                                opentelemetry_sdk::trace::SamplingDecision::RecordAndSample
                            } else {
                                opentelemetry_sdk::trace::SamplingDecision::RecordOnly
                            },
                            attributes: Vec::new(),
                            trace_state: parent_context
                                .map(|c| c.span().span_context().trace_state().clone())
                                .unwrap_or_default(),
                        };
                    }
                    RegisterTracePropagationResult::New => {}
                }
            }
        }

        opentelemetry_sdk::trace::SamplingResult {
            decision: crate::sampling::otel_mappings::priority_to_otel_decision(
                result.get_priority(),
            ),
            attributes: result
                .to_dd_sampling_tags(&crate::sampling::OtelAttributeFactory)
                .unwrap_or_default(),
            trace_state: parent_context
                .map(|c| c.span().span_context().trace_state().clone())
                .unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::configuration::SamplingRuleConfig;
    use libdd_sampling::OtelConsistentSampling;
    use opentelemetry::{
        trace::{SpanContext, SpanKind, TraceId, TraceState},
        Context, KeyValue, SpanId, TraceFlags,
    };
    use opentelemetry_sdk::trace::{SamplingDecision, ShouldSample};
    use std::collections::HashMap;

    #[test]
    fn resolve_outbound_ot_covers_probability_non_probability_and_inherited() {
        let derived = OtelConsistentSampling {
            rv: 0xef284ace7a91e1,
            th: 0xe6666666666666,
        };
        let inbound_pair = "rv:1234567890abcd;th:0ccccccccccccd".to_string();
        let inbound_rv_only = "rv:1234567890abcd".to_string();

        assert_eq!(
            super::resolve_outbound_ot(
                OtDecision::Probability(derived),
                Some(inbound_pair.clone())
            ),
            Some("rv:ef284ace7a91e1;th:e6666666666666".to_string())
        );
        assert_eq!(
            super::resolve_outbound_ot(OtDecision::NonProbability, Some(inbound_pair)),
            Some("rv:1234567890abcd".to_string())
        );
        assert_eq!(
            super::resolve_outbound_ot(OtDecision::NonProbability, None),
            None
        );
        assert_eq!(
            super::resolve_outbound_ot(OtDecision::Inherited, Some(inbound_rv_only.clone())),
            Some(inbound_rv_only)
        );
        assert_eq!(
            super::resolve_outbound_ot(OtDecision::Inherited, None),
            None
        );
        assert_eq!(
            super::resolve_outbound_ot(
                OtDecision::Inherited,
                Some("rv:not-hex;th:invalid;future:value".to_string())
            ),
            Some("future:value".to_string())
        );
    }

    // restart/ignore: the inbound `ot` is dropped (DatadogExtractData.ot = None)
    // and the restarted root re-enters the local-root branch, so it emits its
    // own freshly-derived pair rather than forwarding the previous trace's.
    #[test]
    fn resolve_outbound_ot_restart_rederives() {
        let derived = OtelConsistentSampling {
            rv: 0xf0948a54d43b8e,
            th: 0xe6666666666666,
        };
        assert_eq!(
            super::resolve_outbound_ot(OtDecision::Probability(derived), None),
            Some("rv:f0948a54d43b8e;th:e6666666666666".to_string())
        );
    }

    #[test]
    fn sampled_local_root_registers_ot_probability_decision() {
        let config = Arc::new(
            Config::builder()
                .set_trace_sample_rate(0.1)
                .set_trace_rate_limit(10_000_000)
                .build(),
        );
        let registry = TraceRegistry::new(config.clone());
        let sampler = Sampler::new(
            config,
            Arc::new(RwLock::new(Resource::builder_empty().build())),
            Some(registry.clone()),
        );
        let trace_id = TraceId::from_bytes(1_u128.to_be_bytes());

        let parent = Context::new()
            .with_remote_span_context(SpanContext::new(
                trace_id,
                SpanId::from_bytes(1_u64.to_be_bytes()),
                text_map_propagator::TRACE_FLAG_DEFERRED,
                true,
                TraceState::NONE,
            ))
            .with_value(DatadogExtractData::default());
        sampler.should_sample(Some(&parent), trace_id, "test", &SpanKind::Server, &[], &[]);

        assert_eq!(
            registry
                .get_trace_propagation_data(trace_id.to_bytes())
                .and_then(|data| data.ot),
            Some("rv:f0948a54d43b8e;th:e6666666666668".to_string())
        );
    }

    #[test]
    fn test_create_sampler_with_sampling_rules() {
        // Build a fresh config to pick up the env var
        let config = Arc::new(
            Config::builder()
                .set_trace_sampling_rules(vec![SamplingRuleConfig {
                    sample_rate: 0.5,
                    service: Some("test-service".to_string()),
                    name: None,
                    resource: None,
                    tags: HashMap::new(),
                }])
                .build(),
        );

        let test_resource = Arc::new(RwLock::new(Resource::builder().build()));
        let sampler = Sampler::new(
            config.clone(),
            test_resource,
            Some(TraceRegistry::new(config)),
        );

        let trace_id_bytes = [1; 16];
        let trace_id = TraceId::from_bytes(trace_id_bytes);

        // Basic assertion: Check if the attributes added by the sampler are not empty,
        // implying some sampling logic (like adding priority tags) ran.
        assert!(
            !sampler
                .should_sample(None, trace_id, "test", &SpanKind::Client, &[], &[])
                .attributes
                .is_empty(),
            "Sampler should add attributes even if decision is complex"
        );
    }

    #[test]
    fn test_sampling_rule_matches_the_span_resource() {
        // Drops the traces whose root span has this resource
        let config = Arc::new(
            Config::builder()
                .set_trace_sampling_rules(vec![SamplingRuleConfig {
                    sample_rate: 0.0,
                    service: None,
                    name: None,
                    resource: Some("GET /users/{id}".to_string()),
                    tags: HashMap::new(),
                }])
                .build(),
        );
        let test_resource = Arc::new(RwLock::new(Resource::builder_empty().build()));
        let sampler = Sampler::new(
            config.clone(),
            test_resource,
            Some(TraceRegistry::new(config)),
        );
        // A new trace each time, as the decision of a known trace is reused
        let decision = |trace_id: u8, attributes: &[KeyValue]| {
            sampler
                .should_sample(
                    None,
                    TraceId::from_bytes([trace_id; 16]),
                    "get-user",
                    &SpanKind::Server,
                    attributes,
                    &[],
                )
                .decision
        };

        // Without a resource attribute, the resource is the span name, so the rule doesn't match
        assert_eq!(decision(1, &[]), SamplingDecision::RecordAndSample);

        // It matches the resource set through `resource.name` or `datadog.resource`
        for (trace_id, key) in [(2, "resource.name"), (3, "datadog.resource")] {
            assert_eq!(
                decision(trace_id, &[KeyValue::new(key, "GET /users/{id}")]),
                SamplingDecision::RecordOnly,
                "{key}"
            );
        }
    }

    #[test]
    fn test_sampling_rule_matches_the_datadog_service_and_name() {
        // Drops the traces whose root span has this service and operation name
        let config = Arc::new(
            Config::builder()
                .set_trace_sampling_rules(vec![SamplingRuleConfig {
                    sample_rate: 0.0,
                    service: Some("sqlite".to_string()),
                    name: Some("sqlite.query".to_string()),
                    resource: None,
                    tags: HashMap::new(),
                }])
                .build(),
        );
        let test_resource = Arc::new(RwLock::new(Resource::builder_empty().build()));
        let sampler = Sampler::new(
            config.clone(),
            test_resource,
            Some(TraceRegistry::new(config)),
        );
        let attributes = [
            KeyValue::new("datadog.service", "sqlite"),
            KeyValue::new("datadog.name", "sqlite.query"),
        ];

        let result = sampler.should_sample(
            None,
            TraceId::from_bytes([5; 16]),
            "query",
            &SpanKind::Client,
            &attributes,
            &[],
        );
        assert_eq!(result.decision, SamplingDecision::RecordOnly);
    }

    #[test]
    fn test_create_default_sampler() {
        // Create a default config (no rules, no specific rate limit)
        let config = Arc::new(Config::builder().build());

        let test_resource = Arc::new(RwLock::new(Resource::builder_empty().build()));
        let sampler = Sampler::new(
            config.clone(),
            test_resource,
            Some(TraceRegistry::new(config)),
        );

        let trace_id_bytes = [2; 16];
        let trace_id = TraceId::from_bytes(trace_id_bytes);

        // Verify the default sampler behavior
        let result = sampler.should_sample(None, trace_id, "test", &SpanKind::Client, &[], &[]);
        assert_eq!(
            result.decision,
            SamplingDecision::RecordAndSample,
            "Default sampler should record and sample by default"
        );
    }

    /// Without agent rates (never delivered in OTLP mode) and without a matching rule, the root
    /// is kept with the `Default` mechanism (`-0`), not `AGENT_RATE_BY_SERVICE` (`-1`).
    #[test]
    fn test_default_mechanism_without_agent_rates() {
        let config = Arc::new(Config::builder().build());
        let registry = TraceRegistry::new(config.clone());
        let sampler = Sampler::new(
            config,
            Arc::new(RwLock::new(Resource::builder_empty().build())),
            Some(registry.clone()),
        );
        let decision_maker = |trace_id: TraceId| {
            sampler.should_sample(None, trace_id, "test", &SpanKind::Server, &[], &[]);
            let data = registry
                .get_trace_propagation_data(trace_id.to_bytes())
                .unwrap();
            (
                data.sampling_decision.priority,
                data.tags.unwrap()[SAMPLING_DECISION_MAKER_TAG_KEY].clone(),
            )
        };

        let (priority, dm) = decision_maker(TraceId::from_bytes([3; 16]));
        assert_eq!(priority, Some(libdd_sampling::priority::AUTO_KEEP));
        assert_eq!(dm, "-0");
    }

    #[test]
    fn test_trace_state_propagation() {
        let config = Arc::new(Config::builder().build());

        let test_resource = Arc::new(RwLock::new(Resource::builder_empty().build()));
        let sampler = Sampler::new(
            config.clone(),
            test_resource,
            Some(TraceRegistry::new(config)),
        );

        let trace_id = TraceId::from_bytes([2; 16]);
        let span_id = SpanId::from_bytes([3; 8]);

        for is_sampled in [true, false] {
            let trace_state = TraceState::from_key_value([("test_key", "test_value")]).unwrap();
            let span_context = SpanContext::new(
                trace_id,
                span_id,
                if is_sampled {
                    TraceFlags::SAMPLED
                } else {
                    Default::default()
                },
                true,
                trace_state.clone(),
            );

            // Verify the sampler with a parent context
            let result = sampler.should_sample(
                Some(&Context::new().with_remote_span_context(span_context)),
                trace_id,
                "test",
                &SpanKind::Client,
                &[],
                &[],
            );
            assert_eq!(
                result.decision,
                if is_sampled {
                    SamplingDecision::RecordAndSample
                } else {
                    SamplingDecision::RecordOnly
                },
                "Sampler should respect parent context sampling decision"
            );
            assert_eq!(
                result.trace_state.header(),
                "test_key=test_value",
                "Sampler should propagate trace state from parent context"
            );
        }
    }
}
