// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! OpenFeature provider backed by the Datadog flag configuration.
//!
//! Evaluations run locally against the configuration delivered by Remote
//! Configuration (see [`FlagsState`]). They never block and never perform I/O;
//! exposures are pushed to an in-memory queue drained by the exposure writer.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use libdd_ffe::rules_based::{
    self as ffe, Assignment, AssignmentReason, AssignmentValue, Attribute,
    EvaluationError as FfeError, EvaluationOptions, FeatureValue, Str,
};
use libdd_ffe::telemetry::exposures::FfeExposure;
use libdd_ffe::ExpectedFlagType;
use open_feature::async_trait;
use open_feature::provider::{
    FeatureProvider, ProviderMetadata, ProviderStatus, ResolutionDetails,
};
use open_feature::{
    EvaluationContext, EvaluationContextFieldValue, EvaluationError, EvaluationErrorCode,
    EvaluationReason, EvaluationResult, FlagMetadata, StructValue, Value,
};

use super::state::FlagsState;

const PROVIDER_NAME: &str = "Datadog";
const ALLOCATION_KEY_METADATA: &str = "allocation_key";
/// Split feature destination that routes a feature to exposure events.
const EXPOSURE_DESTINATION: &str = "EXPOSURE";

/// OpenFeature provider that evaluates Datadog feature flags.
///
/// Flag configurations come from Remote Config, so the tracer must be
/// initialized before this provider is registered. If the tracer, Remote
/// Config or feature flags are disabled, `initialize` fails at once instead
/// of waiting for a configuration that cannot arrive. Before a configuration arrives,
/// evaluations fail with `PROVIDER_NOT_READY` and OpenFeature returns the
/// caller's default.
///
/// A flag that is disabled, or whose matched allocation serves `null`, is
/// reported to OpenFeature as an error with code `FLAG_DISABLED` or
/// `DEFAULT_ALLOCATION_NULL` respectively: the Rust OpenFeature SDK requires
/// a resolver to return a value or an error, and an error is the only way to
/// make it return the caller's default (other Datadog SDKs return the default
/// with reason `DISABLED`/`DEFAULT` and no error).
pub struct DatadogFlagsProvider {
    state: Arc<FlagsState>,
    metadata: ProviderMetadata,
    /// Whether `initialize` has completed. Once set, absence of a
    /// configuration is reported as `ProviderStatus::Error`.
    initialized: AtomicBool,
}

impl fmt::Debug for DatadogFlagsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatadogFlagsProvider")
            .field("metadata", &self.metadata)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl Default for DatadogFlagsProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl DatadogFlagsProvider {
    /// Creates a provider wired to the tracer's feature flag configuration.
    pub fn new() -> Self {
        Self::with_state(FlagsState::global())
    }

    pub(crate) fn with_state(state: Arc<FlagsState>) -> Self {
        Self {
            state,
            metadata: ProviderMetadata::new(PROVIDER_NAME),
            initialized: AtomicBool::new(false),
        }
    }

    /// Waits for a first configuration, unless none can be delivered.
    async fn wait_for_configuration(&self) -> bool {
        if self.state.load().is_some() {
            return true;
        }
        let settings = self.state.settings();
        if !settings.delivery_active {
            crate::dd_warn!(
                "Feature flags: no flag configuration can be delivered (tracer not initialized, \
                 or tracing, Remote Configuration or DD_FEATURE_FLAGS_ENABLED disabled); \
                 evaluations return their default values"
            );
            return false;
        }
        let timeout = settings.initialization_timeout;
        let ready = self.state.wait_for_configuration(timeout).await;
        if !ready {
            crate::dd_debug!(
                "Feature flags: no configuration received within {:?}; provider in error state",
                timeout
            );
        }
        ready
    }

    fn evaluate<T>(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
        expected: ExpectedFlagType,
        convert: fn(&AssignmentValue) -> Option<T>,
    ) -> EvaluationResult<ResolutionDetails<T>> {
        let guard = self.state.load();
        let snapshot = guard
            .as_ref()
            .ok_or_else(|| error(EvaluationErrorCode::ProviderNotReady, "no configuration"))?;
        let subject = Subject::from_context(context);
        let ffe_context = subject.to_ffe();
        let trace = snapshot.configuration.eval_flag_with_trace(
            flag_key,
            &ffe_context,
            expected,
            ffe::now(),
            EvaluationOptions::default(),
        );
        let assignment = trace.result.map_err(|e| map_error(&e))?;
        let value = convert(&assignment.value).ok_or_else(|| {
            error(
                EvaluationErrorCode::TypeMismatch,
                "assignment value does not match the requested type",
            )
        })?;
        // Prerequisites on the served assignment's path are exposed too, but
        // only once the caller actually receives the value.
        for record in &trace.evaluations {
            if let (true, Ok(dependency)) = (record.exposure_eligible, &record.result) {
                self.record_exposure(&record.flag_key, dependency, &subject);
            }
        }
        self.record_exposure(flag_key, &assignment, &subject);
        Ok(resolution(value, &assignment))
    }

    /// Queues an exposure when the assignment asks for one and a writer runs.
    /// The writer only runs when exposures are enabled.
    fn record_exposure(&self, flag_key: &str, assignment: &Assignment, subject: &Subject<'_>) {
        let queue = self.state.exposures();
        if !assignment.do_log || !queue.consumer_active() {
            return;
        }
        let exposure = FfeExposure {
            timestamp_ms: unix_millis(),
            flag_key: flag_key.to_string(),
            subject_id: subject.targeting_key.unwrap_or_default().to_string(),
            subject_attributes_json: String::new(),
            allocation_key: assignment.allocation_key.to_string(),
            variant: assignment.variation_key.to_string(),
            serial_id: assignment.serial_id,
            features_json: String::new(),
        };
        queue.push_with(exposure, |exposure| {
            exposure.subject_attributes_json =
                serde_json::to_string(&*subject.attributes).unwrap_or_else(|_| "{}".to_string());
            exposure.features_json = exposure_features_json(assignment);
        });
    }
}

#[async_trait]
impl FeatureProvider for DatadogFlagsProvider {
    async fn initialize(&mut self, _context: &EvaluationContext) {
        if self.wait_for_configuration().await {
            crate::dd_debug!("Feature flags: provider initialized with a configuration");
        }
        self.initialized.store(true, Ordering::Relaxed);
    }

    fn status(&self) -> ProviderStatus {
        if self.state.load().is_some() {
            ProviderStatus::Ready
        } else if self.initialized.load(Ordering::Relaxed) {
            ProviderStatus::Error
        } else {
            ProviderStatus::NotReady
        }
    }

    fn metadata(&self) -> &ProviderMetadata {
        &self.metadata
    }

    async fn resolve_bool_value(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<bool>> {
        self.evaluate(flag_key, context, ExpectedFlagType::Boolean, |v| match v {
            AssignmentValue::Boolean(b) => Some(*b),
            _ => None,
        })
    }

    async fn resolve_int_value(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<i64>> {
        self.evaluate(flag_key, context, ExpectedFlagType::Integer, |v| match v {
            AssignmentValue::Integer(i) => Some(*i),
            _ => None,
        })
    }

    async fn resolve_float_value(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<f64>> {
        self.evaluate(flag_key, context, ExpectedFlagType::Float, |v| match v {
            AssignmentValue::Float(f) => Some(*f),
            _ => None,
        })
    }

    async fn resolve_string_value(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<String>> {
        self.evaluate(flag_key, context, ExpectedFlagType::String, |v| match v {
            AssignmentValue::String(s) => Some(s.to_string()),
            _ => None,
        })
    }

    async fn resolve_struct_value(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<StructValue>> {
        self.evaluate(flag_key, context, ExpectedFlagType::Object, |v| match v {
            AssignmentValue::Json { value, .. } => match json_to_value(value)? {
                Value::Struct(s) => Some(s),
                _ => None,
            },
            _ => None,
        })
    }
}

/// The parts of an OpenFeature context the evaluator and exposures use.
struct Subject<'a> {
    targeting_key: Option<&'a str>,
    /// Only string, bool and numeric fields; everything else is dropped.
    attributes: Arc<HashMap<Str, Attribute>>,
}

impl<'a> Subject<'a> {
    fn from_context(context: &'a EvaluationContext) -> Self {
        let attributes = context
            .custom_fields
            .iter()
            .filter_map(|(key, value)| Some((Str::from(key.as_str()), attribute(value)?)))
            .collect();
        Self {
            targeting_key: context.targeting_key.as_deref(),
            attributes: Arc::new(attributes),
        }
    }

    fn to_ffe(&self) -> ffe::EvaluationContext {
        ffe::EvaluationContext::new(
            self.targeting_key.map(Str::from),
            Arc::clone(&self.attributes),
        )
    }
}

/// Converts a context field into an evaluator attribute. Structs and
/// datetimes are unsupported by the evaluator and are dropped.
fn attribute(value: &EvaluationContextFieldValue) -> Option<Attribute> {
    match value {
        EvaluationContextFieldValue::Bool(b) => Some(Attribute::from(*b)),
        // The evaluator models every number as f64.
        EvaluationContextFieldValue::Int(i) => Some(Attribute::from(*i as f64)),
        EvaluationContextFieldValue::Float(f) => Some(Attribute::from(*f)),
        EvaluationContextFieldValue::String(s) => Some(Attribute::from(s.as_str())),
        EvaluationContextFieldValue::DateTime(_) | EvaluationContextFieldValue::Struct(_) => None,
    }
}

fn resolution<T>(value: T, assignment: &Assignment) -> ResolutionDetails<T> {
    let mut metadata = FlagMetadata::default();
    metadata.add_value(
        ALLOCATION_KEY_METADATA,
        assignment.allocation_key.to_string(),
    );
    ResolutionDetails {
        value,
        variant: Some(assignment.variation_key.to_string()),
        reason: Some(reason(assignment.reason)),
        flag_metadata: Some(metadata),
    }
}

fn reason(reason: AssignmentReason) -> EvaluationReason {
    match reason {
        AssignmentReason::TargetingMatch => EvaluationReason::TargetingMatch,
        AssignmentReason::Split => EvaluationReason::Split,
        AssignmentReason::Static => EvaluationReason::Static,
        AssignmentReason::Default => EvaluationReason::Default,
    }
}

fn error(code: EvaluationErrorCode, message: impl Into<String>) -> EvaluationError {
    EvaluationError {
        code,
        message: Some(message.into()),
    }
}

fn map_error(err: &FfeError) -> EvaluationError {
    let code = match err {
        FfeError::TypeMismatch { .. } => EvaluationErrorCode::TypeMismatch,
        FfeError::ConfigurationParseError | FfeError::FlagConfigurationInvalid => {
            EvaluationErrorCode::ParseError
        }
        FfeError::ConfigurationMissing => EvaluationErrorCode::ProviderNotReady,
        FfeError::FlagUnrecognizedOrDisabled => EvaluationErrorCode::FlagNotFound,
        FfeError::TargetingKeyMissing => EvaluationErrorCode::TargetingKeyMissing,
        FfeError::InvalidContext => EvaluationErrorCode::InvalidContext,
        FfeError::FlagDisabled => EvaluationErrorCode::General("FLAG_DISABLED".to_string()),
        FfeError::DefaultAllocationNull => {
            EvaluationErrorCode::General("DEFAULT_ALLOCATION_NULL".to_string())
        }
        _ => EvaluationErrorCode::General("GENERAL".to_string()),
    };
    error(code, err.to_string())
}

/// Converts a JSON value to an OpenFeature value. `null` has no OpenFeature
/// counterpart, so null object fields and array items are omitted.
fn json_to_value(json: &serde_json::Value) -> Option<Value> {
    Some(match json {
        serde_json::Value::Null => return None,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => Value::Int(i),
            None => Value::Float(n.as_f64()?),
        },
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(items) => {
            Value::Array(items.iter().filter_map(json_to_value).collect())
        }
        serde_json::Value::Object(map) => Value::Struct(StructValue {
            fields: map
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), json_to_value(v)?)))
                .collect(),
        }),
    })
}

/// Canonical (sorted-key) JSON of the split features routed to exposures, or
/// an empty string when there are none.
fn exposure_features_json(assignment: &Assignment) -> String {
    let features: BTreeMap<&str, &FeatureValue> = assignment
        .features_slice()
        .iter()
        .filter(|f| f.destinations.iter().any(|d| &**d == EXPOSURE_DESTINATION))
        .map(|f| (&*f.key, &f.value))
        .collect();
    if features.is_empty() {
        return String::new();
    }
    serde_json::to_string(&features).unwrap_or_default()
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libdd_ffe::rules_based::{Configuration, UniversalFlagConfig};
    use serde::Deserialize;
    use std::time::Duration;

    use crate::feature_flags::state::FlagsSettings;

    const UFC: &str = include_str!("testdata/ufc-config.json");
    const DEPENDENT_UFC: &str = include_str!("testdata/dependent-flags-ufc-config.json");

    fn config(json: &str) -> Arc<Configuration> {
        let ufc = UniversalFlagConfig::from_json(json.as_bytes().to_vec()).expect("valid UFC");
        Arc::new(Configuration::from_server_response(ufc))
    }

    fn provider_with(json: &str) -> (DatadogFlagsProvider, Arc<FlagsState>) {
        let state = Arc::new(FlagsState::new());
        state.apply("path", config(json));
        (DatadogFlagsProvider::with_state(Arc::clone(&state)), state)
    }

    fn ctx(key: &str) -> EvaluationContext {
        EvaluationContext::default().with_targeting_key(key)
    }

    #[tokio::test]
    async fn metadata_name() {
        let p = DatadogFlagsProvider::with_state(Arc::new(FlagsState::new()));
        assert_eq!(p.metadata().name, "Datadog");
    }

    #[tokio::test]
    async fn not_ready_then_ready_then_recovery() {
        let state = Arc::new(FlagsState::new());
        state.set_settings(FlagsSettings {
            delivery_active: true,
            initialization_timeout: Duration::from_millis(20),
        });
        let mut p = DatadogFlagsProvider::with_state(Arc::clone(&state));
        assert_eq!(p.status(), ProviderStatus::NotReady);
        let err = p.resolve_bool_value("kill-switch", &ctx("a")).await;
        assert_eq!(err.unwrap_err().code, EvaluationErrorCode::ProviderNotReady);

        p.initialize(&EvaluationContext::default()).await;
        assert_eq!(p.status(), ProviderStatus::Error);

        // Late configuration recovers the provider.
        state.apply("path", config(UFC));
        assert_eq!(p.status(), ProviderStatus::Ready);
        assert!(p.resolve_bool_value("kill-switch", &ctx("a")).await.is_ok());

        // Removal returns to the error state.
        state.remove("path");
        assert_eq!(p.status(), ProviderStatus::Error);
    }

    #[tokio::test]
    async fn initialize_fails_fast_when_delivery_is_inactive() {
        let state = Arc::new(FlagsState::new());
        state.set_settings(FlagsSettings {
            delivery_active: false,
            initialization_timeout: Duration::from_secs(60),
        });
        let mut p = DatadogFlagsProvider::with_state(Arc::clone(&state));
        let started = std::time::Instant::now();
        p.initialize(&EvaluationContext::default()).await;
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(p.status(), ProviderStatus::Error);
    }

    #[tokio::test]
    async fn initialize_waits_for_late_configuration() {
        let state = Arc::new(FlagsState::new());
        state.set_settings(FlagsSettings {
            delivery_active: true,
            initialization_timeout: Duration::from_secs(5),
        });
        let mut p = DatadogFlagsProvider::with_state(Arc::clone(&state));
        let apply = {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                state.apply("path", config(UFC));
            })
        };
        p.initialize(&EvaluationContext::default()).await;
        apply.await.unwrap();
        assert_eq!(p.status(), ProviderStatus::Ready);
    }

    #[test]
    fn initialize_does_not_need_a_tokio_timer() {
        // `#[tokio::main]` enables timers, but other executors (or a Tokio
        // runtime built without `enable_time`) do not: initialization must not panic.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime");
        let state = Arc::new(FlagsState::new());
        state.set_settings(FlagsSettings {
            delivery_active: true,
            initialization_timeout: Duration::from_millis(20),
        });
        let mut p = DatadogFlagsProvider::with_state(Arc::clone(&state));
        runtime.block_on(p.initialize(&EvaluationContext::default()));
        assert_eq!(p.status(), ProviderStatus::Error);
    }

    #[tokio::test]
    async fn initialize_ready_with_configuration() {
        let (mut p, state) = provider_with(UFC);
        p.initialize(&EvaluationContext::default()).await;
        assert_eq!(p.status(), ProviderStatus::Ready);

        state.remove("path");
        assert_eq!(p.status(), ProviderStatus::Error);
    }

    #[tokio::test]
    async fn type_mismatch_and_not_found() {
        let (p, _s) = provider_with(UFC);
        let err = p.resolve_bool_value("integer-flag", &ctx("a")).await;
        assert_eq!(err.unwrap_err().code, EvaluationErrorCode::TypeMismatch);
        let err = p.resolve_string_value("nope", &ctx("a")).await;
        assert_eq!(err.unwrap_err().code, EvaluationErrorCode::FlagNotFound);
    }

    #[tokio::test]
    async fn disabled_flag_errors_so_sdk_uses_caller_default() {
        let (p, _s) = provider_with(UFC);
        let err = p
            .resolve_int_value("disabled_flag", &ctx("a"))
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            EvaluationErrorCode::General("FLAG_DISABLED".to_string())
        );
    }

    #[tokio::test]
    async fn resolution_details_carry_variant_reason_and_allocation() {
        let (p, _s) = provider_with(UFC);
        let ctx = ctx("alice")
            .with_custom_field("country", "US")
            .with_custom_field("email", "alice@mycompany.com");
        let d = p.resolve_int_value("integer-flag", &ctx).await.unwrap();
        assert_eq!(d.value, 3);
        assert_eq!(d.variant.as_deref(), Some("three"));
        assert_eq!(d.reason, Some(EvaluationReason::TargetingMatch));
        let meta = d.flag_metadata.unwrap();
        assert_eq!(
            meta.values.get("allocation_key"),
            Some(&open_feature::FlagMetadataValue::String(
                "targeted allocation".to_string()
            ))
        );
    }

    #[tokio::test]
    async fn unsupported_attributes_are_dropped() {
        let (p, _s) = provider_with(UFC);
        let ctx = ctx("alice")
            .with_custom_field("country", "US")
            .with_custom_field("blob", EvaluationContextFieldValue::new_struct(1_u8));
        // Would fail if the unsupported fields were not filtered out.
        let d = p.resolve_int_value("integer-flag", &ctx).await.unwrap();
        assert_eq!(d.value, 3);

        let subject = Subject::from_context(&ctx);
        let mut keys: Vec<_> = subject.attributes.keys().map(|k| k.to_string()).collect();
        keys.sort();
        assert_eq!(keys, ["country"]);
    }

    #[tokio::test]
    async fn struct_flag_converts_json() {
        let (p, _s) = provider_with(UFC);
        let d = p
            .resolve_struct_value("json-config-flag", &ctx("alice"))
            .await
            .unwrap();
        assert!(d.value.fields.contains_key("string"));
        assert!(matches!(d.value.fields.get("integer"), Some(Value::Int(1))));
        assert!(matches!(d.value.fields.get("float"), Some(Value::Float(_))));
    }

    #[test]
    fn json_conversion_drops_nulls_and_preserves_nested_values() {
        let v = serde_json::json!({"a": null, "b": [1, null, "x"], "c": {"d": true}});
        let Some(Value::Struct(s)) = json_to_value(&v) else {
            panic!("expected struct");
        };
        assert!(!s.fields.contains_key("a"));
        assert_eq!(
            s.fields.get("b"),
            Some(&Value::Array(vec![
                Value::Int(1),
                Value::String("x".into())
            ]))
        );
        assert_eq!(
            s.fields.get("c"),
            Some(&Value::Struct(StructValue {
                fields: [("d".to_string(), Value::Bool(true))].into_iter().collect(),
            }))
        );
        assert!(json_to_value(&serde_json::Value::Null).is_none());
        assert!(!matches!(
            json_to_value(&serde_json::json!([1, 2])),
            Some(Value::Struct(_))
        ));
    }

    #[tokio::test]
    async fn exposure_only_when_do_log_enabled_and_consumer_active() {
        let (p, state) = provider_with(UFC);
        let ctx = ctx("subject").with_custom_field("tier", "gold");

        // No consumer: nothing recorded.
        p.resolve_string_value("experiment-flag", &ctx)
            .await
            .unwrap();
        assert!(state.exposures().drain().is_empty());

        state.exposures().set_consumer_active(true);
        // doLog=false: nothing recorded.
        p.resolve_string_value("no-log-flag", &ctx).await.ok();
        assert!(state.exposures().drain().is_empty());

        p.resolve_string_value("experiment-flag", &ctx)
            .await
            .unwrap();
        let exposures = state.exposures().drain();
        assert_eq!(exposures.len(), 1);
        let e = &exposures[0];
        assert_eq!(e.flag_key, "experiment-flag");
        assert_eq!(e.subject_id, "subject");
        assert_eq!(e.variant, "treatment");
        assert_eq!(e.allocation_key, "experiment-allocation");
        assert_eq!(e.serial_id, Some(108));
        assert_eq!(e.subject_attributes_json, r#"{"tier":"gold"}"#);
        assert!(e.features_json.is_empty());

        // The same exposure is not recorded twice.
        p.resolve_string_value("experiment-flag", &ctx)
            .await
            .unwrap();
        assert!(state.exposures().drain().is_empty());
    }

    #[tokio::test]
    async fn type_mismatch_records_no_exposure() {
        let (p, state) = provider_with(DEPENDENT_UFC);
        state.exposures().set_consumer_active(true);
        let err = p
            .resolve_bool_value("dependent-direct-root", &ctx("s"))
            .await;
        assert!(err.is_err());
        assert!(state.exposures().drain().is_empty());
    }

    #[tokio::test]
    async fn exposure_includes_exposure_destined_features() {
        let (p, state) = provider_with(UFC);
        state.exposures().set_consumer_active(true);
        p.resolve_bool_value("split-features-destinations", &ctx("s"))
            .await
            .unwrap();
        let exposures = state.exposures().drain();
        assert_eq!(exposures.len(), 1);
        assert_eq!(
            exposures[0].features_json,
            r#"{"exposure.only":false,"holdout.assignment_group":"status_quo","shared":true}"#
        );
    }

    #[tokio::test]
    async fn dependency_exposures_are_recorded() {
        let (p, state) = provider_with(DEPENDENT_UFC);
        state.exposures().set_consumer_active(true);
        let d = p
            .resolve_string_value("dependent-direct-root", &ctx("s"))
            .await
            .unwrap();
        assert_eq!(d.value, "direct-match");
        let keys: Vec<_> = state
            .exposures()
            .drain()
            .into_iter()
            .map(|e| e.flag_key)
            .collect();
        assert_eq!(keys, ["dependent-leaf-on", "dependent-direct-root"]);
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Case {
        flag: String,
        variation_type: String,
        default_value: serde_json::Value,
        targeting_key: Option<String>,
        attributes: HashMap<String, serde_json::Value>,
        result: CaseResult,
    }

    #[derive(Deserialize)]
    struct CaseResult {
        value: serde_json::Value,
        reason: String,
    }

    fn case_context(case: &Case) -> EvaluationContext {
        let mut ctx = EvaluationContext {
            targeting_key: case.targeting_key.clone(),
            ..Default::default()
        };
        for (key, value) in &case.attributes {
            let field = match value {
                serde_json::Value::Bool(b) => EvaluationContextFieldValue::Bool(*b),
                serde_json::Value::String(s) => EvaluationContextFieldValue::String(s.clone()),
                serde_json::Value::Number(n) => match n.as_i64() {
                    Some(i) => EvaluationContextFieldValue::Int(i),
                    None => EvaluationContextFieldValue::Float(n.as_f64().unwrap_or_default()),
                },
                _ => continue,
            };
            ctx.add_custom_field(key.clone(), field);
        }
        ctx
    }

    /// Resolves a case; an error means the caller default applies.
    async fn resolve_case(p: &DatadogFlagsProvider, case: &Case) -> Option<serde_json::Value> {
        let ctx = case_context(case);
        let key = case.flag.as_str();
        match case.variation_type.as_str() {
            "BOOLEAN" => p
                .resolve_bool_value(key, &ctx)
                .await
                .ok()
                .map(|d| d.value.into()),
            "STRING" => p
                .resolve_string_value(key, &ctx)
                .await
                .ok()
                .map(|d| d.value.into()),
            "INTEGER" => p
                .resolve_int_value(key, &ctx)
                .await
                .ok()
                .map(|d| d.value.into()),
            "NUMERIC" => p
                .resolve_float_value(key, &ctx)
                .await
                .ok()
                .map(|d| d.value.into()),
            "JSON" => p
                .resolve_struct_value(key, &ctx)
                .await
                .ok()
                .map(|d| value_to_json(&Value::Struct(d.value))),
            other => panic!("unknown variation type {other}"),
        }
    }

    fn value_to_json(value: &Value) -> serde_json::Value {
        match value {
            Value::Bool(b) => (*b).into(),
            Value::Int(i) => (*i).into(),
            Value::Float(f) => (*f).into(),
            Value::String(s) => s.as_str().into(),
            Value::Array(a) => a.iter().map(value_to_json).collect(),
            Value::Struct(s) => s
                .fields
                .iter()
                .map(|(k, v)| (k.clone(), value_to_json(v)))
                .collect(),
        }
    }

    #[tokio::test]
    async fn system_test_data_cases() {
        let files = [
            include_str!("testdata/cases/test-case-integer-flag.json"),
            include_str!("testdata/cases/test-case-new-user-onboarding-flag.json"),
            include_str!("testdata/cases/test-case-kill-switch-flag.json"),
            include_str!("testdata/cases/test-case-numeric-flag.json"),
            include_str!("testdata/cases/test-case-boolean-one-of-matches.json"),
            include_str!("testdata/cases/test-json-config-flag.json"),
            include_str!("testdata/cases/test-case-disabled-flag.json"),
            include_str!("testdata/cases/test-flag-that-does-not-exist.json"),
            include_str!("testdata/cases/test-case-regex-flag.json"),
        ];
        let (p, _s) = provider_with(UFC);
        let mut total = 0;
        for file in files {
            let cases: Vec<Case> = serde_json::from_str(file).expect("cases parse");
            for case in cases {
                let resolved = resolve_case(&p, &case).await;
                let served = matches!(
                    case.result.reason.as_str(),
                    "TARGETING_MATCH" | "SPLIT" | "STATIC"
                );
                // Non-served results (default, disabled, error) fall back to
                // the caller default through an OpenFeature error.
                let actual = resolved.unwrap_or_else(|| case.default_value.clone());
                assert_eq!(actual, case.result.value, "flag {}", case.flag);
                if !served {
                    assert_eq!(case.result.value, case.default_value, "flag {}", case.flag);
                }
                total += 1;
            }
        }
        assert!(total > 50, "ran {total} cases");
    }
}
