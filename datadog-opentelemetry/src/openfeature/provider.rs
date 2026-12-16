// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use libdd_ffe::rules_based::{
    now, Assignment, AssignmentReason, AssignmentValue, Attribute, EvaluationContext as FfeContext,
    EvaluationError as FfeError, ExpectedFlagType, FeatureValue, Str,
};
use libdd_ffe::telemetry::exposures::FfeExposure;
use open_feature::provider::{
    FeatureProvider, ProviderMetadata, ProviderStatus, ResolutionDetails,
};
use open_feature::{
    EvaluationContext, EvaluationContextFieldValue, EvaluationError, EvaluationErrorCode,
    EvaluationReason, EvaluationResult, FlagMetadata, StructValue, Value,
};

use super::metrics::{self, EvaluationOutcome};
use super::state::FlagsState;

/// Name reported in the OpenFeature provider metadata, as in the other Datadog SDKs.
const PROVIDER_NAME: &str = "Datadog";

/// Flag metadata key carrying the selected split's serial id.
pub const SPLIT_SERIAL_ID_METADATA_KEY: &str = "__dd_split_serial_id";
/// Flag metadata key carrying the matched allocation.
pub const ALLOCATION_KEY_METADATA_KEY: &str = "__dd_allocation_key";
/// Flag metadata key carrying whether the evaluation is logged as an exposure.
pub const DO_LOG_METADATA_KEY: &str = "__dd_do_log";

/// Error code returned when the flag is disabled. The caller default applies.
///
/// OpenFeature for Rust does not give providers the caller default, so a
/// disabled flag is reported as an error and the caller falls back to its
/// default, like any other error.
pub const FLAG_DISABLED_ERROR_CODE: &str = "FLAG_DISABLED";
/// Error code returned when the matched allocation serves no value. The caller default applies.
pub const DEFAULT_VALUE_ERROR_CODE: &str = "DEFAULT";

/// Datadog Feature Flags OpenFeature provider.
///
/// Flag configurations arrive from the Datadog Agent through Remote Config and
/// are evaluated in process. Exposures and evaluation metrics are reported to
/// Datadog.
///
/// Initialize the tracer with `DD_EXPERIMENTAL_FLAGGING_PROVIDER_ENABLED=true`
/// before registering the provider:
///
/// ```no_run
/// use datadog_opentelemetry::openfeature::{open_feature, DatadogProvider};
///
/// # async fn run() {
/// let _tracer = datadog_opentelemetry::tracing().init();
///
/// let mut api = open_feature::OpenFeature::singleton_mut().await;
/// api.set_provider(DatadogProvider::new()).await;
/// let client = api.create_client();
/// drop(api);
///
/// let enabled = client
///     .get_bool_value("my-flag", None, None)
///     .await
///     .unwrap_or(false);
/// # }
/// ```
///
/// Until the first configuration arrives, evaluations fail with
/// `PROVIDER_NOT_READY` and the caller default applies. To wait for it, call
/// [`DatadogProvider::wait_until_ready`] before registering the provider.
/// `initialize` does not wait: OpenFeature for Rust holds its provider
/// registry lock during `initialize`, which would block every evaluation.
pub struct DatadogProvider {
    state: Arc<FlagsState>,
    metadata: ProviderMetadata,
}

impl fmt::Debug for DatadogProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatadogProvider")
            .field("status", &FeatureProvider::status(self))
            .finish_non_exhaustive()
    }
}

impl Default for DatadogProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl DatadogProvider {
    /// Creates a provider that reads the flag configuration delivered to the tracer.
    pub fn new() -> Self {
        Self::with_state(FlagsState::global())
    }

    pub(crate) fn with_state(state: Arc<FlagsState>) -> Self {
        Self {
            state,
            metadata: ProviderMetadata::new(PROVIDER_NAME),
        }
    }

    /// Waits for the first flag configuration, up to
    /// `DD_EXPERIMENTAL_FLAGGING_PROVIDER_INITIALIZATION_TIMEOUT_MS`
    /// (default 10 seconds). Returns whether a configuration is available.
    ///
    /// Returns `false` at once when no configuration can arrive, because the
    /// tracer is not initialized or feature flags are disabled.
    pub async fn wait_until_ready(&self) -> bool {
        self.state.delivery_active()
            && self
                .state
                .wait_for_configuration(self.state.initialization_timeout())
                .await
    }

    fn evaluate<T>(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
        expected: ExpectedFlagType,
        convert: impl FnOnce(&AssignmentValue) -> Option<T>,
    ) -> EvaluationResult<ResolutionDetails<T>> {
        let subject = to_ffe_context(context);
        let Some(snapshot) = self.state.current() else {
            metrics::record(flag_key, EvaluationOutcome::error("provider_not_ready"));
            return Err(error(
                EvaluationErrorCode::ProviderNotReady,
                "flag configuration has not been received",
            ));
        };
        let assignment = match snapshot
            .configuration
            .eval_flag(flag_key, &subject, expected, now())
        {
            Ok(assignment) => assignment,
            Err(e) => {
                let (outcome, err) = map_error(&e);
                metrics::record(flag_key, outcome);
                return Err(err);
            }
        };
        let Some(value) = convert(&assignment.value) else {
            metrics::record(flag_key, EvaluationOutcome::error("type_mismatch"));
            return Err(error(
                EvaluationErrorCode::TypeMismatch,
                "flag value has an unexpected type",
            ));
        };
        metrics::record(flag_key, EvaluationOutcome::assigned(&assignment));
        if assignment.do_log {
            self.state
                .exposures()
                .push(exposure(flag_key, &subject, context, &assignment));
        }
        Ok(resolution(value, &assignment))
    }
}

#[async_trait]
impl FeatureProvider for DatadogProvider {
    fn status(&self) -> ProviderStatus {
        if self.state.current().is_some() {
            ProviderStatus::Ready
        } else if self.state.delivery_active() {
            ProviderStatus::NotReady
        } else {
            ProviderStatus::Error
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
        self.evaluate(flag_key, context, ExpectedFlagType::Boolean, |v| {
            v.as_boolean()
        })
    }

    async fn resolve_int_value(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<i64>> {
        self.evaluate(flag_key, context, ExpectedFlagType::Integer, |v| {
            v.as_integer()
        })
    }

    async fn resolve_float_value(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<f64>> {
        // Integer flags can be read as floats, as in the other SDKs.
        self.evaluate(flag_key, context, ExpectedFlagType::Number, |v| {
            v.as_float().or_else(|| v.as_integer().map(|i| i as f64))
        })
    }

    async fn resolve_string_value(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<String>> {
        self.evaluate(flag_key, context, ExpectedFlagType::String, |v| {
            v.as_str().map(str::to_owned)
        })
    }

    async fn resolve_struct_value(
        &self,
        flag_key: &str,
        context: &EvaluationContext,
    ) -> EvaluationResult<ResolutionDetails<StructValue>> {
        self.evaluate(
            flag_key,
            context,
            ExpectedFlagType::Object,
            |v| match json_to_value(v.as_json()?)? {
                Value::Struct(s) => Some(s),
                _ => None,
            },
        )
    }
}

/// Builds the libdd-ffe subject. Nested structures are not supported as
/// targeting attributes and are ignored, as in the other SDKs.
fn to_ffe_context(context: &EvaluationContext) -> FfeContext {
    let attributes = context
        .custom_fields
        .iter()
        .filter_map(|(name, value)| Some((Str::from(name.as_str()), to_attribute(value)?)))
        .collect::<HashMap<_, _>>();
    FfeContext::new(
        context.targeting_key.as_deref().map(Str::from),
        Arc::new(attributes),
    )
}

fn to_attribute(value: &EvaluationContextFieldValue) -> Option<Attribute> {
    match value {
        EvaluationContextFieldValue::Bool(b) => Some(Attribute::from(*b)),
        EvaluationContextFieldValue::Int(i) => Some(Attribute::from(*i as f64)),
        EvaluationContextFieldValue::Float(f) => Some(Attribute::from(*f)),
        EvaluationContextFieldValue::String(s) => Some(Attribute::from(s.as_str())),
        EvaluationContextFieldValue::DateTime(_) | EvaluationContextFieldValue::Struct(_) => None,
    }
}

fn resolution<T>(value: T, assignment: &Assignment) -> ResolutionDetails<T> {
    let mut metadata = FlagMetadata::default();
    metadata.add_value(
        ALLOCATION_KEY_METADATA_KEY,
        assignment.allocation_key.as_str(),
    );
    metadata.add_value(DO_LOG_METADATA_KEY, assignment.do_log);
    if let Some(serial_id) = assignment.serial_id {
        metadata.add_value(SPLIT_SERIAL_ID_METADATA_KEY, i64::from(serial_id));
    }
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

/// Maps a libdd-ffe failure to the OpenFeature error and the metric outcome.
fn map_error(e: &FfeError) -> (EvaluationOutcome, EvaluationError) {
    let (code, outcome) = match e {
        FfeError::FlagDisabled => (
            EvaluationErrorCode::General(FLAG_DISABLED_ERROR_CODE.into()),
            EvaluationOutcome::reason("disabled"),
        ),
        FfeError::DefaultAllocationNull => (
            EvaluationErrorCode::General(DEFAULT_VALUE_ERROR_CODE.into()),
            EvaluationOutcome::reason("default"),
        ),
        FfeError::TypeMismatch { .. } => (
            EvaluationErrorCode::TypeMismatch,
            EvaluationOutcome::error("type_mismatch"),
        ),
        FfeError::ConfigurationParseError | FfeError::FlagConfigurationInvalid => (
            EvaluationErrorCode::ParseError,
            EvaluationOutcome::error("parse_error"),
        ),
        FfeError::ConfigurationMissing => (
            EvaluationErrorCode::ProviderNotReady,
            EvaluationOutcome::error("provider_not_ready"),
        ),
        FfeError::FlagUnrecognizedOrDisabled => (
            EvaluationErrorCode::FlagNotFound,
            EvaluationOutcome::error("flag_not_found"),
        ),
        FfeError::TargetingKeyMissing => (
            EvaluationErrorCode::TargetingKeyMissing,
            EvaluationOutcome::error("targeting_key_missing"),
        ),
        FfeError::InvalidContext => (
            EvaluationErrorCode::InvalidContext,
            EvaluationOutcome::error("invalid_context"),
        ),
        _ => (
            EvaluationErrorCode::General("GENERAL".into()),
            EvaluationOutcome::error("general"),
        ),
    };
    (outcome, error(code, e.to_string()))
}

fn exposure(
    flag_key: &str,
    subject: &FfeContext,
    context: &EvaluationContext,
    assignment: &Assignment,
) -> FfeExposure {
    FfeExposure {
        timestamp_ms: unix_millis(),
        flag_key: flag_key.to_owned(),
        subject_id: subject
            .targeting_key()
            .map(|k| k.to_string())
            .unwrap_or_default(),
        subject_attributes_json: subject_attributes_json(context),
        allocation_key: assignment.allocation_key.to_string(),
        variant: assignment.variation_key.to_string(),
        serial_id: assignment.serial_id,
        features_json: exposure_features_json(assignment),
    }
}

fn subject_attributes_json(context: &EvaluationContext) -> String {
    let attributes = context
        .custom_fields
        .iter()
        .filter_map(|(name, value)| {
            let value = match value {
                EvaluationContextFieldValue::Bool(b) => serde_json::Value::from(*b),
                EvaluationContextFieldValue::Int(i) => serde_json::Value::from(*i),
                EvaluationContextFieldValue::Float(f) => serde_json::Value::from(*f),
                EvaluationContextFieldValue::String(s) => serde_json::Value::from(s.as_str()),
                _ => return None,
            };
            Some((name.clone(), value))
        })
        .collect::<serde_json::Map<_, _>>();
    serde_json::Value::Object(attributes).to_string()
}

/// Split features routed to the `exposures` destination.
fn exposure_features_json(assignment: &Assignment) -> String {
    let features = assignment
        .features_slice()
        .iter()
        .filter(|f| f.destinations.iter().any(|d| d.as_str() == "exposures"))
        .map(|f| {
            let value = match &f.value {
                FeatureValue::String(s) => serde_json::Value::from(s.as_str()),
                FeatureValue::Number(n) => serde_json::Value::from(*n),
                FeatureValue::Boolean(b) => serde_json::Value::from(*b),
            };
            (f.key.to_string(), value)
        })
        .collect::<serde_json::Map<_, _>>();
    if features.is_empty() {
        return String::new();
    }
    serde_json::Value::Object(features).to_string()
}

fn json_to_value(json: &serde_json::Value) -> Option<Value> {
    Some(match json {
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => Value::Int(i),
            None => Value::Float(n.as_f64()?),
        },
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(items) => {
            Value::Array(items.iter().filter_map(json_to_value).collect())
        }
        serde_json::Value::Object(fields) => Value::Struct(StructValue {
            fields: fields
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), json_to_value(v)?)))
                .collect(),
        }),
        serde_json::Value::Null => return None,
    })
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use libdd_ffe::rules_based::{Configuration, UniversalFlagConfig};

    const UFC: &str = r#"{
      "createdAt": "2024-04-17T19:40:53.716Z",
      "format": "SERVER",
      "environment": {"name": "test"},
      "flags": {
        "kill-switch": {
          "key": "kill-switch", "enabled": true, "variationType": "BOOLEAN",
          "variations": {"on": {"key": "on", "value": true}, "off": {"key": "off", "value": false}},
          "allocations": [{
            "key": "on-for-na", "doLog": true,
            "rules": [{"conditions": [{"attribute": "country", "operator": "ONE_OF", "value": ["US", "Canada"]}]}],
            "splits": [{"variationKey": "on", "shards": [], "serialId": 0}]
          }, {
            "key": "off-for-all", "doLog": false,
            "splits": [{"variationKey": "off", "shards": []}]
          }]
        },
        "disabled-flag": {
          "key": "disabled-flag", "enabled": false, "variationType": "INTEGER",
          "variations": {"one": {"key": "one", "value": 1}},
          "allocations": []
        },
        "count": {
          "key": "count", "enabled": true, "variationType": "INTEGER",
          "variations": {"three": {"key": "three", "value": 3}},
          "allocations": [{"key": "all", "doLog": false, "splits": [{"variationKey": "three", "shards": []}]}]
        }
      }
    }"#;

    fn provider() -> (DatadogProvider, Arc<FlagsState>) {
        let state = Arc::new(FlagsState::new());
        let ufc = UniversalFlagConfig::from_json(UFC.as_bytes().to_vec()).unwrap();
        state.apply("path", Arc::new(Configuration::from_server_response(ufc)));
        state.exposures().set_consumer_active(true);
        (DatadogProvider::with_state(Arc::clone(&state)), state)
    }

    fn context(key: &str, country: &str) -> EvaluationContext {
        EvaluationContext::default()
            .with_targeting_key(key)
            .with_custom_field("country", country)
    }

    #[tokio::test]
    async fn metadata_name_matches_other_sdks() {
        assert_eq!(provider().0.metadata().name, "Datadog");
    }

    fn configuration() -> Arc<Configuration> {
        let ufc = UniversalFlagConfig::from_json(UFC.as_bytes().to_vec()).unwrap();
        Arc::new(Configuration::from_server_response(ufc))
    }

    #[tokio::test]
    async fn initialization_times_out_and_evaluations_report_not_ready() {
        let state = Arc::new(FlagsState::new());
        state.set_delivery(true, 200);
        let provider = DatadogProvider::with_state(Arc::clone(&state));

        let started = Instant::now();
        assert!(!provider.wait_until_ready().await);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(200),
            "returned after {waited:?}"
        );
        assert!(waited < Duration::from_secs(2), "returned after {waited:?}");

        let err = provider
            .resolve_int_value("count", &context("alice", "US"))
            .await
            .unwrap_err();
        assert_eq!(err.code, EvaluationErrorCode::ProviderNotReady);
    }

    #[tokio::test]
    async fn evaluations_during_initialization_do_not_wait_for_configuration() {
        let state = Arc::new(FlagsState::new());
        state.set_delivery(true, 10_000);
        let provider = Arc::new(DatadogProvider::with_state(Arc::clone(&state)));
        let waiter = tokio::spawn({
            let provider = Arc::clone(&provider);
            async move { provider.wait_until_ready().await }
        });

        let mut evaluations = tokio::task::JoinSet::new();
        for i in 0..100 {
            let provider = Arc::clone(&provider);
            evaluations.spawn(async move {
                provider
                    .resolve_int_value("count", &context(&format!("user-{i}"), "US"))
                    .await
                    .map(|d| d.value)
            });
        }
        let started = Instant::now();
        while let Some(result) = evaluations.join_next().await {
            assert_eq!(
                result.unwrap().unwrap_err().code,
                EvaluationErrorCode::ProviderNotReady
            );
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(!waiter.is_finished());

        state.apply("path", configuration());
        assert!(tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap());
        let details = provider
            .resolve_int_value("count", &context("alice", "US"))
            .await
            .unwrap();
        assert_eq!(details.value, 3);
    }

    #[tokio::test]
    async fn targeting_match_returns_variant_metadata_and_exposure() {
        let (provider, state) = provider();
        let details = provider
            .resolve_bool_value("kill-switch", &context("alice", "US"))
            .await
            .unwrap();
        assert!(details.value);
        assert_eq!(details.variant.as_deref(), Some("on"));
        assert_eq!(details.reason, Some(EvaluationReason::TargetingMatch));
        let metadata = details.flag_metadata.unwrap().values;
        assert_eq!(
            metadata.get(SPLIT_SERIAL_ID_METADATA_KEY),
            Some(&open_feature::FlagMetadataValue::Int(0))
        );
        let exposures = state.exposures().drain();
        assert_eq!(exposures.len(), 1);
        assert_eq!(exposures[0].allocation_key, "on-for-na");
        assert_eq!(exposures[0].subject_id, "alice");
    }

    #[tokio::test]
    async fn do_log_false_records_no_exposure() {
        let (provider, state) = provider();
        let details = provider
            .resolve_bool_value("kill-switch", &context("bob", "FR"))
            .await
            .unwrap();
        assert!(!details.value);
        assert!(state.exposures().drain().is_empty());
    }

    #[tokio::test]
    async fn errors_map_to_open_feature_codes() {
        let (provider, _) = provider();
        let ctx = context("alice", "US");
        let code = |r: EvaluationResult<ResolutionDetails<String>>| r.unwrap_err().code;
        assert_eq!(
            code(provider.resolve_string_value("kill-switch", &ctx).await),
            EvaluationErrorCode::TypeMismatch
        );
        assert_eq!(
            code(provider.resolve_string_value("missing", &ctx).await),
            EvaluationErrorCode::FlagNotFound
        );
        let disabled = provider.resolve_int_value("disabled-flag", &ctx).await;
        assert_eq!(
            disabled.unwrap_err().code,
            EvaluationErrorCode::General(FLAG_DISABLED_ERROR_CODE.into())
        );
    }

    #[tokio::test]
    async fn integer_flag_resolves_as_float() {
        let (provider, _) = provider();
        let details = provider
            .resolve_float_value("count", &context("alice", "US"))
            .await
            .unwrap();
        assert_eq!(details.value, 3.0);
    }

    #[tokio::test]
    async fn not_ready_without_configuration() {
        let state = Arc::new(FlagsState::new());
        let provider = DatadogProvider::with_state(Arc::clone(&state));
        assert_eq!(provider.status(), ProviderStatus::Error);
        assert!(!provider.wait_until_ready().await);
        state.set_delivery(true, 10);
        assert_eq!(provider.status(), ProviderStatus::NotReady);
        assert!(!provider.wait_until_ready().await);
        let err = provider
            .resolve_bool_value("kill-switch", &context("alice", "US"))
            .await
            .unwrap_err();
        assert_eq!(err.code, EvaluationErrorCode::ProviderNotReady);
    }
}

/// What an application sees through a plain `open_feature::Client`, with no
/// mapping of the provider's error codes.
#[cfg(test)]
mod customer_tests {
    use super::*;
    use libdd_ffe::rules_based::{Configuration, UniversalFlagConfig};
    use open_feature::{EvaluationDetails, OpenFeature};

    const UFC: &str = r#"{
      "createdAt": "2024-04-17T19:40:53.716Z",
      "format": "SERVER",
      "environment": {"name": "test"},
      "flags": {
        "disabled-flag": {
          "key": "disabled-flag", "enabled": false, "variationType": "INTEGER",
          "variations": {"one": {"key": "one", "value": 1}},
          "allocations": []
        },
        "us-only": {
          "key": "us-only", "enabled": true, "variationType": "INTEGER",
          "variations": {"one": {"key": "one", "value": 1}},
          "allocations": [{
            "key": "us", "doLog": false,
            "rules": [{"conditions": [{"attribute": "country", "operator": "ONE_OF", "value": ["US"]}]}],
            "splits": [{"variationKey": "one", "shards": []}]
          }]
        },
        "string-flag": {
          "key": "string-flag", "enabled": true, "variationType": "STRING",
          "variations": {"a": {"key": "a", "value": "a"}},
          "allocations": [{"key": "all", "doLog": false, "splits": [{"variationKey": "a", "shards": []}]}]
        }
      }
    }"#;

    async fn client() -> open_feature::Client {
        let state = Arc::new(FlagsState::new());
        let ufc = UniversalFlagConfig::from_json(UFC.as_bytes().to_vec()).unwrap();
        state.apply("path", Arc::new(Configuration::from_server_response(ufc)));
        let mut api = OpenFeature::default();
        api.set_provider(DatadogProvider::with_state(state)).await;
        api.create_client()
    }

    /// The value and reason an application gets when it falls back to its
    /// own default on any `Err`, as OpenFeature 0.3 asks it to.
    fn with_default<T>(
        result: EvaluationResult<EvaluationDetails<T>>,
        default: T,
    ) -> (T, Option<EvaluationReason>, Option<EvaluationErrorCode>) {
        match result {
            Ok(details) => (details.value, details.reason, None),
            Err(e) => (default, None, Some(e.code)),
        }
    }

    // Known failure: OpenFeature 0.3 does not pass the caller default to
    // providers, so the provider reports these as errors and the application
    // sees no DISABLED or DEFAULT reason. Fixed by open-feature/rust-sdk#198.
    #[tokio::test]
    #[ignore = "needs open-feature/rust-sdk#198: providers cannot return the caller default"]
    async fn disabled_and_unmatched_flags_return_caller_default_with_reason() {
        let client = client().await;
        let ctx = EvaluationContext::default()
            .with_targeting_key("alice")
            .with_custom_field("country", "FR");

        let disabled = client
            .get_int_details("disabled-flag", Some(&ctx), None)
            .await;
        assert_eq!(
            with_default(disabled, 42),
            (42, Some(EvaluationReason::Disabled), None)
        );

        let unmatched = client.get_int_details("us-only", Some(&ctx), None).await;
        assert_eq!(
            with_default(unmatched, 42),
            (42, Some(EvaluationReason::Default), None)
        );
    }

    #[tokio::test]
    async fn type_mismatch_returns_caller_default_with_type_mismatch() {
        let client = client().await;
        let ctx = EvaluationContext::default().with_targeting_key("alice");
        let result = client
            .get_bool_details("string-flag", Some(&ctx), None)
            .await;
        assert_eq!(
            with_default(result, true),
            (true, None, Some(EvaluationErrorCode::TypeMismatch))
        );
    }
}
