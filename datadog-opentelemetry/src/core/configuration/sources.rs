// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::{borrow::Cow, fmt::Display, str::FromStr};

use libdd_telemetry::data::ConfigurationOrigin;

use crate::dd_warn;

use super::supported_configurations::{is_alias_deprecated, SupportedConfigurations};

/// Source of a configuration value
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConfigSourceOrigin {
    Default = 1,
    Calculated = 2,
    EnvVar = 3,
    Code = 4,
    RemoteConfig = 5,
}

impl From<ConfigSourceOrigin> for ConfigurationOrigin {
    fn from(val: ConfigSourceOrigin) -> Self {
        match val {
            ConfigSourceOrigin::Default => ConfigurationOrigin::Default,
            ConfigSourceOrigin::Calculated => ConfigurationOrigin::Calculated,
            ConfigSourceOrigin::Code => ConfigurationOrigin::Code,
            ConfigSourceOrigin::EnvVar => ConfigurationOrigin::EnvVar,
            ConfigSourceOrigin::RemoteConfig => ConfigurationOrigin::RemoteConfig,
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct ConfigKey<T> {
    pub(crate) value: T,
    pub(crate) origin: ConfigSourceOrigin,
}

pub trait ConfigParser {
    type Parsed;
    type ParseError: Display;
    fn parse(cfg: &str) -> Result<Self::Parsed, Self::ParseError>;
}

/// Parses a boolean following the OpenTelemetry rules: only a case-insensitive `true` is true.
pub struct OtelBooleanFlag;

impl ConfigParser for OtelBooleanFlag {
    type Parsed = bool;

    type ParseError = String;

    fn parse(cfg: &str) -> Result<Self::Parsed, Self::ParseError> {
        if cfg.eq_ignore_ascii_case("true") {
            Ok(true)
        } else if cfg.is_empty() || cfg.eq_ignore_ascii_case("false") {
            Ok(false)
        } else {
            Err(format!("failed to parse configuration value {cfg} as an OpenTelemetry boolean. Allowed values are true/false, case-insensitive"))
        }
    }
}

pub struct BooleanFlag;

impl ConfigParser for BooleanFlag {
    type Parsed = bool;

    type ParseError = String;

    fn parse(cfg: &str) -> Result<Self::Parsed, Self::ParseError> {
        match cfg {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            v => Err(format!("failed to parse configuration value {v} as a boolean flag. Allowed values are true/false/1/0")),
        }
    }
}

macro_rules! impl_config_parser_from_str {
    ($type:ty) => {
        impl ConfigParser for $type {
            type Parsed = $type;

            type ParseError = <Self as FromStr>::Err;

            fn parse(cfg: &str) -> Result<Self::Parsed, Self::ParseError> {
                FromStr::from_str(cfg)
            }
        }
    };
}

impl_config_parser_from_str!(String);
impl_config_parser_from_str!(usize);
impl_config_parser_from_str!(f64);
impl_config_parser_from_str!(u32);
impl_config_parser_from_str!(i32);

/// Compose multiple sources of configuration together.
///
/// The higher precedence sources are the first ones in the list.
pub(crate) struct CompositeSource {
    sources: Vec<Box<dyn ConfigurationSource>>,
}

impl CompositeSource {
    pub fn add_source<C: ConfigurationSource + 'static>(&mut self, source: C) {
        self.sources.push(Box::new(source));
    }

    pub fn new() -> Self {
        CompositeSource {
            sources: Vec::new(),
        }
    }

    pub fn default_sources() -> Self {
        let mut sources = Self::new();
        sources.add_source(EnvSource);
        sources
    }
}

#[allow(unused)]
#[derive(Debug, PartialEq)]
pub(crate) struct CompositeParseError {
    desired_type: &'static str,
    error: Cow<'static, str>,
    value: String,
    origin: ConfigSourceOrigin,
}

#[derive(Debug, PartialEq)]
pub(crate) struct CompositeConfigSourceResult<T> {
    pub name: SupportedConfigurations,
    pub value: Option<ConfigKey<T>>,
    #[allow(unused)]
    // TODO: log errors in debug mode, and send them through telemetry
    pub errors: Vec<CompositeParseError>,
}

impl CompositeSource {
    pub fn get(&self, key: SupportedConfigurations) -> CompositeConfigSourceResult<String> {
        self.get_parse::<String>(key)
    }

    /// Get a value from the configuration sources
    ///
    /// This method will iterate over sources in order of precedence
    /// and return the first valid value found. If no value is found, it will return None.
    ///
    /// It will return all parsing errors encountered before finding a valid value, and associate
    /// them with the source they came from.
    pub fn get_parse<T: ConfigParser>(
        &self,
        name: SupportedConfigurations,
    ) -> CompositeConfigSourceResult<T::Parsed> {
        let desired_type = std::any::type_name::<T::Parsed>();
        let mut errors = Vec::new();
        for s in &self.sources {
            match s.get(name.as_str()).and_then(|value| {
                T::parse(&value).map_err(|e| ConfigSourceError::FailedParsing {
                    desired_type,
                    error: Cow::Owned(e.to_string()),
                    value,
                })
            }) {
                Ok(v) => {
                    if name.is_deprecated() {
                        dd_warn!("Configuration {} is deprecated and will be removed in the next major release.", name.as_str());
                    }
                    return CompositeConfigSourceResult {
                        name,
                        value: Some(ConfigKey {
                            value: v,
                            origin: s.origin(),
                        }),
                        errors,
                    };
                }
                Err(ConfigSourceError::Missing) => match s.get_alias_value(name).and_then(|value| {
                    T::parse(&value).map_err(|e| ConfigSourceError::FailedParsing {
                        desired_type,
                        error: Cow::Owned(e.to_string()),
                        value,
                    })
                }) {
                    Ok(v) => {
                        return CompositeConfigSourceResult {
                            name,
                            value: Some(ConfigKey {
                                value: v,
                                origin: s.origin(),
                            }),
                            errors,
                        };
                    }
                    Err(ConfigSourceError::Missing) => continue,
                    Err(ConfigSourceError::FailedParsing {
                        error,
                        value,
                        desired_type,
                    }) => {
                        errors.push(CompositeParseError {
                            desired_type,
                            error,
                            value,
                            origin: s.origin(),
                        });
                    }
                },
                Err(ConfigSourceError::FailedParsing {
                    error,
                    value,
                    desired_type,
                }) => {
                    errors.push(CompositeParseError {
                        desired_type,
                        error,
                        value,
                        origin: s.origin(),
                    });
                }
            }
        }
        CompositeConfigSourceResult {
            name,
            value: None,
            errors,
        }
    }
}

pub(crate) enum ConfigSourceError {
    Missing,
    FailedParsing {
        desired_type: &'static str,
        error: Cow<'static, str>,
        // String representation of the value we failed to parse
        value: String,
    },
}

type ConfigSourceResult<T> = Result<T, ConfigSourceError>;

/// Represent a source of configuration
///
/// Configuration
pub(crate) trait ConfigurationSource {
    fn origin(&self) -> ConfigSourceOrigin;

    fn get(&self, key: &'static str) -> ConfigSourceResult<String>;

    fn get_alias_value(&self, key: SupportedConfigurations) -> ConfigSourceResult<String> {
        for alias in key.aliases() {
            match self.get(alias) {
                Ok(value) => {
                    if is_alias_deprecated(alias) {
                        dd_warn!("Alias {} is deprecated, please use {} instead. This will be enforced in the next major release.", alias, key.as_str());
                    }
                    return Ok(value);
                }
                Err(ConfigSourceError::Missing) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(ConfigSourceError::Missing)
    }
}

pub(crate) struct EnvSource;

impl ConfigurationSource for EnvSource {
    fn origin(&self) -> ConfigSourceOrigin {
        ConfigSourceOrigin::EnvVar
    }

    fn get(&self, key: &'static str) -> ConfigSourceResult<String> {
        #[allow(clippy::disallowed_methods)]
        std::env::var(key).map_err(|_| ConfigSourceError::Missing)
    }
}

#[allow(unused)]
/// A source of configuration that is backed by a HashMap
/// This is used only for testing purposes
pub(crate) struct HashMapSource {
    map: std::collections::HashMap<String, String>,
    origin: ConfigSourceOrigin,
}

impl HashMapSource {
    #[allow(unused)]
    /// This is used only for testing purposes
    pub(crate) fn from_iter<U: ToString, V: ToString, T: IntoIterator<Item = (U, V)>>(
        map: T,
        origin: ConfigSourceOrigin,
    ) -> Self {
        HashMapSource {
            map: map
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            origin,
        }
    }
}

impl ConfigurationSource for HashMapSource {
    fn origin(&self) -> ConfigSourceOrigin {
        self.origin
    }

    fn get(&self, key: &'static str) -> ConfigSourceResult<String> {
        self.map.get(key).cloned().ok_or(ConfigSourceError::Missing)
    }
}

#[cfg(test)]
mod tests {

    use super::{
        CompositeConfigSourceResult, CompositeParseError, CompositeSource, ConfigSourceOrigin,
        HashMapSource,
    };
    use crate::configuration::sources::{BooleanFlag, ConfigParser};
    use crate::core::configuration::sources::ConfigKey;
    use crate::core::configuration::supported_configurations::SupportedConfigurations;

    #[test]
    fn test_composite_source_single_origin() {
        let mut source = CompositeSource::new();
        source.add_source(HashMapSource::from_iter(
            [("DD_SERVICE", "test-service"), ("DD_ENV", "test-env")],
            ConfigSourceOrigin::EnvVar,
        ));

        for (key, expected) in [
            (
                SupportedConfigurations::DD_SERVICE,
                CompositeConfigSourceResult {
                    name: SupportedConfigurations::DD_SERVICE,
                    value: Some(super::ConfigKey {
                        value: "test-service".to_string(),
                        origin: ConfigSourceOrigin::EnvVar,
                    }),
                    errors: vec![],
                },
            ),
            (
                SupportedConfigurations::DD_ENV,
                CompositeConfigSourceResult {
                    name: SupportedConfigurations::DD_ENV,
                    value: Some(super::ConfigKey {
                        value: "test-env".to_string(),
                        origin: ConfigSourceOrigin::EnvVar,
                    }),
                    errors: vec![],
                },
            ),
            (
                SupportedConfigurations::DD_VERSION,
                CompositeConfigSourceResult {
                    name: SupportedConfigurations::DD_VERSION,
                    value: None,
                    errors: vec![],
                },
            ),
        ] {
            let result = source.get(key);
            assert_eq!(result, expected, "Failed for key: {:?}", key.as_str());
        }
    }

    #[test]
    fn test_composite_source_aliases() {
        let mut source = CompositeSource::new();
        source.add_source(HashMapSource::from_iter(
            [("DD_NONEXISTANT_CONFIGURATION_ALIAS", "test-value")],
            ConfigSourceOrigin::EnvVar,
        ));

        let key = SupportedConfigurations::DD_NONEXISTANT_CONFIGURATION;
        let expected = CompositeConfigSourceResult {
            name: SupportedConfigurations::DD_NONEXISTANT_CONFIGURATION,
            value: Some(super::ConfigKey {
                value: "test-value".to_string(),
                origin: ConfigSourceOrigin::EnvVar,
            }),
            errors: vec![],
        };
        let result = source.get(key);
        assert_eq!(result, expected, "Failed for key: {:?}", key.as_str());
    }

    #[test]
    fn test_composite_priority_order() {
        let mut source = CompositeSource::new();
        source.add_source(HashMapSource::from_iter(
            [("DD_SERVICE", "test-service-env_var")],
            ConfigSourceOrigin::EnvVar,
        ));
        source.add_source(HashMapSource::from_iter(
            [
                ("DD_SERVICE", "test-service-default"),
                ("DD_ENV", "test-env-default"),
            ],
            ConfigSourceOrigin::Default,
        ));

        for (key, expected) in [
            (
                SupportedConfigurations::DD_SERVICE,
                CompositeConfigSourceResult {
                    name: SupportedConfigurations::DD_SERVICE,
                    value: Some(super::ConfigKey {
                        value: "test-service-env_var".to_string(),
                        origin: ConfigSourceOrigin::EnvVar,
                    }),
                    errors: vec![],
                },
            ),
            (
                SupportedConfigurations::DD_ENV,
                CompositeConfigSourceResult {
                    name: SupportedConfigurations::DD_ENV,
                    value: Some(super::ConfigKey {
                        value: "test-env-default".to_string(),
                        origin: ConfigSourceOrigin::Default,
                    }),
                    errors: vec![],
                },
            ),
            (
                SupportedConfigurations::DD_VERSION,
                CompositeConfigSourceResult {
                    name: SupportedConfigurations::DD_VERSION,
                    value: None,
                    errors: vec![],
                },
            ),
        ] {
            let result = source.get(key);
            assert_eq!(result, expected, "Failed for key: {:?}", key.as_str());
        }
    }

    #[test]
    fn test_composite_parse_error_collection() {
        let mut source = CompositeSource::new();
        source.add_source(HashMapSource::from_iter(
            [("DD_TRACE_ENABLED", "foo")],
            ConfigSourceOrigin::Code,
        ));
        source.add_source(HashMapSource::from_iter(
            [("DD_TRACE_ENABLED", "true")],
            ConfigSourceOrigin::EnvVar,
        ));
        source.add_source(HashMapSource::from_iter(
            [("DD_TRACE_ENABLED", "bar")],
            ConfigSourceOrigin::Default,
        ));

        let result: CompositeConfigSourceResult<bool> =
            source.get_parse::<BooleanFlag>(SupportedConfigurations::DD_TRACE_ENABLED);
        assert_eq!(
            result,
            CompositeConfigSourceResult {
                name: SupportedConfigurations::DD_TRACE_ENABLED,
                value: Some(ConfigKey {
                    value: true,
                    origin: ConfigSourceOrigin::EnvVar,
                }),
                errors: vec![CompositeParseError {
                    desired_type: "bool",
                    error: "failed to parse configuration value foo as a boolean flag. Allowed values are true/false/1/0".into(),
                    value: "foo".to_string(),
                    origin: ConfigSourceOrigin::Code,
                },],
            }
        )
    }

    #[test]
    #[allow(clippy::bool_assert_comparison)]
    fn test_parse_boolean_flag() {
        let mut source = CompositeSource::new();
        source.add_source(HashMapSource::from_iter(
            [("DD_TRACE_ENABLED", "0")],
            ConfigSourceOrigin::Code,
        ));
        source.add_source(HashMapSource::from_iter(
            [("DD_TRACE_STATS_COMPUTATION_ENABLED", "1")],
            ConfigSourceOrigin::EnvVar,
        ));
        let trace_enabled: CompositeConfigSourceResult<bool> =
            source.get_parse::<BooleanFlag>(SupportedConfigurations::DD_TRACE_ENABLED);
        assert_eq!(trace_enabled.value.expect("value found").value, false);
        let trace_stats_enabled: CompositeConfigSourceResult<bool> = source
            .get_parse::<BooleanFlag>(SupportedConfigurations::DD_TRACE_STATS_COMPUTATION_ENABLED);
        assert_eq!(trace_stats_enabled.value.expect("value found").value, true);
    }

    #[test]
    fn test_parse_complex_config() {
        #[derive(Debug, serde::Deserialize, PartialEq)]
        struct ComplexStruct {
            key: String,
        }
        #[derive(Debug, serde::Deserialize, PartialEq)]
        struct ComplexConfig(Vec<ComplexStruct>);

        let mut source = CompositeSource::new();
        source.add_source(HashMapSource::from_iter(
            [(
                "DD_COMPLEX_STRUCT",
                "[
                {\"key\": \"value\"},
                {\"key\": \"value2\"}
            ]",
            )],
            ConfigSourceOrigin::Code,
        ));

        impl ConfigParser for ComplexConfig {
            type Parsed = Self;
            type ParseError = String;

            fn parse(s: &str) -> Result<Self, Self::ParseError> {
                serde_json::from_str(s).map_err(|e| e.to_string())
            }
        }

        let result = source.get_parse::<ComplexConfig>(SupportedConfigurations::DD_COMPLEX_STRUCT);
        assert_eq!(
            result,
            CompositeConfigSourceResult {
                name: SupportedConfigurations::DD_COMPLEX_STRUCT,
                value: Some(ConfigKey {
                    value: ComplexConfig(vec![
                        ComplexStruct {
                            key: "value".to_string()
                        },
                        ComplexStruct {
                            key: "value2".to_string()
                        }
                    ]),
                    origin: ConfigSourceOrigin::Code,
                }),
                errors: vec![],
            }
        );
    }
}
