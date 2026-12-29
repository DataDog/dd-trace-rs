// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::{borrow::Cow, fmt::Display, str::FromStr};

use libdd_telemetry::data::ConfigurationOrigin;

use crate::dd_warn;

use super::stable_config::StableConfigSource;
use super::supported_configurations::{is_alias_deprecated, SupportedConfigurations};

/// Source of a configuration value, by increasing precedence
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConfigSourceOrigin {
    Default = 1,
    Calculated = 2,
    LocalStableConfig = 3,
    EnvVar = 4,
    FleetStableConfig = 5,
    Code = 6,
    RemoteConfig = 7,
}

impl From<ConfigSourceOrigin> for ConfigurationOrigin {
    fn from(val: ConfigSourceOrigin) -> Self {
        match val {
            ConfigSourceOrigin::Default => ConfigurationOrigin::Default,
            ConfigSourceOrigin::Calculated => ConfigurationOrigin::Calculated,
            ConfigSourceOrigin::Code => ConfigurationOrigin::Code,
            ConfigSourceOrigin::LocalStableConfig => ConfigurationOrigin::LocalStableConfig,
            ConfigSourceOrigin::EnvVar => ConfigurationOrigin::EnvVar,
            ConfigSourceOrigin::FleetStableConfig => ConfigurationOrigin::FleetStableConfig,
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
        let (local, fleet) = StableConfigSource::from_files();
        Self::with_stable_config(local, EnvSource, fleet)
    }

    /// The fleet stable configuration, the environment, then the local stable configuration
    pub(crate) fn with_stable_config<C: ConfigurationSource + 'static>(
        local: StableConfigSource,
        env: C,
        fleet: StableConfigSource,
    ) -> Self {
        let mut sources = Self::new();
        sources.add_source(fleet);
        sources.add_source(env);
        sources.add_source(local);
        sources
    }

    /// The configuration id of the first source with this origin, e.g. the id of the fleet
    /// stable configuration
    pub fn config_id(&self, origin: ConfigSourceOrigin) -> Option<String> {
        self.sources
            .iter()
            .find(|s| s.origin() == origin)?
            .config_id()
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

/// The values of a configuration in every source that sets one, by decreasing precedence
#[derive(Debug, PartialEq)]
pub(crate) struct CompositeConfigSourceValues<T> {
    pub values: Vec<ConfigKey<T>>,
    /// The parsing errors of the sources above the value in use, or of all of them if there's
    /// none: these values were ignored
    pub errors: Vec<CompositeParseError>,
    /// The parsing errors of the sources below the value in use: these values were overridden
    pub overridden_errors: Vec<CompositeParseError>,
}

impl CompositeSource {
    /// The string value of every source that sets `name`, see [`Self::get_parse_all`]
    pub fn get_all(&self, name: SupportedConfigurations) -> CompositeConfigSourceValues<String> {
        self.get_parse_all::<String>(name)
    }

    /// Get the value of every source that sets `name`, by decreasing precedence, so that
    /// configuration telemetry reports each of them; the first one is the value in use.
    ///
    /// A value that fails to parse doesn't hide the values of the next sources: range checks
    /// belong in the parser, not in a transform applied after the lookup. The parsing errors are
    /// returned with the source they came from, apart from those below the value in use.
    pub fn get_parse_all<T: ConfigParser>(
        &self,
        name: SupportedConfigurations,
    ) -> CompositeConfigSourceValues<T::Parsed> {
        self.get_parse_all_keys::<T>(&[name], false)
    }

    /// Like [`Self::get_parse_all`], but a blank value is treated as missing
    pub fn get_parse_all_non_blank<T: ConfigParser>(
        &self,
        name: SupportedConfigurations,
    ) -> CompositeConfigSourceValues<T::Parsed> {
        self.get_parse_all_keys::<T>(&[name], true)
    }

    /// Like [`Self::get_parse_all_non_blank`], but with a `fallback` key, e.g. the OpenTelemetry
    /// key of a Datadog one. Each source gives the value of `name`, or else of `fallback`, so
    /// `name` only wins over `fallback` within one source.
    pub fn get_parse_all_non_blank_with_fallback<T: ConfigParser>(
        &self,
        name: SupportedConfigurations,
        fallback: SupportedConfigurations,
    ) -> CompositeConfigSourceValues<T::Parsed> {
        self.get_parse_all_keys::<T>(&[name, fallback], true)
    }

    /// The value of each source: the one of the first key it sets
    fn get_parse_all_keys<T: ConfigParser>(
        &self,
        keys: &[SupportedConfigurations],
        skip_blank: bool,
    ) -> CompositeConfigSourceValues<T::Parsed> {
        let mut all = CompositeConfigSourceValues {
            values: Vec::new(),
            errors: Vec::new(),
            overridden_errors: Vec::new(),
        };
        for s in &self.sources {
            let result = keys
                .iter()
                .map(|&key| Self::get_from_source::<T>(s.as_ref(), key, skip_blank))
                .find(|result| !matches!(result, Err(ConfigSourceError::Missing)));
            match result {
                Some(Ok(value)) => all.values.push(ConfigKey {
                    value,
                    origin: s.origin(),
                }),
                None | Some(Err(ConfigSourceError::Missing)) => {}
                Some(Err(ConfigSourceError::FailedParsing {
                    error,
                    value,
                    desired_type,
                })) => {
                    let errors = if all.values.is_empty() {
                        &mut all.errors
                    } else {
                        &mut all.overridden_errors
                    };
                    errors.push(CompositeParseError {
                        desired_type,
                        error,
                        value,
                        origin: s.origin(),
                    })
                }
            }
        }
        all
    }

    /// Like [`Self::get_parse_all`] for strings, but an empty value is treated as missing
    pub fn get_all_non_empty(
        &self,
        name: SupportedConfigurations,
    ) -> CompositeConfigSourceValues<String> {
        self.get_all_first_non_empty(&[name])
    }

    /// Like [`Self::get_all_non_empty`], but with a `fallback` key, e.g. the OpenTelemetry key of
    /// a Datadog one. Each source gives the value of `name`, or else of `fallback`, so `name` only
    /// wins over `fallback` within one source.
    pub fn get_all_non_empty_with_fallback(
        &self,
        name: SupportedConfigurations,
        fallback: SupportedConfigurations,
    ) -> CompositeConfigSourceValues<String> {
        self.get_all_first_non_empty(&[name, fallback])
    }

    /// The first non-empty value of `keys` in each source
    fn get_all_first_non_empty(
        &self,
        keys: &[SupportedConfigurations],
    ) -> CompositeConfigSourceValues<String> {
        let values = self
            .sources
            .iter()
            .filter_map(|s| {
                keys.iter()
                    .filter_map(|&key| Self::get_from_source::<String>(s.as_ref(), key, false).ok())
                    .find(|value| !value.is_empty())
                    .map(|value| ConfigKey {
                        value,
                        origin: s.origin(),
                    })
            })
            .collect();
        CompositeConfigSourceValues {
            values,
            errors: Vec::new(),
            overridden_errors: Vec::new(),
        }
    }

    /// The value of `name` in one source, from its own key or else from one of its aliases. With
    /// `skip_blank`, a blank value is treated as missing.
    fn get_from_source<T: ConfigParser>(
        source: &dyn ConfigurationSource,
        name: SupportedConfigurations,
        skip_blank: bool,
    ) -> ConfigSourceResult<T::Parsed> {
        let parse = |value: String| {
            if skip_blank && value.trim().is_empty() {
                return Err(ConfigSourceError::Missing);
            }
            T::parse(&value).map_err(|e| ConfigSourceError::FailedParsing {
                desired_type: std::any::type_name::<T::Parsed>(),
                error: Cow::Owned(e.to_string()),
                value,
            })
        };
        match source.get(name.as_str()).and_then(parse) {
            Ok(v) => {
                if name.is_deprecated() {
                    dd_warn!("Configuration {} is deprecated and will be removed in the next major release.", name.as_str());
                }
                Ok(v)
            }
            Err(ConfigSourceError::Missing) => source.get_alias_value(name).and_then(parse),
            Err(e) => Err(e),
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

pub(crate) type ConfigSourceResult<T> = Result<T, ConfigSourceError>;

/// Represent a source of configuration
///
/// Configuration
pub(crate) trait ConfigurationSource {
    fn origin(&self) -> ConfigSourceOrigin;

    /// The id of the configuration this source holds, if it has one
    fn config_id(&self) -> Option<String> {
        None
    }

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
        CompositeConfigSourceValues, CompositeParseError, CompositeSource, ConfigSourceOrigin,
        HashMapSource,
    };
    use crate::configuration::sources::{BooleanFlag, ConfigParser};
    use crate::core::configuration::sources::ConfigKey;
    use crate::core::configuration::supported_configurations::SupportedConfigurations;

    /// The value in use: the one of the source with the highest precedence
    fn in_use<T>(result: CompositeConfigSourceValues<T>) -> Option<ConfigKey<T>> {
        result.values.into_iter().next()
    }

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
                CompositeConfigSourceValues {
                    values: vec![super::ConfigKey {
                        value: "test-service".to_string(),
                        origin: ConfigSourceOrigin::EnvVar,
                    }],
                    errors: vec![],
                    overridden_errors: vec![],
                },
            ),
            (
                SupportedConfigurations::DD_ENV,
                CompositeConfigSourceValues {
                    values: vec![super::ConfigKey {
                        value: "test-env".to_string(),
                        origin: ConfigSourceOrigin::EnvVar,
                    }],
                    errors: vec![],
                    overridden_errors: vec![],
                },
            ),
            (
                SupportedConfigurations::DD_VERSION,
                CompositeConfigSourceValues {
                    values: vec![],
                    errors: vec![],
                    overridden_errors: vec![],
                },
            ),
        ] {
            let result = source.get_all(key);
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
        let expected = CompositeConfigSourceValues {
            values: vec![super::ConfigKey {
                value: "test-value".to_string(),
                origin: ConfigSourceOrigin::EnvVar,
            }],
            errors: vec![],
            overridden_errors: vec![],
        };
        let result = source.get_all(key);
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
                CompositeConfigSourceValues {
                    values: vec![
                        super::ConfigKey {
                            value: "test-service-env_var".to_string(),
                            origin: ConfigSourceOrigin::EnvVar,
                        },
                        super::ConfigKey {
                            value: "test-service-default".to_string(),
                            origin: ConfigSourceOrigin::Default,
                        },
                    ],
                    errors: vec![],
                    overridden_errors: vec![],
                },
            ),
            (
                SupportedConfigurations::DD_ENV,
                CompositeConfigSourceValues {
                    values: vec![super::ConfigKey {
                        value: "test-env-default".to_string(),
                        origin: ConfigSourceOrigin::Default,
                    }],
                    errors: vec![],
                    overridden_errors: vec![],
                },
            ),
            (
                SupportedConfigurations::DD_VERSION,
                CompositeConfigSourceValues {
                    values: vec![],
                    errors: vec![],
                    overridden_errors: vec![],
                },
            ),
        ] {
            let result = source.get_all(key);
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

        let result = source.get_parse_all::<BooleanFlag>(SupportedConfigurations::DD_TRACE_ENABLED);
        assert_eq!(
            result,
            CompositeConfigSourceValues {
                values: vec![ConfigKey {
                    value: true,
                    origin: ConfigSourceOrigin::EnvVar,
                }],
                errors: vec![
                    CompositeParseError {
                        desired_type: "bool",
                        error: "failed to parse configuration value foo as a boolean flag. Allowed values are true/false/1/0".into(),
                        value: "foo".to_string(),
                        origin: ConfigSourceOrigin::Code,
                    },
                ],
                overridden_errors: vec![CompositeParseError {
                    desired_type: "bool",
                    error: "failed to parse configuration value bar as a boolean flag. Allowed values are true/false/1/0".into(),
                    value: "bar".to_string(),
                    origin: ConfigSourceOrigin::Default,
                }],
            }
        )
    }

    #[test]
    fn test_composite_parse_all_non_blank() {
        // A blank value is skipped without a parse error, an invalid one is reported
        let mut source = CompositeSource::new();
        for (value, origin) in [
            (" ", ConfigSourceOrigin::FleetStableConfig),
            ("foo", ConfigSourceOrigin::EnvVar),
            ("true", ConfigSourceOrigin::LocalStableConfig),
        ] {
            source.add_source(HashMapSource::from_iter(
                [("DD_TRACE_ENABLED", value)],
                origin,
            ));
        }
        let result = source
            .get_parse_all_non_blank::<BooleanFlag>(SupportedConfigurations::DD_TRACE_ENABLED);
        assert_eq!(
            result.values,
            vec![ConfigKey {
                value: true,
                origin: ConfigSourceOrigin::LocalStableConfig,
            }]
        );
        assert_eq!(
            result.errors.iter().map(|e| e.origin).collect::<Vec<_>>(),
            vec![ConfigSourceOrigin::EnvVar]
        );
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
        let value_in_use = |name| {
            in_use(source.get_parse_all::<BooleanFlag>(name))
                .expect("value found")
                .value
        };
        assert_eq!(
            value_in_use(SupportedConfigurations::DD_TRACE_ENABLED),
            false
        );
        assert_eq!(
            value_in_use(SupportedConfigurations::DD_TRACE_STATS_COMPUTATION_ENABLED),
            true
        );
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

        let result =
            source.get_parse_all::<ComplexConfig>(SupportedConfigurations::DD_COMPLEX_STRUCT);
        assert_eq!(
            result,
            CompositeConfigSourceValues {
                values: vec![ConfigKey {
                    value: ComplexConfig(vec![
                        ComplexStruct {
                            key: "value".to_string()
                        },
                        ComplexStruct {
                            key: "value2".to_string()
                        }
                    ]),
                    origin: ConfigSourceOrigin::Code,
                }],
                errors: vec![],
                overridden_errors: vec![],
            }
        );
    }
}
