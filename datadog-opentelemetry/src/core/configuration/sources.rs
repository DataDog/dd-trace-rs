// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

use std::{borrow::Cow, collections::HashMap, fmt::Display, str::FromStr};

use libdd_library_config::{
    io, ConfigRead, Configurator, LibraryConfig, LibraryConfigSource, LoggedResult, ProcessInfo,
    StdConfigRead,
};
use libdd_telemetry::data::ConfigurationOrigin;

use crate::{dd_debug, dd_error, dd_warn};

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
        let mut all = CompositeConfigSourceValues {
            values: Vec::new(),
            errors: Vec::new(),
            overridden_errors: Vec::new(),
        };
        for s in &self.sources {
            match Self::get_from_source::<T>(s.as_ref(), name) {
                Ok(value) => all.values.push(ConfigKey {
                    value,
                    origin: s.origin(),
                }),
                Err(ConfigSourceError::Missing) => {}
                Err(ConfigSourceError::FailedParsing {
                    error,
                    value,
                    desired_type,
                }) => {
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
                    .filter_map(|&key| Self::get_from_source::<String>(s.as_ref(), key).ok())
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

    /// The value of `name` in one source, from its own key or else from one of its aliases
    fn get_from_source<T: ConfigParser>(
        source: &dyn ConfigurationSource,
        name: SupportedConfigurations,
    ) -> ConfigSourceResult<T::Parsed> {
        let parse = |value: String| {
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

type ConfigSourceResult<T> = Result<T, ConfigSourceError>;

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

/// The values of a stable configuration file: `application_monitoring.yaml`, written on the host
/// (local) or by Fleet Automation (fleet). Its targeting rules are already applied.
pub(crate) struct StableConfigSource {
    values: HashMap<String, String>,
    origin: ConfigSourceOrigin,
    config_id: Option<String>,
}

impl StableConfigSource {
    /// The local and fleet stable configurations, read from their files at the standard paths.
    /// They're empty if the files are missing or invalid, and in unit tests, so that the files of
    /// the machine running them don't change their results.
    fn from_files() -> (Self, Self) {
        #[cfg(all(not(test), any(target_os = "linux", target_os = "macos", windows)))]
        {
            Self::from_paths(
                Configurator::LOCAL_STABLE_CONFIGURATION_PATH,
                Configurator::FLEET_STABLE_CONFIGURATION_PATH,
            )
        }
        #[cfg(any(test, not(any(target_os = "linux", target_os = "macos", windows))))]
        Self::from_configs(Vec::new())
    }

    /// Reads each file on its own: libdatadog merges them and drops the local value of a key the
    /// fleet file also sets, so an invalid fleet value couldn't fall back to the local one.
    fn from_paths(local: &str, fleet: &str) -> (Self, Self) {
        let (local_source, _) = Self::from_configs(Self::read(local, fleet, local));
        let (_, fleet_source) = Self::from_configs(Self::read(local, fleet, fleet));
        (local_source, fleet_source)
    }

    /// The values of the stable configuration file at `path`, one of `local` and `fleet`. The
    /// other file is treated as missing.
    fn read(local: &str, fleet: &str, path: &str) -> Vec<LibraryConfig> {
        struct SingleFile<'a>(&'a str);

        impl ConfigRead for SingleFile<'_> {
            fn read(&self, path: &str) -> io::Result<Vec<u8>> {
                if path == self.0 {
                    StdConfigRead.read(path)
                } else {
                    Err(io::ErrorKind::NotFound.into())
                }
            }
        }

        let result = Configurator::new(false).get_config_from_reader(
            &SingleFile(path),
            local,
            fleet,
            &ProcessInfo::detect_global("rust".to_owned()),
        );
        match result {
            LoggedResult::Ok(configs, logs) => {
                for log in logs {
                    dd_debug!("Stable configuration: {log}");
                }
                configs
            }
            LoggedResult::Err(e) => {
                // Reported as an error: the configured log level isn't applied yet when the files
                // are read
                dd_error!("Stable configuration: ignoring {path}: {e:?}");
                Vec::new()
            }
        }
    }

    /// Splits the values of the stable configurations into the local and the fleet ones
    pub(crate) fn from_configs(configs: Vec<LibraryConfig>) -> (Self, Self) {
        let empty = |origin| Self {
            values: HashMap::new(),
            origin,
            config_id: None,
        };
        let mut local = empty(ConfigSourceOrigin::LocalStableConfig);
        let mut fleet = empty(ConfigSourceOrigin::FleetStableConfig);
        for config in configs {
            let source = match config.source {
                LibraryConfigSource::LocalStableConfig => &mut local,
                LibraryConfigSource::FleetStableConfig => &mut fleet,
            };
            if source.config_id.is_none() {
                source.config_id = config.config_id;
            }
            source.values.insert(config.name, config.value);
        }
        (local, fleet)
    }
}

impl ConfigurationSource for StableConfigSource {
    fn origin(&self) -> ConfigSourceOrigin {
        self.origin
    }

    fn config_id(&self) -> Option<String> {
        self.config_id.clone()
    }

    fn get(&self, key: &'static str) -> ConfigSourceResult<String> {
        self.values
            .get(key)
            .cloned()
            .ok_or(ConfigSourceError::Missing)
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
        HashMapSource, StableConfigSource,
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

    /// The stable configurations around an environment, as in the default sources. The files are
    /// written in a directory of the test, removed once they're read.
    fn sources_with_stable_config(
        test: &str,
        local: &str,
        env: &[(&str, &str)],
        fleet: &str,
    ) -> CompositeSource {
        let dir =
            std::env::temp_dir().join(format!("dd-stable-config-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, contents: &str| {
            let path = dir.join(name);
            std::fs::write(&path, contents).unwrap();
            path.to_str().unwrap().to_owned()
        };
        let (local_path, fleet_path) = (write("local.yaml", local), write("fleet.yaml", fleet));
        let (local, fleet) = StableConfigSource::from_paths(&local_path, &fleet_path);
        std::fs::remove_dir_all(&dir).unwrap();
        CompositeSource::with_stable_config(
            local,
            HashMapSource::from_iter(env.iter().copied(), ConfigSourceOrigin::EnvVar),
            fleet,
        )
    }

    #[test]
    fn test_stable_config_precedence() {
        let sources = sources_with_stable_config(
            "precedence",
            "apm_configuration_default:\n  DD_SERVICE: local\n  DD_ENV: local\n  DD_VERSION: local\n",
            &[("DD_SERVICE", "env"), ("DD_ENV", "env")],
            "config_id: fleet-id\napm_configuration_default:\n  DD_SERVICE: fleet\n",
        );
        let value = |name| {
            let key = in_use(sources.get_all(name)).unwrap();
            (key.value, key.origin)
        };
        // fleet > env > local
        assert_eq!(
            value(SupportedConfigurations::DD_SERVICE),
            ("fleet".to_owned(), ConfigSourceOrigin::FleetStableConfig)
        );
        assert_eq!(
            value(SupportedConfigurations::DD_ENV),
            ("env".to_owned(), ConfigSourceOrigin::EnvVar)
        );
        assert_eq!(
            value(SupportedConfigurations::DD_VERSION),
            ("local".to_owned(), ConfigSourceOrigin::LocalStableConfig)
        );
        assert_eq!(
            sources.config_id(ConfigSourceOrigin::FleetStableConfig),
            Some("fleet-id".to_owned())
        );
        assert_eq!(
            sources.config_id(ConfigSourceOrigin::LocalStableConfig),
            None
        );
    }

    #[test]
    fn test_stable_config_targeting_rules() {
        let sources = sources_with_stable_config(
            "rules",
            // libdd-library-config reads the rules from `rules`
            r#"
rules:
  - selectors:
      - origin: language
        matches: ["rust"]
        operator: equals
    configuration:
      DD_SERVICE: rust-service
  - selectors:
      - origin: language
        matches: ["java"]
        operator: equals
    configuration:
      DD_ENV: java-env
"#,
            &[],
            "",
        );
        assert_eq!(
            in_use(sources.get_all(SupportedConfigurations::DD_SERVICE))
                .unwrap()
                .value,
            "rust-service"
        );
        assert_eq!(
            in_use(sources.get_all(SupportedConfigurations::DD_ENV)),
            None
        );
    }

    #[test]
    fn test_stable_config_missing_or_invalid_files() {
        let (local, fleet) =
            StableConfigSource::from_paths("/nonexistent/local.yaml", "/nonexistent/fleet.yaml");
        assert!(local.values.is_empty() && fleet.values.is_empty());

        let sources = sources_with_stable_config(
            "invalid",
            "apm_configuration_default: [not, a, map",
            &[],
            "",
        );
        assert_eq!(
            in_use(sources.get_all(SupportedConfigurations::DD_SERVICE)),
            None
        );
    }

    #[test]
    fn test_stable_config_files_read_independently() {
        // An invalid fleet value falls back to the local one
        let sources = sources_with_stable_config(
            "invalid-fleet-value",
            "apm_configuration_default:\n  DD_TRACE_ENABLED: false\n",
            &[],
            "apm_configuration_default:\n  DD_TRACE_ENABLED: not-a-bool\n",
        );
        let result =
            sources.get_parse_all::<BooleanFlag>(SupportedConfigurations::DD_TRACE_ENABLED);
        let value = &result.values[0];
        assert_eq!(
            (value.value, value.origin),
            (false, ConfigSourceOrigin::LocalStableConfig)
        );
        assert_eq!(result.errors.len(), 1);

        let service = |test, local, fleet| {
            let sources = sources_with_stable_config(test, local, &[], fleet);
            let value = in_use(sources.get_all(SupportedConfigurations::DD_SERVICE)).unwrap();
            (value.value, value.origin)
        };
        let local_service = "apm_configuration_default:\n  DD_SERVICE: local\n";
        let fleet_service = "apm_configuration_default:\n  DD_SERVICE: fleet\n";
        let invalid_yaml = "apm_configuration_default: [not, a, map";
        let local = ("local".to_owned(), ConfigSourceOrigin::LocalStableConfig);

        // An invalid local file keeps the fleet values
        assert_eq!(
            service("invalid-local-file", invalid_yaml, fleet_service),
            ("fleet".to_owned(), ConfigSourceOrigin::FleetStableConfig)
        );

        // An invalid fleet file keeps the local values
        assert_eq!(
            service("invalid-fleet-file", local_service, invalid_yaml),
            local
        );

        // A template error in a fleet rule fails the whole fleet file, and keeps the local values
        let fleet_template_error = r#"
apm_configuration_default:
  DD_SERVICE: fleet
rules:
  - selectors:
      - origin: language
        matches: ["rust"]
        operator: equals
    configuration:
      DD_VERSION: "{{environment_variables['DD_VERSION']"
"#;
        assert_eq!(
            service("fleet-template-error", local_service, fleet_template_error),
            local
        );
    }
}
