// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! The local and fleet stable configuration sources, read from the `application_monitoring.yaml`
//! files

use std::collections::HashMap;

use libdd_library_config::{
    io, ConfigRead, Configurator, LibraryConfig, LibraryConfigSource, LoggedResult, ProcessInfo,
    StdConfigRead,
};

use crate::{dd_debug, dd_error};

use super::sources::{
    ConfigSourceError, ConfigSourceOrigin, ConfigSourceResult, ConfigurationSource,
};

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
    pub(super) fn from_files() -> (Self, Self) {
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

#[cfg(test)]
mod tests {
    use super::StableConfigSource;
    use crate::core::configuration::sources::{
        BooleanFlag, CompositeConfigSourceValues, CompositeSource, ConfigKey, ConfigSourceOrigin,
        HashMapSource,
    };
    use crate::core::configuration::supported_configurations::SupportedConfigurations;

    /// The value in use: the one of the source with the highest precedence
    fn in_use<T>(result: CompositeConfigSourceValues<T>) -> Option<ConfigKey<T>> {
        result.values.into_iter().next()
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
