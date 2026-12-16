// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Remote Configuration products served by the tracer's client.
//!
//! A process runs one Remote Configuration client. Other crates, such as a
//! feature flags provider, subscribe to their product on that client instead of
//! polling the Agent with a client of their own. Two clients in one process
//! report the same runtime ID with different client IDs and products.
//!
//! Register a product before the tracer starts. The tracer subscribes to every
//! registered product and capability, parses each delivered file with
//! [`RemoteConfigContent::parse`], and passes it to the product's
//! [`ProductListener`]. The listener's result is reported to the Agent as the
//! file's apply state.
//!
//! ```ignore
//! use datadog_opentelemetry::remote_config::{
//!     register_product, ProductListener, RemoteConfigCapabilities,
//! };
//!
//! struct Listener;
//! impl ProductListener<MyConfig> for Listener {
//!     fn apply(&self, path: &str, config: &MyConfig) -> Result<(), String> {
//!         Ok(())
//!     }
//!     fn remove(&self, path: &str) {}
//! }
//!
//! register_product::<MyConfig>(vec![RemoteConfigCapabilities::FfeFlagConfigurationRules], Listener)?;
//! let tracer_provider = datadog_opentelemetry::tracing().init();
//! ```

use std::fmt;
use std::sync::{Arc, Mutex};

use libdd_remote_config::parse::{AlreadyRegistered, ParserRegistry, RemoteConfigParsed};

pub use libdd_remote_config::parse::{ParseError, RemoteConfigContent};
pub use libdd_remote_config::{RemoteConfigCapabilities, RemoteConfigProduct};

/// Receives the files delivered for one registered product.
///
/// Calls come from the tracer's Remote Configuration worker, one poll at a
/// time. In a poll, removals are delivered after additions and updates, so a
/// product whose file moves to a new path is never left without one.
pub trait ProductListener<T>: Send + Sync + 'static {
    /// A file was added or updated. An `Err` is reported to the Agent as the
    /// file's apply error.
    fn apply(&self, path: &str, config: &T) -> Result<(), String>;

    /// A file previously passed to [`ProductListener::apply`] was removed.
    fn remove(&self, path: &str);
}

/// Why [`register_product`] refused a registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterError {
    /// The product already has a listener.
    AlreadyRegistered(RemoteConfigProduct),
    /// The tracer handles this product itself.
    Reserved(RemoteConfigProduct),
    /// The client is already polling. Register before the tracer starts.
    ClientStarted(RemoteConfigProduct),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRegistered(p) => write!(f, "Remote Config product {p} is already registered"),
            Self::Reserved(p) => write!(f, "Remote Config product {p} is handled by the tracer"),
            Self::ClientStarted(p) => write!(
                f,
                "Remote Config product {p} was registered after the client started; register it before the tracer starts"
            ),
        }
    }
}

impl std::error::Error for RegisterError {}

/// Subscribes the tracer's Remote Configuration client to `T::PRODUCT`.
///
/// `capabilities` are advertised to the Agent with the tracer's own. Files are
/// parsed with `T::parse` and passed to `listener`.
pub fn register_product<T: RemoteConfigContent>(
    capabilities: Vec<RemoteConfigCapabilities>,
    listener: impl ProductListener<T>,
) -> Result<(), RegisterError> {
    REGISTRY.register(Product::new::<T>(capabilities, listener))
}

type AddParser =
    Box<dyn Fn(ParserRegistry) -> Result<ParserRegistry, AlreadyRegistered> + Send + Sync>;
type Apply = Box<dyn Fn(&str, &RemoteConfigParsed) -> Option<Result<(), String>> + Send + Sync>;

/// One registered product, with its type erased.
pub(crate) struct Product {
    pub(crate) product: RemoteConfigProduct,
    pub(crate) capabilities: Vec<RemoteConfigCapabilities>,
    add_parser: AddParser,
    apply: Apply,
    remove: Box<dyn Fn(&str) + Send + Sync>,
}

impl Product {
    fn new<T: RemoteConfigContent>(
        capabilities: Vec<RemoteConfigCapabilities>,
        listener: impl ProductListener<T>,
    ) -> Self {
        let listener = Arc::new(listener);
        let apply_listener = Arc::clone(&listener);
        Self {
            product: T::PRODUCT,
            capabilities,
            add_parser: Box::new(|registry| registry.with::<T>()),
            apply: Box::new(move |path, parsed| {
                parsed
                    .downcast::<T>()
                    .map(|config| apply_listener.apply(path, config))
            }),
            remove: Box::new(move |path| listener.remove(path)),
        }
    }

    pub(crate) fn add_parser(
        &self,
        registry: ParserRegistry,
    ) -> Result<ParserRegistry, AlreadyRegistered> {
        (self.add_parser)(registry)
    }

    /// Returns `None` when `parsed` is not this product's type.
    pub(crate) fn apply(
        &self,
        path: &str,
        parsed: &RemoteConfigParsed,
    ) -> Option<Result<(), String>> {
        (self.apply)(path, parsed)
    }

    pub(crate) fn remove(&self, path: &str) {
        (self.remove)(path)
    }
}

/// Registered products, and whether a client is polling.
pub(crate) struct Registry(Mutex<RegistryState>);

struct RegistryState {
    products: Vec<Arc<Product>>,
    /// Set while a client polls. A process runs at most one client.
    client_started: bool,
}

static REGISTRY: Registry = Registry::new();

impl Registry {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(RegistryState {
            products: Vec::new(),
            client_started: false,
        }))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, RegistryState> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn register(&self, product: Product) -> Result<(), RegisterError> {
        let id = product.product;
        if id == RemoteConfigProduct::ApmTracing {
            return Err(RegisterError::Reserved(id));
        }
        let mut state = self.state();
        if state.products.iter().any(|p| p.product == id) {
            return Err(RegisterError::AlreadyRegistered(id));
        }
        if state.client_started {
            return Err(RegisterError::ClientStarted(id));
        }
        state.products.push(Arc::new(product));
        Ok(())
    }

    /// The products a starting client serves. Returns `None` if a client is
    /// already running.
    pub(crate) fn claim_client(&'static self) -> Option<Products> {
        let mut state = self.state();
        if state.client_started {
            return None;
        }
        state.client_started = true;
        Some(Products {
            products: state.products.clone(),
            registry: Some(self),
        })
    }
}

/// Claims the process's Remote Config client. See [`Registry::claim_client`].
pub(crate) fn claim_client() -> Option<Products> {
    REGISTRY.claim_client()
}

/// Products served by the running client. Dropping it lets a later tracer start
/// a client again.
pub(crate) struct Products {
    products: Vec<Arc<Product>>,
    registry: Option<&'static Registry>,
}

impl Products {
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Product> {
        self.products.iter().map(|p| p.as_ref())
    }

    pub(crate) fn get(&self, product: RemoteConfigProduct) -> Option<&Product> {
        self.iter().find(|p| p.product == product)
    }
}

impl Drop for Products {
    fn drop(&mut self) {
        if let Some(registry) = self.registry {
            registry.state().client_started = false;
        }
    }
}

#[cfg(test)]
pub(crate) mod test_utils {
    use super::*;

    /// Products not tied to any registry, for tests of the dispatch code.
    pub(crate) fn products<T: RemoteConfigContent>(
        capabilities: Vec<RemoteConfigCapabilities>,
        listener: impl ProductListener<T>,
    ) -> Products {
        Products {
            products: vec![Arc::new(Product::new::<T>(capabilities, listener))],
            registry: None,
        }
    }

    pub(crate) fn no_products() -> Products {
        Products {
            products: Vec::new(),
            registry: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    #[derive(Debug)]
    struct Flags(#[allow(dead_code)] String);

    impl RemoteConfigContent for Flags {
        const PRODUCT: RemoteConfigProduct = RemoteConfigProduct::FfeFlags;
        fn parse(data: &[u8]) -> Result<Self, ParseError> {
            Ok(Self(String::from_utf8_lossy(data).into_owned()))
        }
    }

    #[derive(Debug)]
    struct Tracing;

    impl RemoteConfigContent for Tracing {
        const PRODUCT: RemoteConfigProduct = RemoteConfigProduct::ApmTracing;
        fn parse(_: &[u8]) -> Result<Self, ParseError> {
            Ok(Self)
        }
    }

    #[derive(Default, Clone)]
    struct Recorder(Arc<StdMutex<Vec<String>>>);

    impl<T: std::fmt::Debug> ProductListener<T> for Recorder {
        fn apply(&self, path: &str, config: &T) -> Result<(), String> {
            self.0
                .lock()
                .unwrap()
                .push(format!("apply {path} {config:?}"));
            Ok(())
        }
        fn remove(&self, path: &str) {
            self.0.lock().unwrap().push(format!("remove {path}"));
        }
    }

    fn leaked() -> &'static Registry {
        Box::leak(Box::new(Registry::new()))
    }

    #[test]
    fn one_client_per_registry() {
        let registry = leaked();
        let first = registry.claim_client().expect("first client");
        assert!(
            registry.claim_client().is_none(),
            "second client must not start"
        );
        drop(first);
        assert!(
            registry.claim_client().is_some(),
            "a client can start after the first stops"
        );
    }

    #[test]
    fn registration_rules() {
        let registry = leaked();
        assert_eq!(
            registry.register(Product::new::<Tracing>(vec![], Recorder::default())),
            Err(RegisterError::Reserved(RemoteConfigProduct::ApmTracing))
        );
        assert_eq!(
            registry.register(Product::new::<Flags>(vec![], Recorder::default())),
            Ok(())
        );
        assert_eq!(
            registry.register(Product::new::<Flags>(vec![], Recorder::default())),
            Err(RegisterError::AlreadyRegistered(
                RemoteConfigProduct::FfeFlags
            ))
        );
    }

    #[test]
    fn registration_after_start_is_refused() {
        let registry = leaked();
        let _client = registry.claim_client().unwrap();
        assert_eq!(
            registry.register(Product::new::<Flags>(vec![], Recorder::default())),
            Err(RegisterError::ClientStarted(RemoteConfigProduct::FfeFlags))
        );
    }

    #[test]
    fn client_serves_registered_products() {
        let registry = leaked();
        let recorder = Recorder::default();
        registry
            .register(Product::new::<Flags>(
                vec![RemoteConfigCapabilities::FfeFlagConfigurationRules],
                recorder.clone(),
            ))
            .unwrap();
        let products = registry.claim_client().unwrap();
        let product = products.get(RemoteConfigProduct::FfeFlags).unwrap();
        assert_eq!(
            product.capabilities,
            vec![RemoteConfigCapabilities::FfeFlagConfigurationRules]
        );

        let parsers = product.add_parser(ParserRegistry::new()).unwrap();
        let parsed = parsers
            .parse(RemoteConfigProduct::FfeFlags, b"payload")
            .unwrap()
            .unwrap();
        assert_eq!(product.apply("a/path", &parsed), Some(Ok(())));
        product.remove("a/path");
        assert_eq!(
            *recorder.0.lock().unwrap(),
            vec![r#"apply a/path Flags("payload")"#, "remove a/path"]
        );
    }
}
