// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! In-process symbolization of raw callchain addresses.
//!
//! [`Symbolizer`] resolves instruction pointers to function names. Resolved names are curated
//! through [`crate::stack_curation`]. It reads `/proc/self/maps` and caches resolutions at the
//! address level.

use std::slice;
use std::time::{Duration, Instant};

use dial9_perf_self_profile::{MapsEntry, SymbolInfo, read_proc_maps, resolve_symbols_with_maps};
use hashbrown::HashMap;
use libdd_profiling::api;

use crate::stack_curation;

/// Resolves a raw callchain of return addresses to symbolized frames.
///
/// The address is captured by `_Unwind_GetIP` in dial9 task dumps which points to the instruction
/// *after* the call (return address). We actually symbolize `address - 1` but the raw return
/// address is used otherwise as a cache key, [`api::Location::address`] and overall as the official
/// identifier of the function.
///
/// Without a symbolizer, the chain holds address-only frames instead.
pub(crate) fn symbolized_chain<'s>(
    symbolizer: Option<&'s mut Symbolizer>,
    callchain: &[u64],
) -> SymbolizedChain<'s> {
    match symbolizer {
        Some(symbolizer) => {
            // Bound cache memory by clearing once full before resolving the new callchain, so an
            // eviction can never drop earlier frames of this same callchain before we borrow them.
            if symbolizer.cache.len() >= MAX_CACHE_ENTRIES {
                symbolizer.cache.clear();
            }
            // Resolve (and cache) every address first, so the chain can then borrow the cached
            // frames immutably.
            for &address in callchain {
                symbolizer.cache_return_address(address);
            }
            SymbolizedChain::Symbolized(
                callchain
                    .iter()
                    .map(|&address| match symbolizer.cache.get(&address) {
                        Some(frames) => ChainEntry::Cached(&frames[..]),
                        None => ChainEntry::Uncached(ResolvedFrame::address_only(address)),
                    })
                    .collect(),
            )
        }
        None => SymbolizedChain::AddressOnly(
            callchain
                .iter()
                .map(|&address| ResolvedFrame::address_only(address))
                .collect(),
        ),
    }
}

/// One callchain entry in a [`SymbolizedChain::Symbolized`]: either a slice borrowed from the
/// symbolizer's cache, or a single uncached address-only fallback frame.
pub(crate) enum ChainEntry<'s> {
    Cached(&'s [ResolvedFrame]),
    Uncached(ResolvedFrame),
}

impl ChainEntry<'_> {
    fn as_slice(&self) -> &[ResolvedFrame] {
        match self {
            Self::Cached(frames) => frames,
            Self::Uncached(frame) => slice::from_ref(frame),
        }
    }
}

/// The frames of one stack trace, in leaf to root order.
pub(crate) enum SymbolizedChain<'s> {
    /// Cached, symbolized frame slices (or an uncached address-only fallback when a maps refresh
    /// was rate-limited or failed).
    Symbolized(Vec<ChainEntry<'s>>),
    /// Address-only frames.
    AddressOnly(Vec<ResolvedFrame>),
}

impl SymbolizedChain<'_> {
    /// The pprof locations for the chain in leaf to root order.
    pub(crate) fn locations(&self) -> Vec<api::Location<'_>> {
        match self {
            Self::Symbolized(entries) => entries
                .iter()
                // blazesym resolves in the opposite order
                .flat_map(|entry| entry.as_slice().iter().rev())
                .map(ResolvedFrame::to_location)
                .collect(),
            Self::AddressOnly(frames) => frames.iter().map(ResolvedFrame::to_location).collect(),
        }
    }
}

/// Symbolization shared state and entry point. blazesym front-end, the process's executable memory
/// maps, and the resolved-frame cache.
pub(crate) struct Symbolizer {
    blazesym: blazesym::symbolize::Symbolizer,
    maps: Vec<MapsEntry>,
    /// When the maps were last re-read by [`resolve_address`](Self::resolve_address)'s
    /// refresh-on-miss, if ever.
    last_maps_refresh: Option<Instant>,
    /// Resolved-frame cache keyed by return address, filled by
    /// [`cache_return_address`](Self::cache_return_address). Each entry holds every frame the
    /// address expands to, that is the function it belongs to plus anything inlined into it,
    /// ordered from outermost to innermost as blazesym returns them (see
    /// [`ResolvedFrame::resolve_all`]).
    cache: HashMap<u64, Box<[ResolvedFrame]>>,
}

/// Highest user-space address on this architecture, mirroring dial9-perf-self-profile's private
/// `USER_ADDR_LIMIT`. Addresses at or above it are kernel-space: they never appear in
/// `/proc/self/maps`, so a resolution miss on one must never trigger a maps refresh.
#[cfg(target_arch = "x86_64")]
const USER_ADDR_LIMIT: u64 = 0x0000_8000_0000_0000;
#[cfg(target_arch = "aarch64")]
const USER_ADDR_LIMIT: u64 = 0x8000_0000_0000_0000;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("USER_ADDR_LIMIT not defined for this architecture");

/// Whether `address` is a kernel-space address (see [`USER_ADDR_LIMIT`]).
fn is_kernel_address(address: u64) -> bool {
    address >= USER_ADDR_LIMIT
}

/// Rate limiting period for maps re-reads in [`resolve_address`](Symbolizer::resolve_address), so a
/// stream of unknown addresses (e.g. JIT code) cannot thrash `/proc/self/maps`.
const MAPS_REFRESH_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum number of distinct return addresses kept in [`Symbolizer::cache`] before clearing it.
///
/// Each `ResolvedFrame` is 64 B inline plus its curated symbol name (~20–50 B) and DWARF source
/// path (~60–120 B), roughly ~200 B total. With ~1.5–2.5 inline frames per PC and ~30 B of hash
/// table overhead, each entry is ~330–530 B, so 10,000 entries bounds cache memory to ~4 MB on
/// average (~10 MB worst case under heavy inlining) while covering the full working set of most
/// Rust services.
const MAX_CACHE_ENTRIES: usize = 10_000;

impl Symbolizer {
    /// A symbolizer seeded with the current `/proc/self/maps` (read eagerly), with an empty cache.
    pub(crate) fn new() -> Self {
        Self::with_maps(read_proc_maps())
    }

    /// A symbolizer starting from the given maps, with an empty cache and no refresh yet.
    fn with_maps(maps: Vec<MapsEntry>) -> Self {
        Self {
            // Disable auto-reload for in-process self-symbolization.
            // The running process keeps executing its originally mapped inodes even if binaries are
            // replaced or unlinked on disk, so reloading would either mismatch offsets against a
            // newer binary or fail with ENOENT, and would otherwise stat() on every cache miss.
            blazesym: blazesym::symbolize::Symbolizer::builder()
                .enable_auto_reload(false)
                .build(),
            maps,
            last_maps_refresh: None,
            cache: HashMap::new(),
        }
    }

    /// Resolves a return address into the cache if it is not cached yet. Callchains share frames
    /// heavily, so each distinct address is resolved (a blazesym walk per frame) exactly once,
    /// and every later sample reusing it pays only a map lookup.
    ///
    /// A miss whose maps refresh was rate-limited or failed is intentionally left uncached so a
    /// later sample can retry once the refresh interval elapses.
    fn cache_return_address(&mut self, return_address: u64) {
        if !self.cache.contains_key(&return_address)
            && let Some(resolved) = self.resolve_address(return_address)
        {
            self.cache.insert(return_address, resolved);
        }
    }

    /// Resolves one address from the main binary purely for its side effects: the main-binary
    /// DWARF parse happens here, on the uploader thread, before the workload ramps (the initial
    /// `/proc/self/maps` read already happened in [`Self::new`]). The cache remains empty.
    ///
    /// When the `stack-traces` feature is disabled, this is a no-op.
    pub(crate) fn warm_up(&mut self) {
        #[cfg(feature = "stack-traces")]
        let _ =
            self.resolve_address((Self::warm_up as *const () as usize as u64).saturating_add(1));
    }

    /// Resolves a return address to its frames, refreshing `/proc/self/maps` first if needed.
    ///
    /// Return addresses point to the instruction after the `call`. We actually symbolize the
    /// address just before (`return_address.saturating_sub(1)`), while keeping the raw
    /// `return_address` on every resulting [`ResolvedFrame`].
    ///
    /// Returns `None` when the address is not covered by the current maps and a refresh is
    /// skipped due to rate limiting or fails (returns empty maps), signaling that the caller
    /// should emit an address-only frame without caching the miss.
    fn resolve_address(&mut self, return_address: u64) -> Option<Box<[ResolvedFrame]>> {
        let lookup_address = return_address.saturating_sub(1);
        if !Self::maps_contain(&self.maps, lookup_address) && !is_kernel_address(lookup_address) {
            if self
                .last_maps_refresh
                .is_some_and(|t| t.elapsed() < MAPS_REFRESH_INTERVAL)
            {
                return None;
            }

            let new_maps = read_proc_maps();
            self.last_maps_refresh = Some(Instant::now());

            if new_maps.is_empty() {
                return None;
            }

            self.maps = new_maps;
        }

        Some(ResolvedFrame::resolve_all(return_address, self))
    }

    /// Whether `address` falls inside any mapping. It's a cheap linear scan done before delegating
    /// to [`resolve_symbols_with_maps`], so the refresh decision costs nothing when the address
    /// is already covered.
    fn maps_contain(maps: &[MapsEntry], address: u64) -> bool {
        maps.iter()
            .any(|entry| entry.start <= address && address < entry.end)
    }
}

/// An owned, symbolized (or address-only) stack frame, ready to be turned into an
/// [`api::Location`].
#[derive(Debug, Clone)]
pub(crate) struct ResolvedFrame {
    /// The instruction pointer this frame was resolved from.
    address: u64,
    /// Curated display name ([`stack_curation::curate_symbol`] applied to the raw resolver
    /// symbol).
    name: Option<String>,
    /// Source file from debug info, if available.
    file: Option<String>,
    /// Source line, or 0 when unknown.
    line: i64,
}

impl ResolvedFrame {
    /// An unsymbolized frame carrying only its raw address.
    pub(crate) fn address_only(address: u64) -> Self {
        Self {
            address,
            name: None,
            file: None,
            line: 0,
        }
    }

    /// Resolves a return address via dial9's blazesym symbolizer against the live process's memory
    /// maps. Looks up `return_address.saturating_sub(1)` while storing the raw `return_address` on
    /// every resulting frame.
    ///
    /// A sampled address expands to every frame it covers, that is including functions inlined into
    /// the enclosing one (in the outermost to innermost order).
    ///
    /// An unresolvable address yields a single [`address_only`](Self::address_only) frame.
    fn resolve_all(return_address: u64, state: &Symbolizer) -> Box<[ResolvedFrame]> {
        let lookup_address = return_address.saturating_sub(1);
        let infos: Vec<SymbolInfo> =
            resolve_symbols_with_maps(lookup_address, &state.blazesym, &state.maps);
        if infos.is_empty() {
            return Box::from([ResolvedFrame::address_only(return_address)]);
        }

        infos
            .into_iter()
            .map(|info| ResolvedFrame::from_symbol_info(return_address, info))
            .collect()
    }

    /// Builds a frame from a resolved [`SymbolInfo`], falling back to
    /// [`address_only`](Self::address_only) when the resolver found no name. The name is curated.
    fn from_symbol_info(address: u64, info: SymbolInfo) -> Self {
        match info.name {
            Some(raw_name) => {
                let (file, line) = match info.code_info {
                    Some(ci) => (Some(ci.file), i64::from(ci.line.unwrap_or(0))),
                    None => (None, 0),
                };
                Self {
                    address,
                    name: Some(stack_curation::curate_symbol(&raw_name)),
                    file,
                    line,
                }
            }
            None => Self::address_only(address),
        }
    }

    /// Builds the pprof location for this frame.
    pub(crate) fn to_location(&self) -> api::Location<'_> {
        match &self.name {
            Some(name) => api::Location {
                function: api::Function {
                    name,
                    filename: self.file.as_deref().unwrap_or(""),
                    ..Default::default()
                },
                address: self.address,
                line: self.line,
                ..Default::default()
            },
            None => api::Location {
                address: self.address,
                ..Default::default()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::black_box;

    /// Builds a named resolved frame, for stack-ordering tests.
    fn named_frame(name: &str) -> ResolvedFrame {
        ResolvedFrame {
            address: 0,
            name: Some(stack_curation::curate_symbol(name)),
            file: None,
            line: 0,
        }
    }

    #[test]
    fn unsymbolized_frame_carries_only_its_address() {
        let frame = ResolvedFrame::address_only(0xdead_beef);
        assert!(frame.name.is_none());
        let loc = frame.to_location();
        assert_eq!(loc.address, 0xdead_beef);
        assert_eq!(loc.function.name, "");
    }

    #[test]
    fn resolves_a_real_function_to_a_symbol() {
        // The address of a real function in the test binary must resolve to a named frame when
        // symbolizing against the live process. `black_box` keeps the function from being elided.
        fn marker_symbol() -> u64 {
            black_box(0x1234_5678)
        }
        let return_address =
            black_box(marker_symbol as *const () as usize as u64).saturating_add(1);

        let frames = ResolvedFrame::resolve_all(return_address, &Symbolizer::new());
        let name = frames[0]
            .name
            .as_deref()
            .expect("a real function address should symbolize to a name");
        assert!(
            name.contains("marker_symbol"),
            "resolved name {name:?} should mention the function"
        );
        for frame in &frames[..] {
            assert_eq!(frame.address, return_address);
        }
    }

    #[test]
    fn symbolized_chain_adjusts_return_address_for_lookup_and_preserves_raw_address() {
        fn marker_return_target() -> u64 {
            black_box(0x8765_4321)
        }
        // Pass `entry + 1` as a synthetic return address: subtracting 1 lands on the function's
        // first byte, while the emitted Location keeps the raw return address.
        let return_address =
            black_box(marker_return_target as *const () as usize as u64).wrapping_add(1);

        let mut symbolizer = Symbolizer::new();
        let chain = symbolized_chain(Some(&mut symbolizer), &[return_address]);
        let locations = chain.locations();
        assert!(!locations.is_empty());
        assert!(
            locations
                .iter()
                .any(|loc| loc.function.name.contains("marker_return_target")),
            "expected marker_return_target in {locations:?}"
        );
        for loc in &locations {
            assert_eq!(loc.address, return_address);
        }
        assert!(symbolizer.cache.contains_key(&return_address));
    }

    #[test]
    fn an_address_expands_to_one_frame_per_inlined_function() {
        // resolve_symbols_with_maps returns outermost→innermost for addresses covering inlined
        // calls; the profiler must present them innermost-first. Stub frames are seeded into the
        // symbol cache so the ordering contract is tested through the real `symbolized_chain`
        // path without a symbol table (a cache hit never reaches the resolver).
        let mut symbolizer = Symbolizer::with_maps(Vec::new());
        let address = 0x42;
        symbolizer.cache.insert(
            address,
            Box::from([
                named_frame("outer_function"),
                named_frame("inlined_helper"),
                named_frame("inlined_leaf"),
            ]),
        );
        let chain = symbolized_chain(Some(&mut symbolizer), &[address]);
        let locations = chain.locations();
        let names: Vec<&str> = locations.iter().map(|l| l.function.name).collect();
        assert_eq!(names, ["inlined_leaf", "inlined_helper", "outer_function"]);
    }

    #[test]
    fn resolved_frames_carry_the_curated_name_into_the_pprof_location() {
        // A raw monomorphized symbol goes in; the short curated form is what
        // lands in the pprof Function.
        let raw = "<alloc::vec::Vec<u8, alloc::alloc::Global> as core::fmt::Debug>::fmt";
        let frame = ResolvedFrame::from_symbol_info(
            0x10,
            SymbolInfo {
                name: Some(raw.to_string()),
                base_addr: 0x10,
                code_info: None,
                offset: 0,
            },
        );
        assert_eq!(frame.name.as_deref(), Some("Vec::fmt"));
        let location = frame.to_location();
        assert_eq!(location.function.name, "Vec::fmt");

        // Address-only frames stay address-only.
        let anonymous = ResolvedFrame::address_only(0x20);
        let location = anonymous.to_location();
        assert_eq!(location.function.name, "");
    }

    #[test]
    fn warm_up_leaves_the_cache_empty() {
        // The warm-up resolve is for side effects only (maps read + main-binary DWARF parse
        // before the workload ramps); the cache must stay empty so the first real sample
        // populates it from the same fresh maps.
        let mut symbolizer = Symbolizer::new();
        symbolizer.warm_up();
        assert!(symbolizer.cache.is_empty());
    }

    #[test]
    fn resolved_chains_are_cached_per_address() {
        let mut symbolizer = Symbolizer::with_maps(vec![MapsEntry {
            start: 0x0,
            end: 0x100,
            file_offset: 0,
            path: "/nonexistent".into(),
        }]);
        // Mapped addresses that fail to symbolize still cache their address-only result so they
        // are only looked up once.
        let chain = symbolized_chain(Some(&mut symbolizer), &[0x10, 0x10, 0x20]);
        assert_eq!(chain.locations().len(), 3);
        assert_eq!(
            symbolizer.cache.len(),
            2,
            "distinct addresses are cached once each"
        );
    }

    #[test]
    fn rate_limited_miss_is_not_cached_and_resolves_after_cooldown() {
        let anchor = refresh_test_anchor();
        let mut symbolizer = Symbolizer::with_maps(Vec::new());
        symbolizer.last_maps_refresh = Some(Instant::now());

        // Inside the refresh cooldown: yields an address-only frame and does not cache the miss.
        let chain = symbolized_chain(Some(&mut symbolizer), &[anchor]);
        let locs = chain.locations();
        assert_eq!(locs.len(), 1);
        assert_eq!(locs[0].address, anchor);
        assert_eq!(locs[0].function.name, "");
        assert!(
            !symbolizer.cache.contains_key(&anchor),
            "rate-limited miss must not be cached"
        );

        // Once the cooldown elapses, the next lookup refreshes maps, resolves, and caches it.
        symbolizer.last_maps_refresh =
            Some(Instant::now() - MAPS_REFRESH_INTERVAL - Duration::from_millis(1));
        let chain = symbolized_chain(Some(&mut symbolizer), &[anchor]);
        let locs = chain.locations();
        assert!(
            locs.iter()
                .any(|loc| loc.function.name.contains("refresh_test_anchor")),
            "expected resolved name after cooldown in {locs:?}"
        );
        assert!(symbolizer.cache.contains_key(&anchor));
    }

    /// A known-real return address for refresh tests: `entry + 1` of this very function sits in
    /// the binary's `r-xp` mapping, so looking up `address - 1` resolves to a named frame once the
    /// maps are (re)read.
    fn refresh_test_anchor() -> u64 {
        (refresh_test_anchor as *const () as usize as u64).saturating_add(1)
    }

    #[test]
    fn a_miss_outside_the_maps_triggers_one_refresh() {
        // With deliberately stale (empty) maps, the first resolve of a real address finds no
        // containing mapping, re-reads the maps, and resolves against them.
        let mut state = Symbolizer::with_maps(Vec::new());
        let frames = state
            .resolve_address(refresh_test_anchor())
            .expect("refresh was allowed");
        assert!(
            state.last_maps_refresh.is_some(),
            "the miss triggered a refresh"
        );
        assert!(!state.maps.is_empty(), "the maps were re-read");
        assert!(
            frames[0].name.is_some(),
            "the refreshed maps resolved the address"
        );
    }

    #[test]
    fn refreshes_are_rate_limited_to_one_per_interval() {
        let mut state = Symbolizer::with_maps(Vec::new());

        // Inside the rate window a miss does NOT re-read: returns None so callers don't cache it.
        state.last_maps_refresh = Some(std::time::Instant::now());
        assert!(state.resolve_address(refresh_test_anchor()).is_none());
        assert!(
            state.maps.is_empty(),
            "the rate limiter blocked the refresh"
        );

        // After the window elapses the refresh happens again.
        state.last_maps_refresh = Some(
            std::time::Instant::now() - MAPS_REFRESH_INTERVAL - std::time::Duration::from_millis(1),
        );
        let frames = state
            .resolve_address(refresh_test_anchor())
            .expect("refresh allowed after cooldown");
        assert!(
            !state.maps.is_empty(),
            "a stale-enough miss refreshes again"
        );
        assert!(frames[0].name.is_some());
    }

    #[test]
    fn kernel_address_misses_never_trigger_a_refresh() {
        // Kernel addresses are absent from /proc/self/maps by definition; a miss on one must not
        // conclude the maps are stale (they are resolved through kallsyms instead).
        let mut state = Symbolizer::with_maps(Vec::new());
        assert!(is_kernel_address(USER_ADDR_LIMIT + 0x1000));
        let _ = state.resolve_address(USER_ADDR_LIMIT + 0x1000);
        assert!(
            state.last_maps_refresh.is_none(),
            "no refresh for a kernel address"
        );
        assert!(state.maps.is_empty());
    }

    #[test]
    fn cache_is_cleared_before_resolving_when_cap_is_reached() {
        let mut symbolizer = Symbolizer::with_maps(vec![MapsEntry {
            start: 0x0,
            end: 0x100,
            file_offset: 0,
            path: "/nonexistent".into(),
        }]);
        for addr in 0..MAX_CACHE_ENTRIES as u64 {
            symbolizer.cache.insert(
                addr + 0x1000,
                Box::from([ResolvedFrame::address_only(addr)]),
            );
        }
        assert_eq!(symbolizer.cache.len(), MAX_CACHE_ENTRIES);

        let chain = symbolized_chain(Some(&mut symbolizer), &[0x10, 0x20]);
        assert_eq!(chain.locations().len(), 2);
        assert_eq!(
            symbolizer.cache.len(),
            2,
            "stale entries were cleared and only the new callchain remains cached"
        );
    }

    #[test]
    fn maps_containment_is_a_span_check() {
        let maps = vec![MapsEntry {
            start: 0x1000,
            end: 0x2000,
            file_offset: 0,
            path: "/usr/lib/lib_test.so".into(),
        }];
        assert!(Symbolizer::maps_contain(&maps, 0x1000));
        assert!(Symbolizer::maps_contain(&maps, 0x1fff));
        assert!(!Symbolizer::maps_contain(&maps, 0x2000), "end is exclusive");
        assert!(!Symbolizer::maps_contain(&maps, 0xfff));
    }
}
