// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! Stack-frame symbol curation. Turns raw monomorphized Rust symbols into shorter, human-readable
//! names.
//!
//! # Examples
//!
//! - `<alloc::vec::Vec<u8, alloc::alloc::Global> as core::fmt::Debug>::fmt` becomes `Vec::fmt`.
//! - `<tokio::time::sleep::Sleep as core::future::future::Future>::poll` becomes `Sleep::poll`.
//!
//! This is a Rust port of the dial9 viewer's symbol-formatting rules written in JavaScript, with a
//! few adaptions (e.g. proper nested parsing instead of regexp-based).

/// Whether a generic parameter carries no information for a human reader: bare type variables and
/// the ubiquitous future/request wrapper aliases.
fn is_boring_generic_param(param: &str) -> bool {
    let bytes = param.as_bytes();

    (bytes.len() == 1 && bytes[0].is_ascii_uppercase())
        || matches!(param, "Fut" | "Req" | "Res" | "Bs" | "InnerFuture")
}

/// Bracket nesting at some point of a symbol: open `<...>` generic groups,
/// `(...)` tuple/argument groups, and `[...]` slice/array groups.
#[derive(Debug, Clone, Copy, Default)]
struct Nesting {
    angle: u32,
    paren: u32,
    bracket: u32,
}

impl Nesting {
    /// Whether this point sits outside every `<...>`, `(...)`, and `[...]` group.
    fn is_top_level(self) -> bool {
        self.angle == 0 && self.paren == 0 && self.bracket == 0
    }
}

/// Scans `bytes`, yielding each byte's index, the byte itself, and the nesting in effect after
/// it.
///
/// `->` arrows (as in `fn() -> T` inside generics) do not close a group, and a close with no
/// matching open saturates at zero instead of underflowing, so arbitrary (even malformed) input
/// never panics.
fn scan_nesting(bytes: &[u8]) -> impl Iterator<Item = (usize, u8, Nesting)> + '_ {
    let mut nesting = Nesting::default();
    bytes.iter().enumerate().map(move |(i, &b)| {
        match b {
            b'<' => nesting.angle += 1,
            b'>' if bytes[..i].last() == Some(&b'-') => {} // `->` arrow
            b'>' => nesting.angle = nesting.angle.saturating_sub(1),
            b'(' => nesting.paren += 1,
            b')' => nesting.paren = nesting.paren.saturating_sub(1),
            b'[' => nesting.bracket += 1,
            b']' => nesting.bracket = nesting.bracket.saturating_sub(1),
            _ => {}
        }
        (i, b, nesting)
    })
}

/// Returns the byte index of the `>` matching the `<` at `open`, or `None` if the group never
/// closes. Only angle brackets count here: parentheses inside the group do not affect where it
/// closes.
fn find_matching_angle(bytes: &[u8], open: usize) -> Option<usize> {
    scan_nesting(&bytes[open..])
        .find(|&(_, b, nesting)| b == b'>' && nesting.angle == 0)
        .map(|(i, ..)| open + i)
}

/// Splits a symbol path on `::` boundaries that sit outside any `<...>`, `(...)`, or `[...]`
/// group. The result is the component of the top-level type path.
///
/// A `::` followed directly by `<` is a turbofish (`capture::<T>`), not a path separator, so it
/// does not split.
///
/// # Example
///
/// ```text
/// alloc::vec::Vec<u8,alloc::alloc::Global>
///     => ["alloc", "vec", "Vec<u8,alloc::alloc::Global>"]
/// <A>::capture::<T>::{closure#0}
///     => ["<A>", "capture::<T>", "{closure#0}"]
/// ```
fn split_segments(symbol: &str) -> Vec<&str> {
    let bytes = symbol.as_bytes();
    let mut segments = Vec::new();
    let mut segment_start = 0usize;

    for (i, b, nesting) in scan_nesting(bytes) {
        // `i >= segment_start` skips the second ':' of a separator just split on.
        if b == b':'
            && i >= segment_start
            && nesting.is_top_level()
            && bytes[i..].starts_with(b"::")
            && bytes.get(i + 2) != Some(&b'<')
        {
            segments.push(&symbol[segment_start..i]);
            segment_start = i + 2;
        }
    }

    segments.push(&symbol[segment_start..]);
    segments
}

/// Last path segment of a symbol, keeping any trailing `<...>` generic group glued to its base
/// name.
fn last_segment(symbol: &str) -> &str {
    let segments = split_segments(symbol);
    segments.last().copied().unwrap_or(symbol)
}

/// The display form of an impl/trait type in the `<T as Trait>::method` curation.
///
/// Strip boring generics, take the last segment, and cut any surviving generic arguments
/// (`Vec<u8,alloc::alloc::Global>` becomes `Vec`). Compound impl types are shortened inside their
/// delimiters: tuples element-wise (`(alloc::string::String, alloc::string::String)` becomes
/// `(String, String)`), and slices/arrays by element type (`[alloc::string::String; 4]` becomes
/// `[String; 4]`).
///
/// # Example
///
/// ```text
/// alloc::vec::Vec<u8,alloc::alloc::Global>        => Vec
/// dial9_tokio_telemetry::traced::TracedFuture     => TracedFuture
/// core::future::future::Future                    => Future
/// (alloc::string::String, alloc::string::String)  => (String, String)
/// [alloc::string::String]                         => [String]
/// [alloc::string::String; 4]                      => [String; 4]
/// ```
fn short_type_name(ty: &str) -> String {
    let stripped = strip_boring_generics(ty);
    let last = last_segment(&stripped);

    if let Some(rest) = last.strip_prefix("&mut ") {
        return format!("&mut {}", short_type_name(rest));
    }
    if let Some(rest) = last.strip_prefix('&') {
        return format!("&{}", short_type_name(rest));
    }

    if let Some(inner) = last.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        let elements = split_top_level_commas(inner)
            .into_iter()
            .map(str::trim)
            .map(short_type_name)
            .collect::<Vec<_>>()
            .join(", ");

        return format!("({elements})");
    }

    if let Some(ArrayType { element, length }) = parse_array(last) {
        let short_elem = short_type_name(element);
        return match length {
            Some(len) => format!("[{short_elem}; {len}]"),
            None => format!("[{short_elem}]"),
        };
    }

    // Cut surviving generic arguments. A segment that starts with `<` is kept as-is.
    match last.find('<') {
        Some(i) if i > 0 => last[..i].to_string(),
        _ => last.to_string(),
    }
}

/// A parsed slice or array type: `[T]` (`length: None`) or `[T; N]` (`length: Some(N)`).
struct ArrayType<'a> {
    element: &'a str,
    length: Option<&'a str>,
}

/// Parses a slice (`[T]`) or fixed-size array (`[T; N]`) type into its element type and optional
/// length.
fn parse_array(ty: &str) -> Option<ArrayType<'_>> {
    let inner = ty.strip_prefix('[')?.strip_suffix(']')?;
    match scan_nesting(inner.as_bytes())
        .find(|&(_, b, nesting)| b == b';' && nesting.is_top_level())
    {
        Some((semi, ..)) => Some(ArrayType {
            element: inner[..semi].trim(),
            length: Some(inner[semi + 1..].trim()),
        }),
        None => Some(ArrayType {
            element: inner.trim(),
            length: None,
        }),
    }
}

/// Splits on commas that sit outside any `<...>`, `(...)`, or `[...]` group.
fn split_top_level_commas(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut part_start = 0usize;

    for (i, b, nesting) in scan_nesting(inner.as_bytes()) {
        if b == b',' && nesting.is_top_level() {
            parts.push(&inner[part_start..i]);
            part_start = i + 1;
        }
    }

    parts.push(&inner[part_start..]);
    parts
}

/// Applies the boring-generic filter to one `<...>` group's parameters and
/// returns the text that should replace the whole group (without the angles).
///
/// Recurses into kept parameters so nested groups are filtered too.
fn filter_group_params(inner: &str) -> String {
    let kept: Vec<String> = split_top_level_commas(inner)
        .into_iter()
        .map(str::trim)
        .filter(|p| !is_boring_generic_param(p))
        .map(strip_boring_generics)
        .collect();

    kept.join(",")
}

/// Removes boring generic parameters from a raw symbol.
///
/// # Examples
///
/// ```text
/// // `Global` is not "boring" (only single letters and Fut/Req/Res/Bs/InnerFuture are);
/// // the generic cut happens later, in `short_type_name`.
/// alloc::vec::Vec<u8, alloc::alloc::Global>
///     => alloc::vec::Vec<u8,alloc::alloc::Global>
/// tokio::time::sleep::Sleep<Fut>
///     => tokio::time::sleep::Sleep
/// <dial9_tokio_telemetry::traced::TracedFuture<Fut> as core::future::future::Future>::poll
///     => <dial9_tokio_telemetry::traced::TracedFuture as core::future::future::Future>::poll
/// // Kept params are re-joined with ",", original inner spacing preserved.
/// <alloc::vec::Vec<u8, alloc::alloc::Global> as core::fmt::Debug>::fmt
///     => <alloc::vec::Vec<u8,alloc::alloc::Global> as core::fmt::Debug>::fmt
/// ```
pub(crate) fn strip_boring_generics(symbol: &str) -> String {
    let bytes = symbol.as_bytes();
    let mut out = String::with_capacity(symbol.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if let Some(close) = find_matching_angle(bytes, i) {
                let filtered = filter_group_params(&symbol[i + 1..close]);

                if !filtered.is_empty() {
                    out.push('<');
                    out.push_str(&filtered);
                    out.push('>');
                } else if out.ends_with("::") {
                    out.truncate(out.len() - 2);
                }

                i = close + 1;
            } else {
                // Unbalanced `<`: keep it and keep scanning.
                out.push('<');
                i += 1;
            }
        } else {
            let len = utf8_char_len(bytes[i]);
            out.push_str(&symbol[i..i + len]);
            i += len;
        }
    }

    out
}

/// Byte length of the UTF-8 character starting with `first` (1 for ASCII).
fn utf8_char_len(first: u8) -> usize {
    match first {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => 1, // stray continuation byte: copy through one byte at a time
    }
}

/// Shortens a long module path to its last few segments (currently three last meaningful segments).
///
/// # Examples
///
/// ```text
/// tokio::runtime::task::trace::trace_with
///     => task::trace::trace_with
/// long_poll::linux::normal_job
///     => long_poll::linux::normal_job   // unchanged: 3 segments
/// long_poll::linux::normal_job::{closure#0}
///     => linux::normal_job::{closure#0} // {closure#0} counts as a regular segment
/// my_app::a::b::c::d::{{closure}}
///     => b::c::d::{{closure}}           // the trailing {{closure}} run is always kept
/// ```
pub(crate) fn shorten_path(symbol: &str) -> String {
    let segments = split_segments(symbol);
    let mut closures = 0usize;

    for segment in segments.iter().rev() {
        if *segment == "{{closure}}" {
            closures += 1;
        } else {
            break;
        }
    }

    let meaningful = segments.len() - closures;

    if meaningful <= 3 {
        return symbol.to_string();
    }

    segments[meaningful - 3..].join("::")
}

/// A parsed trait method of the form `<ImplType as Trait>::method`.
struct TraitImplMethod<'a> {
    type_id: &'a str,
    trait_id: &'a str,
    method: &'a str,
}

/// Splits a trait implementation symbol `<ImplType as Trait>::method` into
/// its three parts.
///
/// ```text
/// <alloc::vec::Vec<u8> as core::fmt::Debug>::fmt
///     => ("alloc::vec::Vec<u8>", "core::fmt::Debug", "fmt")
/// ```
fn parse_trait_impl(symbol: &str) -> Option<TraitImplMethod<'_>> {
    if !symbol.starts_with('<') {
        return None;
    }

    let bytes = symbol.as_bytes();
    let group_close = find_matching_angle(bytes, 0)?;
    let inner = &symbol[1..group_close];
    let (as_at, ..) = scan_nesting(inner.as_bytes()).find(|&(i, b, nesting)| {
        b == b' ' && nesting.is_top_level() && inner[i..].starts_with(" as ")
    })?;
    let type_id = &inner[..as_at];
    let trait_id = &inner[as_at + 4..];
    let method = symbol[group_close + 1..].strip_prefix("::")?;

    if type_id.is_empty() || trait_id.is_empty() || method.is_empty() {
        return None;
    }

    Some(TraitImplMethod {
        type_id,
        trait_id,
        method,
    })
}

/// Curates a raw (demangled) symbol into its display name:
///
/// - `<ImplType as Trait>::method` becomes `ShortType::method`, where the short type is `ImplType`
///   (potentially simplified). When that short name is tiny (a bare `R`, `Bs`, …), it falls back to
///   `Trait::method`.
/// - Other `::`-paths are stripped from their boring generic parameters and shortened to their last
///   few path segments.
/// - Anything else (single names, `0x…` addresses) passes through untouched.
///
/// # Examples
///
/// ```text
/// <dial9_tokio_telemetry::traced::TracedFuture<long_poll::linux::run::{closure#0}::{closure#0}> as core::future::future::Future>::poll
///     => TracedFuture::poll
/// <alloc::vec::Vec<u8, alloc::alloc::Global> as core::fmt::Debug>::fmt
///     => Vec::fmt
/// <(alloc::string::String, alloc::string::String) as core::clone::Clone>::clone
///     => (String, String)::clone
/// tokio::io::util::read_to_end::read_to_end_internal::<&mut alloc::vec::Vec<u8>, tokio::net::tcp::stream::TcpStream>
///     => util::read_to_end::read_to_end_internal::<&mut alloc::vec::Vec<u8>,tokio::net::tcp::stream::TcpStream>
/// tokio::time::sleep::Sleep<Fut>
///     => time::sleep::Sleep
/// long_poll::linux::normal_job::{closure#0}
///     => linux::normal_job::{closure#0}
/// main
///     => main
/// poll_elapsed
///     => poll_elapsed
/// 0x0000559e4a3b1123
///     => 0x0000559e4a3b1123
/// ```
pub(crate) fn curate_symbol(raw_symbol: &str) -> String {
    if raw_symbol.is_empty() || raw_symbol.starts_with("0x") {
        return raw_symbol.to_string();
    }

    if let Some(TraitImplMethod {
        type_id,
        trait_id,
        method,
    }) = parse_trait_impl(raw_symbol)
    {
        let short_type = short_type_name(type_id);
        if short_type.chars().count() <= 2 {
            format!("{}::{}", short_type_name(trait_id), method)
        } else {
            format!("{}::{}", short_type, method)
        }
    } else if raw_symbol.contains("::") {
        shorten_path(&strip_boring_generics(raw_symbol))
    } else {
        raw_symbol.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cases where the port must agree exactly with the JS viewer
    /// (node-verified against `dial9-viewer/ui/trace_parser.js`).
    #[test]
    fn curate_matches_viewer_on_non_nested_symbols() {
        let cases = [
            (
                "<tokio::time::sleep::Sleep as core::future::future::Future>::poll",
                "Sleep::poll",
            ),
            // ≤2-char impl type falls back to Trait::method (viewer rule).
            ("<R as Runtime>::block_on", "Runtime::block_on"),
            (
                "<hyper::client::conn::http::H1<Fut, T> as Poll>::poll",
                "Poll::poll",
            ),
            ("core::future::future::Future::poll", "future::Future::poll"),
            (
                "foo::bar::baz::qux::{{closure}}::{{closure}}",
                "bar::baz::qux::{{closure}}::{{closure}}",
            ),
            (
                "tokio::time::sleep::sleep::{{closure}}",
                "time::sleep::sleep::{{closure}}",
            ),
            (
                "<u8 as alloc::vec::spec_from_elem::SpecFromElem>::from_elem::<alloc::alloc::Global>",
                "SpecFromElem::from_elem::<alloc::alloc::Global>",
            ),
            ("0xdeadbeef", "0xdeadbeef"),
            ("main", "main"),
        ];
        for (raw, expected) in cases {
            assert_eq!(curate_symbol(raw), expected, "input: {raw}");
        }
    }

    /// Symbols carrying nested generics: the viewer's non-nesting regex
    /// shears generic tails and emits broken names (e.g. `Global>::fmt`);
    /// the Rust port parses nesting properly and emits a balanced, valid name.
    #[test]
    fn curate_wins_on_nested_generics() {
        let cases = [
            (
                "<alloc::vec::Vec<u8, alloc::alloc::Global> as core::fmt::Debug>::fmt",
                "Vec::fmt",
            ),
            (
                "<dial9_tokio_telemetry::traced::TracedFuture<long_poll::linux::run::{closure#0}::{closure#0}> as core::future::future::Future>::poll",
                "TracedFuture::poll",
            ),
            (
                "<dial9_tokio_telemetry::traced::WakeTraced<dial9_tokio_telemetry::task_dumped::TaskDumped<long_poll::linux::slow_poller::{closure#0}>> as core::future::future::Future>::poll",
                "WakeTraced::poll",
            ),
            (
                "<core::option::Option<alloc::string::String> as core::clone::Clone>::clone",
                "Option::clone",
            ),
            (
                "<alloc::boxed::Box<dyn std::error::Error> as core::fmt::Debug>::fmt",
                "Box::fmt",
            ),
            (
                "<core::future::poll_fn::PollFn<<tokio::net::tcp::stream::TcpStream>::connect_mio::{closure#0}::{closure#0}> as core::future::future::Future>::poll",
                "PollFn::poll",
            ),
            (
                "<tokio::io::util::read_to_end::ReadToEnd<tokio::net::tcp::stream::TcpStream> as core::future::future::Future>::poll",
                "ReadToEnd::poll",
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(curate_symbol(raw), expected, "input: {raw}");
        }
    }

    /// Curated names must stay balanced, valid Rust: no stray `>` or `<>`.
    #[test]
    fn curated_names_never_have_stray_angle_brackets() {
        let corpus = [
            "<alloc::raw_vec::RawVecInner>::grow_amortized",
            "<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>",
            "tokio::runtime::task::trace::trace_with::<<dial9_tokio_telemetry::task_dumped::FrameBuf>::capture<long_poll::linux::slow_poller::{closure#0}>::{closure#0}, <dial9_tokio_telemetry::task_dumped::FrameBuf>::capture<long_poll::linux::slow_poller::{closure#0}>::{closure#1}, ()>",
            "tokio::io::util::read_to_end::poll_read_to_end::<&mut alloc::vec::Vec<u8>, tokio::net::tcp::stream::TcpStream>",
            "<alloc::vec::Vec<u8>>::append_elements",
        ];
        for raw in corpus {
            let curated = curate_symbol(raw);
            let mut depth = 0i32;
            for b in curated.bytes() {
                match b {
                    b'<' => depth += 1,
                    b'>' => depth -= 1,
                    _ => {}
                }
                assert!(depth >= 0, "unbalanced '>' in {curated:?} (from {raw:?})");
            }
            assert_eq!(depth, 0, "unbalanced '<' in {curated:?} (from {raw:?})");
            assert!(!curated.contains("<>"), "empty <> in {curated:?}");
        }
    }

    #[test]
    fn strip_boring_generics_removes_boring_params() {
        assert_eq!(strip_boring_generics("PollFn<Fut>"), "PollFn");
        assert_eq!(strip_boring_generics("Req<T>"), "Req");
        assert_eq!(strip_boring_generics("H1<Fut, T>"), "H1");
        assert_eq!(strip_boring_generics("Map<Res, InnerFuture>"), "Map");
        // Interesting params survive; surviving groups are re-joined without
        // spaces exactly like the viewer's `kept.join(",")`.
        assert_eq!(
            strip_boring_generics("Vec<u8, alloc::alloc::Global>"),
            "Vec<u8,alloc::alloc::Global>"
        );
        assert_eq!(strip_boring_generics("Option<T>"), "Option");
        // Nested groups are filtered recursively.
        assert_eq!(strip_boring_generics("Outer<Vec<Fut>>"), "Outer<Vec>");
        // Non-generic text passes through untouched.
        assert_eq!(
            strip_boring_generics("tokio::time::sleep::Sleep"),
            "tokio::time::sleep::Sleep"
        );
        // Unbalanced `<` is kept as-is and the rest passes through.
        assert_eq!(strip_boring_generics("weird<Fut"), "weird<Fut");
        // `->` arrows inside groups do not confuse the nesting scan.
        assert_eq!(
            strip_boring_generics("map::<fn() -> Fut>"),
            "map::<fn() -> Fut>"
        );
    }

    #[test]
    fn last_segment_keeps_generic_group_glued() {
        assert_eq!(
            last_segment("alloc::vec::Vec<u8,alloc::alloc::Global>"),
            "Vec<u8,alloc::alloc::Global>"
        );
        assert_eq!(last_segment("tokio::time::sleep::Sleep"), "Sleep");
        assert_eq!(last_segment("solo"), "solo");
        assert_eq!(last_segment(""), "");
        assert_eq!(last_segment("foo::"), "");
    }

    #[test]
    fn shorten_path_keeps_last_three_segments() {
        assert_eq!(shorten_path("a::b::c"), "a::b::c");
        assert_eq!(shorten_path("a::b::c::d"), "b::c::d");
        assert_eq!(
            shorten_path("foo::bar::baz::qux::{{closure}}::{{closure}}"),
            "bar::baz::qux::{{closure}}::{{closure}}"
        );
        // A trailing closure run never counts toward the 3-segment limit.
        assert_eq!(shorten_path("a::b::c::{{closure}}"), "a::b::c::{{closure}}");
    }

    #[test]
    fn parse_trait_impl_splits_nested_impl_types() {
        let TraitImplMethod { type_id, trait_id, method } = parse_trait_impl(
            "<dial9_tokio_telemetry::traced::TracedFuture<long_poll::linux::run> as core::future::future::Future>::poll",
        )
        .unwrap();
        assert_eq!(
            type_id,
            "dial9_tokio_telemetry::traced::TracedFuture<long_poll::linux::run>"
        );
        assert_eq!(trait_id, "core::future::future::Future");
        assert_eq!(method, "poll");
        // No `as` → not a trait impl.
        assert!(parse_trait_impl("<alloc::raw_vec::RawVecInner>::grow_amortized").is_none());
        // `as` inside a nested generic group is not the separator; the
        // top-level one after `::Qux` is.
        let TraitImplMethod {
            type_id,
            trait_id,
            method,
        } = parse_trait_impl("<Foo<Bar as Baz>::Qux as Trait>::m").unwrap();
        assert_eq!(type_id, "Foo<Bar as Baz>::Qux");
        assert_eq!(trait_id, "Trait");
        assert_eq!(method, "m");
        assert!(parse_trait_impl("plain::path").is_none());
    }

    #[test]
    fn turbofish_generics_stay_glued_to_their_function_name() {
        // `capture::<T>` — the `::` before `<` is a turbofish, not a path
        // separator, so it must not create a segment boundary.
        assert_eq!(
            curate_symbol(
                "<dial9_tokio_telemetry::task_dumped::FrameBuf>::capture::<long_poll::linux::run::{closure#0}::{closure#0}>::{closure#0}",
            ),
            "<dial9_tokio_telemetry::task_dumped::FrameBuf>::capture::<long_poll::linux::run::{closure#0}::{closure#0}>::{closure#0}",
        );
        assert_eq!(last_segment("foo::bar::<T>"), "bar::<T>");
        assert_eq!(shorten_path("a::b::c::<T>"), "a::b::c::<T>");
        assert_eq!(shorten_path("a::b::c::d::<T>"), "b::c::d::<T>");
    }

    #[test]
    fn turbofish_separator_is_removed_when_all_args_are_boring() {
        assert_eq!(
            strip_boring_generics("my_app::worker::run::<T>"),
            "my_app::worker::run"
        );
        assert_eq!(
            strip_boring_generics("app::worker::run::<Fut>::{{closure}}"),
            "app::worker::run::{{closure}}"
        );
        assert_eq!(
            strip_boring_generics("my_app::worker::run::<T, Fut>"),
            "my_app::worker::run"
        );
        assert_eq!(strip_boring_generics("::<T>"), "");
        assert_eq!(
            curate_symbol("my_app::worker::run::<T>"),
            "my_app::worker::run"
        );
        assert_eq!(
            curate_symbol("app::worker::run::<Fut>::{{closure}}"),
            "app::worker::run::{{closure}}"
        );
        assert_eq!(
            curate_symbol("a::b::c::d::<T>::{{closure}}"),
            "b::c::d::{{closure}}"
        );
    }

    #[test]
    fn tuple_impl_types_are_shortened_whole() {
        // A tuple impl type must never be broken mid-type (the JS port
        // produces `String)::clone` here).
        assert_eq!(
            curate_symbol(
                "<(alloc::string::String, alloc::string::String) as core::clone::Clone>::clone"
            ),
            "(String, String)::clone",
        );
        // Tuple parameters inside generic groups are not comma-split; kept
        // parameters keep their original inner spacing.
        assert_eq!(
            strip_boring_generics("alloc::collections::BTreeMap<(u8, u8), alloc::string::String>"),
            "alloc::collections::BTreeMap<(u8, u8),alloc::string::String>",
        );
    }

    #[test]
    fn slice_and_array_impl_types_preserve_boundaries() {
        let cases = [
            (
                "<[alloc::string::String] as core::fmt::Debug>::fmt",
                "[String]::fmt",
            ),
            (
                "<[alloc::string::String; 4] as core::fmt::Debug>::fmt",
                "[String; 4]::fmt",
            ),
            (
                "<[alloc::vec::Vec<u8, alloc::alloc::Global>] as core::fmt::Debug>::fmt",
                "[Vec]::fmt",
            ),
            (
                "<[[alloc::string::String; 4]; 2] as core::fmt::Debug>::fmt",
                "[[String; 4]; 2]::fmt",
            ),
            (
                "<[(alloc::string::String, alloc::vec::Vec<u8>); 4] as core::fmt::Debug>::fmt",
                "[(String, Vec); 4]::fmt",
            ),
            (
                "<&[alloc::string::String] as core::fmt::Debug>::fmt",
                "&[String]::fmt",
            ),
            (
                "<&mut [alloc::vec::Vec<u8>] as core::fmt::Debug>::fmt",
                "&mut [Vec]::fmt",
            ),
            ("<[u8; 32] as core::fmt::Debug>::fmt", "[u8; 32]::fmt"),
        ];
        for (raw, expected) in cases {
            assert_eq!(curate_symbol(raw), expected, "input: {raw}");
        }
    }

    /// Malformed symbols (a stray leading `>`, unbalanced groups) must curate
    /// to *something* rather than panic: a panic here unwinds the uploader
    /// thread and silently ends profiling for the rest of the run.
    #[test]
    fn malformed_symbols_never_panic() {
        let corpus = [
            ">foo::bar::baz::qux",
            ">",
            "->",
            ">>::a",
            "<>",
            "<(>, a) as T>::m",
            "(>a, b)::c",
            "a::b>::c::d",
            "<a as",
            "::",
            ":::",
            "[a",
            "]a::b",
            "[]",
            "[;]",
            "&",
        ];
        for raw in corpus {
            let _ = curate_symbol(raw);
            let _ = split_top_level_commas(raw);
            let _ = short_type_name(raw);
        }
        assert_eq!(shorten_path(">foo::bar::baz::qux"), "bar::baz::qux");
        assert_eq!(split_top_level_commas(">a,b"), [">a", "b"]);
    }
}
