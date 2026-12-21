#!/usr/bin/env bash

# Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
# SPDX-License-Identifier: Apache-2.0

# Fixes RUSTSEC advisories (vulnerable, unsound and yanked crates) by updating the lockfile of each
# given Cargo workspace to patched, MSRV-compatible versions, then regenerates its
# LICENSE-3rdparty.csv. Only Cargo.lock and LICENSE-3rdparty.csv files are modified: advisories that
# need a manifest change (no patched version on the locked major, or a fix requiring a newer Rust
# than a crate's rust-version) are reported as unresolved.
#
# Writes a markdown report to $REPORT (default: stdout).
#
# Requires cargo-deny, jq and dd-rust-license-tool.

set -euo pipefail
shopt -s inherit_errexit

usage() {
    cat <<EOF
Usage: $0 <workspace-dir>...

Fix RUSTSEC advisories in the lockfile of each Cargo workspace directory (e.g. . instrumentation).
EOF
}

case "${1:-}" in
    -h | --help)
        usage
        exit 0
        ;;
    "")
        usage
        exit 1
        ;;
esac

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && cd .. && pwd)"
REPORT="${REPORT:-/dev/stdout}"

# Never pick a version that needs a newer Rust than the workspace's rust-version
export CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback

# Prints the JSON lines of `cargo deny check advisories` on the workspace. Fails, with the
# cargo-deny output on stderr, when the check did not complete (advisory database fetch or lock,
# cargo metadata...), as opposed to completing and finding advisories.
deny_check() {
    local workspace="$1"
    local output summary errors
    local status=0

    output="$(cargo deny --manifest-path "${workspace}/Cargo.toml" --color never --format json \
        check advisories 2>&1)" || status=$?
    # A completed check ends with a summary; it is missing when cargo-deny bailed out
    summary="$(jq -cR 'fromjson? | select(.type == "summary")' <<< "${output}")"
    errors="$(jq -r '.fields.advisories.errors // empty' <<< "${summary}")"
    if [ -z "${errors}" ] || { [ "${status}" -ne 0 ] && [ "${errors}" -eq 0 ]; }; then
        echo "ERROR: cargo deny check advisories failed on ${workspace} (exit code ${status}):" >&2
        echo "${output}" >&2
        return 1
    fi
    echo "${output}"
}

# Prints one "<id>\t<crate>@<version>\t<message>" line per fixable diagnostic of the workspace
advisories() {
    local workspace="$1"
    local output

    output="$(deny_check "${workspace}")"
    jq -rR 'fromjson? | select(.type == "diagnostic") | .fields
        | select(.code == "vulnerability" or .code == "unsound" or .code == "yanked")
        | [(.advisory.id // .code), (.graphs[0].Krate | "\(.name)@\(.version)"), .message]
        | @tsv' <<< "${output}" | sort -u
}

# Updates every crate listed by `advisories` on stdin, and prints the lockfile changes. Extra
# arguments are passed to `cargo update`.
update_crates() {
    local workspace="$1"
    shift
    local crate output

    while read -r crate; do
        if ! output="$(cd "${workspace}" && cargo update "$@" -p "${crate}" 2>&1)"; then
            # The crate can already have been updated along with a previous one: that's expected.
            # Any other failure (registry, resolution...) is not.
            if ! grep -qF "did not match any packages" <<< "${output}"; then
                echo "ERROR: cargo update -p ${crate} failed on ${workspace}:" >&2
                echo "${output}" >&2
                return 1
            fi
        fi
        grep -E '^\s+(Updating|Adding|Removing) ' <<< "${output}" | grep -vF 'Updating crates.io index' || true
    done < <(cut -f2 | sort -u)
}

# Prints the advisories as a markdown list
markdown_list() {
    awk -F'\t' '{ print "- `" $2 "`: " $1 " (" $3 ")" }'
}

fix_workspace() {
    local workspace="$1"
    local before after changes recursive_changes

    before="$(advisories "${workspace}")"
    echo "### \`${workspace}\`"
    echo ""
    if [ -z "${before}" ]; then
        echo "No advisories."
        echo ""
        return
    fi

    changes="$(update_crates "${workspace}" <<< "${before}")"
    after="$(advisories "${workspace}")"
    if [ -n "${after}" ]; then
        # The patched version may need newer dependencies than the locked ones: also update the
        # dependencies of the crates still affected, and only of those, to keep the change small
        # Assigned on its own so that a failure stops the script
        recursive_changes="$(update_crates "${workspace}" --recursive <<< "${after}")"
        changes="$(printf '%s\n%s' "${changes}" "${recursive_changes}")"
        changes="$(grep -v '^$' <<< "${changes}" || true)"
        after="$(advisories "${workspace}")"
    fi

    echo "Advisories found:"
    echo ""
    markdown_list <<< "${before}"
    echo ""
    if [ -n "${changes}" ]; then
        echo "Lockfile changes:"
        echo ""
        echo '```'
        sed -E 's/^\s+//' <<< "${changes}"
        echo '```'
        echo ""
        dd-rust-license-tool --manifest-path "${workspace}/Cargo.toml" dump > "${workspace}/LICENSE-3rdparty.csv"
    fi
    if [ -n "${after}" ]; then
        echo "**Unresolved** (need a manifest change, or a newer Rust than the workspace's rust-version):"
        echo ""
        markdown_list <<< "${after}"
        echo ""
    fi
}

cd "${ROOT_DIR}"
{
    echo "## RUSTSEC advisories"
    echo ""
    for workspace in "$@"; do
        fix_workspace "${workspace}"
    done
} > "${REPORT}"
