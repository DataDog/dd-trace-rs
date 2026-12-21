#!/usr/bin/env bash

# Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
# SPDX-License-Identifier: Apache-2.0

# Fixes RUSTSEC advisories (vulnerable, unsound and yanked crates) by updating the lockfile of each
# given Cargo workspace to patched, MSRV-compatible versions, then regenerates its
# LICENSE-3rdparty.csv. Only Cargo.lock and LICENSE-3rdparty.csv files are modified: advisories that
# need a manifest change (no patched version on the locked major, or a fix requiring a newer Rust
# than the MSRV) are reported as unresolved.
#
# The MSRV of a workspace is the rust-version of its root manifest ([workspace.package], or
# [package]), or $MSRV when set. An update is reverted when it locks a dependency declaring a newer
# rust-version than the MSRV: Cargo's fallback resolver only prefers compatible versions, it still
# picks an incompatible one when no compatible version satisfies the requirements. Dependencies that
# declare no rust-version can't be checked.
#
# Writes a markdown report to $REPORT (default: stdout).
#
# Requires cargo-deny, jq, python3 (3.11+) and dd-rust-license-tool.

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

# Prefer versions compatible with the workspace's rust-version (see msrv_incompatible for the check)
export CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback
# Same collation for sort and comm
export LC_ALL=C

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

# Comparable form of a Rust version ("1.85" -> [1, 85, 0])
JQ_VERSION='def version: split(".") | map(tonumber? // 0) | (. + [0, 0, 0])[:3];'

# Prints the MSRV of the workspace: $MSRV, or the rust-version of its root manifest. Members may
# declare a lower one, but the workspace as a whole is built and tested with this one.
workspace_msrv() {
    local workspace="$1"
    local msrv="${MSRV:-}"

    if [ -z "${msrv}" ]; then
        msrv="$(python3 -I -c '
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    manifest = tomllib.load(f)
for table in (manifest.get("workspace", {}).get("package", {}), manifest.get("package", {})):
    if isinstance(table.get("rust-version"), str):
        print(table["rust-version"])
        break
' "${workspace}/Cargo.toml")"
    fi
    if [ -z "${msrv}" ]; then
        echo "ERROR: no rust-version declared in ${workspace}/Cargo.toml, can't check the MSRV of the updates" >&2
        return 1
    fi
    echo "${msrv}"
}

# Prints "<crate>@<version> (requires Rust <rust-version>)" for each locked dependency of the
# workspace declaring a newer rust-version than the MSRV. --all-features lists every package of the
# lockfile; workspace members (no source) are not dependencies.
msrv_incompatible() {
    local workspace="$1"
    local msrv="$2"

    cargo metadata --format-version 1 --locked --all-features --manifest-path "${workspace}/Cargo.toml" |
        jq -r --arg msrv "${msrv}" "${JQ_VERSION}"' .packages[]
            | select(.source != null and .rust_version != null)
            | select((.rust_version | version) > ($msrv | version))
            | "\(.name)@\(.version) (requires Rust \(.rust_version))"' |
        sort -u
}

# Updates every crate listed by `advisories` on stdin, and prints the lockfile changes. An update
# locking a package incompatible with the MSRV, and not already in the msrv_incompatible baseline
# file, is reverted and recorded in the rejected file as "<crate>\t<incompatible packages>". Extra
# arguments are passed to `cargo update`.
update_crates() {
    local workspace="$1"
    local msrv="$2"
    local baseline="$3"
    local rejected="$4"
    shift 4
    local crate output added backup

    backup="$(mktemp)"
    while read -r crate; do
        cp "${workspace}/Cargo.lock" "${backup}"
        if ! output="$(cd "${workspace}" && cargo update "$@" -p "${crate}" 2>&1)"; then
            # The crate can already have been updated along with a previous one: that's expected.
            # Any other failure (registry, resolution...) is not.
            if ! grep -qF "did not match any packages" <<< "${output}"; then
                echo "ERROR: cargo update -p ${crate} failed on ${workspace}:" >&2
                echo "${output}" >&2
                rm -f "${backup}"
                return 1
            fi
            continue
        fi

        added="$(msrv_incompatible "${workspace}" "${msrv}" | comm -13 "${baseline}" -)"
        if [ -n "${added}" ]; then
            cp "${backup}" "${workspace}/Cargo.lock"
            printf '%s\t%s\n' "${crate}" "$(paste -sd ',' <<< "${added}" | sed 's/,/, /g')" >> "${rejected}"
            continue
        fi
        grep -E '^\s+(Updating|Adding|Removing) ' <<< "${output}" | grep -vF 'Updating crates.io index' || true
    done < <(cut -f2 | sort -u)
    rm -f "${backup}"
}

# Prints the advisories as a markdown list
markdown_list() {
    awk -F'\t' '{ print "- `" $2 "`: " $1 " (" $3 ")" }'
}

fix_workspace() {
    local workspace="$1"
    local before after changes recursive_changes msrv baseline rejected

    before="$(advisories "${workspace}")"
    echo "### \`${workspace}\`"
    echo ""
    if [ -z "${before}" ]; then
        echo "No advisories."
        echo ""
        return
    fi

    msrv="$(workspace_msrv "${workspace}")"
    # Packages already incompatible before the updates are not the updates' doing
    baseline="${TMP_DIR}/baseline"
    rejected="${TMP_DIR}/rejected"
    msrv_incompatible "${workspace}" "${msrv}" > "${baseline}"
    : > "${rejected}"

    changes="$(update_crates "${workspace}" "${msrv}" "${baseline}" "${rejected}" <<< "${before}")"
    after="$(advisories "${workspace}")"
    if [ -n "${after}" ]; then
        # The patched version may need newer dependencies than the locked ones: also update the
        # dependencies of the crates still affected, and only of those, to keep the change small.
        # Assigned on its own so that a failure stops the script.
        recursive_changes="$(update_crates "${workspace}" "${msrv}" "${baseline}" "${rejected}" --recursive <<< "${after}")"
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
        echo "**Unresolved** (need a manifest change, or a newer Rust than the MSRV, ${msrv}):"
        echo ""
        markdown_list <<< "${after}"
        echo ""
    fi
    if [ -s "${rejected}" ]; then
        echo "Updates reverted because they lock packages requiring a newer Rust than the MSRV (${msrv}):"
        echo ""
        sort -u "${rejected}" | awk -F'\t' '{ print "- `" $1 "`: " $2 }'
        echo ""
    fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cd "${ROOT_DIR}"
{
    echo "## RUSTSEC advisories"
    echo ""
    for workspace in "$@"; do
        fix_workspace "${workspace}"
    done
} > "${REPORT}"
