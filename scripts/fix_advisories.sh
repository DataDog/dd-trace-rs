#!/usr/bin/env bash

# Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
# SPDX-License-Identifier: Apache-2.0

# Fixes the RUSTSEC advisories (vulnerable, unsound and yanked crates) of the root workspace by
# updating Cargo.lock to patched, MSRV-compatible versions, then regenerates LICENSE-3rdparty.csv.
# Only those two files are modified: advisories that need a manifest change (no patched version on
# the locked major, or a fix requiring a newer Rust than the MSRV) are reported as unresolved.
#
# The MSRV is the highest rust-version of the workspace members. An update is reverted when it locks
# a dependency declaring a newer rust-version: Cargo's fallback resolver only prefers compatible
# versions, it still picks an incompatible one when no compatible version satisfies the
# requirements. Dependencies that declare no rust-version can't be checked.
#
# Writes a markdown report to $REPORT (default: stdout).
#
# Requires cargo-deny, at the version pinned in .github/workflows/fix-advisories.yaml as its JSON
# output is parsed, jq and dd-rust-license-tool.

set -euo pipefail
shopt -s inherit_errexit

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && cd .. && pwd)"
REPORT="${REPORT:-/dev/stdout}"

# Prefer versions compatible with the rust-version (see msrv_incompatible for the check)
export CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback
# Same collation for sort and comm
export LC_ALL=C
# The lockfile changes are read from the cargo update output: no color codes, even when the
# environment asks for them
export CARGO_TERM_COLOR=never

# Comparable form of a Rust version ("1.85" -> [1, 85, 0])
JQ_VERSION='def version: split(".") | map(tonumber? // 0) | (. + [0, 0, 0])[:3];'

# Prints the JSON lines of `cargo deny check advisories`. Fails, with the cargo-deny output on
# stderr, when the check did not complete (advisory database fetch or lock, cargo metadata...), as
# opposed to completing and finding advisories.
#
# --all-features: without it, the dependencies only reachable through optional features (such as
# the TLS stack of datadog-opentelemetry's `https` feature) are not checked.
deny_check() {
    local output summary errors incomplete
    local status=0

    output="$(cargo deny --all-features --color never --format json check advisories 2>&1)" || status=$?
    # A completed check ends with a summary; it is missing when cargo-deny bailed out
    summary="$(jq -cR 'fromjson? | select(.type == "summary")' <<< "${output}")"
    errors="$(jq -r '.fields.advisories.errors // empty' <<< "${summary}")"
    # The check can also end with a summary without having checked everything: when the crates.io
    # index can't be read, the yanked crates are not checked, which cargo-deny only reports as
    # diagnostics
    incomplete="$(jq -rR 'fromjson? | select(.type == "diagnostic") | .fields
        | select(.code == "index-failure" or .code == "index-cache-load-failure") | .code' <<< "${output}")"
    if [ -z "${errors}" ] || { [ "${status}" -ne 0 ] && [ "${errors}" -eq 0 ]; } || [ -n "${incomplete}" ]; then
        echo "ERROR: cargo deny check advisories failed (exit code ${status}):" >&2
        echo "${output}" >&2
        return 1
    fi
    echo "${output}"
}

# Prints one "<id>\t<crate>@<version>\t<message>" line per fixable diagnostic
advisories() {
    local output

    output="$(deny_check)"
    jq -rR 'fromjson? | select(.type == "diagnostic") | .fields
        | select(.code == "vulnerability" or .code == "unsound" or .code == "yanked")
        | [(.advisory.id // .code), (.graphs[0].Krate | "\(.name)@\(.version)"), .message]
        | @tsv' <<< "${output}" | sort -u
}

# Prints the MSRV: the highest rust-version of the workspace members, as the workspace is built
# as a whole
workspace_msrv() {
    local msrv

    msrv="$(cargo metadata --format-version 1 --locked --no-deps |
        jq -r "${JQ_VERSION}"' [.packages[].rust_version | select(. != null)] | max_by(version) // empty')"
    if [ -z "${msrv}" ]; then
        echo "ERROR: no rust-version declared, can't check the MSRV of the updates" >&2
        return 1
    fi
    echo "${msrv}"
}

# Prints "<crate>@<version> (requires Rust <rust-version>)" for each locked dependency declaring a
# newer rust-version than the MSRV. --all-features lists every package of the lockfile; workspace
# members (no source) are not dependencies.
msrv_incompatible() {
    local msrv="$1"

    cargo metadata --format-version 1 --locked --all-features |
        jq -r --arg msrv "${msrv}" "${JQ_VERSION}"' .packages[]
            | select(.source != null and .rust_version != null)
            | select((.rust_version | version) > ($msrv | version))
            | "\(.name)@\(.version) (requires Rust \(.rust_version))"' |
        sort -u
}

# Updates every crate listed by `advisories` on stdin, and prints the lockfile changes. An update
# locking a package incompatible with the MSRV, and not already in the msrv_incompatible baseline
# file, is reverted and recorded in the rejected file as "<crate>\t<incompatible packages>". An
# update Cargo can't resolve is recorded in the unresolvable file as "<crate>\t<reason>". Extra
# arguments are passed to `cargo update`.
update_crates() {
    local msrv="$1"
    local baseline="$2"
    local rejected="$3"
    local unresolvable="$4"
    shift 4
    local crate output added
    local backup="${TMP_DIR}/Cargo.lock"

    while read -r crate; do
        cp Cargo.lock "${backup}"
        if ! output="$(cargo update "$@" -p "${crate}" 2>&1)"; then
            if grep -qF "did not match any packages" <<< "${output}"; then
                # The crate was already updated along with a previous one
                continue
            fi
            if grep -qF "failed to select a version" <<< "${output}"; then
                # No version satisfies the requirements, such as a yanked version that a
                # dependency requires exactly: the advisory stays unresolved, the others can
                # still be fixed
                cp "${backup}" Cargo.lock
                printf '%s\t%s\n' "${crate}" "$(cargo_error "${output}")" >> "${unresolvable}"
                continue
            fi
            # Any other failure (registry, network...) means the update could not be tried
            echo "ERROR: cargo update -p ${crate} failed:" >&2
            echo "${output}" >&2
            return 1
        fi

        added="$(msrv_incompatible "${msrv}" | comm -13 "${baseline}" -)"
        if [ -n "${added}" ]; then
            cp "${backup}" Cargo.lock
            printf '%s\t%s\n' "${crate}" "$(paste -sd ',' <<< "${added}" | sed 's/,/, /g')" >> "${rejected}"
            continue
        fi
        grep -E '^\s+(Updating|Downgrading|Adding|Removing) ' <<< "${output}" |
            grep -vF 'Updating crates.io index' || true
    done < <(cut -f2 | sort -u)
}

# Prints the error of a cargo output on one line ("<error>; <detail>; ...")
cargo_error() {
    sed -n '/^error: /,$p' <<< "$1" | grep -vE '^\s*$|^location searched' |
        sed -E 's/^error: //; s/^\s+//' | paste -sd ';' | sed 's/;/; /g'
}

# Prints the "<crate>\t<reason>" lines of the given file whose crate is still affected in the given
# `advisories` output, keeping the last line of each crate: a crate recorded by the first pass can
# have been fixed by the second one, or recorded again with another reason
still_affected() {
    local file="$1"
    local after="$2"

    awk -F'\t' '
        NR == FNR { affected[$1]; next }
        $1 in affected { if (!($1 in last)) order[++n] = $1; last[$1] = $0 }
        END { for (i = 1; i <= n; i++) print last[order[i]] }
    ' <(cut -f2 <<< "${after}") "${file}"
}

# Prints the advisories as a markdown list
markdown_list() {
    awk -F'\t' '{ print "- `" $2 "`: " $1 " (" $3 ")" }'
}

# Fixes the advisories, and prints the report
fix_advisories() {
    local before after changes recursive_changes msrv reverted unresolved_updates
    local baseline="${TMP_DIR}/baseline"
    local rejected="${TMP_DIR}/rejected"
    local unresolvable="${TMP_DIR}/unresolvable"
    local original_lockfile="${TMP_DIR}/Cargo.lock.original"

    echo "## RUSTSEC advisories"
    echo ""
    before="$(advisories)"
    if [ -z "${before}" ]; then
        echo "No advisories."
        return
    fi

    cp Cargo.lock "${original_lockfile}"
    msrv="$(workspace_msrv)"
    # Packages already incompatible before the updates are not the updates' doing
    msrv_incompatible "${msrv}" > "${baseline}"
    : > "${rejected}"
    : > "${unresolvable}"

    changes="$(update_crates "${msrv}" "${baseline}" "${rejected}" "${unresolvable}" <<< "${before}")"
    after="$(advisories)"
    if [ -n "${after}" ]; then
        # The patched version may need newer dependencies than the locked ones: also update the
        # dependencies of the crates still affected, and only of those, to keep the change small.
        # Assigned on its own so that a failure stops the script.
        recursive_changes="$(update_crates "${msrv}" "${baseline}" "${rejected}" "${unresolvable}" \
            --recursive <<< "${after}")"
        changes="$(printf '%s\n%s' "${changes}" "${recursive_changes}")"
        changes="$(grep -v '^$' <<< "${changes}" || true)"
        after="$(advisories)"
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
    fi
    # Based on the lockfile itself rather than on the reported changes, so that it can't be stale
    if ! cmp -s Cargo.lock "${original_lockfile}"; then
        dd-rust-license-tool dump > LICENSE-3rdparty.csv
    fi
    if [ -n "${after}" ]; then
        echo "**Unresolved** (need a manifest change, or a newer Rust than the MSRV, ${msrv}):"
        echo ""
        markdown_list <<< "${after}"
        echo ""
    fi
    reverted="$(still_affected "${rejected}" "${after}")"
    if [ -n "${reverted}" ]; then
        echo "Updates reverted because they lock packages requiring a newer Rust than the MSRV (${msrv}):"
        echo ""
        awk -F'\t' '{ print "- `" $1 "`: " $2 }' <<< "${reverted}"
        echo ""
    fi
    unresolved_updates="$(still_affected "${unresolvable}" "${after}")"
    if [ -n "${unresolved_updates}" ]; then
        echo "Updates Cargo could not resolve:"
        echo ""
        awk -F'\t' '{ print "- `" $1 "`: " $2 }' <<< "${unresolved_updates}"
        echo ""
    fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cd "${ROOT_DIR}"
fix_advisories > "${REPORT}"
