#!/usr/bin/env bash

# Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
# SPDX-License-Identifier: Apache-2.0

# Prepares a datadog-opentelemetry release *proposal* in the working tree:
#   1. bumps the (workspace-shared) crate version,
#   2. updates version references (README, lib.rs, bug report template) via
#      cargo-release `pre-release-replacements`,
#   3. prepends a changelog section listing the commits since the last stable release that touch
#      datadog-opentelemetry or datadog-telemetry-api (via git-cliff),
#   4. verifies the result (rustdocs build, reference consistency, publish dry-run).
#
# It intentionally does NOT commit, tag, publish, or push. The caller (the
# release-proposal workflow) opens the PR; tagging and publishing remain manual
# (git tag -> .github/workflows/publish.yaml -> scripts/publish-crate.sh).
#
# A pre-release (e.g. 0.7.0-rc.1) is opt-in for users: cargo never selects it for a plain
# requirement. So for a pre-release, steps 2 and 3 are skipped: the README, crate docs and bug
# report template keep pointing at the latest stable release, and the changelog is left to the
# next stable release, which lists every change since the previous stable one.

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m'

PACKAGE="datadog-opentelemetry"
API_PACKAGE="datadog-telemetry-api"
BASE_BRANCH="main"
DOC_TOOLCHAIN="nightly"
RUN_PUBLISH_DRY_RUN=true
ALLOW_DIRTY=false
CHECK_SYNC=true
CHECK_CODEX=true
CODEX_JIRA_URL="https://datadoghq.atlassian.net/jira/software/c/projects/APMSP/boards/29727?quickFilter=32571"

usage() {
    cat << EOF
Usage: $(basename "$0") [OPTIONS] <LEVEL|VERSION>

Prepares a $PACKAGE release proposal in the working tree (no commit/tag/publish).

Arguments:
    <LEVEL|VERSION>     A semver level (major|minor|patch|release|rc|beta|alpha)
                        or an exact version (e.g. 0.6.0 or 0.6.0-rc.1).

Options:
    -h, --help                  Show this help message
        --base-branch <NAME>    Branch to release from and verify sync against (default: $BASE_BRANCH).
                                Use a hotfix/release branch to cut a hotfix from an older line.
        --allow-dirty           Proceed even if the working tree has uncommitted changes
        --no-codex-check        Skip the Codex Findings review prompt/reminder
        --no-sync-check         Skip verifying HEAD matches the latest origin/<base-branch> commit
        --no-publish-dry-run    Skip the 'cargo publish --dry-run' verification step
        --doc-toolchain <NAME>  Rust toolchain used for the rustdocs build (default: $DOC_TOOLCHAIN)

Examples:
    $(basename "$0") minor
    $(basename "$0") 0.5.0
    $(basename "$0") --base-branch hotfix/0.5.x 0.5.1
EOF
}

LEVEL_OR_VERSION=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --base-branch) BASE_BRANCH="$2"; shift 2 ;;
        --allow-dirty) ALLOW_DIRTY=true; shift ;;
        --no-codex-check) CHECK_CODEX=false; shift ;;
        --no-sync-check) CHECK_SYNC=false; shift ;;
        --no-publish-dry-run) RUN_PUBLISH_DRY_RUN=false; shift ;;
        --doc-toolchain) DOC_TOOLCHAIN="$2"; shift 2 ;;
        -*) echo -e "${RED}Unknown option: $1${NC}" >&2; usage; exit 1 ;;
        *)
            if [ -n "$LEVEL_OR_VERSION" ]; then
                echo -e "${RED}❌ ERROR: unexpected extra argument '$1'${NC}" >&2
                exit 1
            fi
            LEVEL_OR_VERSION="$1"; shift ;;
    esac
done

if [ -z "$LEVEL_OR_VERSION" ]; then
    echo -e "${RED}❌ ERROR: missing <LEVEL|VERSION>${NC}" >&2
    echo "" >&2
    usage
    exit 1
fi

if [ "$CHECK_CODEX" = true ]; then
    echo -e "${BLUE}Codex Findings (Jira): $CODEX_JIRA_URL${NC}" >&2
    if [ -t 0 ]; then
        read -r -p "Have you reviewed them for this release? [y/N] " codex_ack
        case "$codex_ack" in
            y|Y|yes|Yes) ;;
            *)
                echo -e "${RED}❌ Aborting: please review them before releasing.${NC}" >&2
                exit 1
                ;;
        esac
    else
        echo -e "${BLUE}⚠️  Reminder: review the Codex Findings before releasing.${NC}" >&2
    fi
fi

# A dirty tree means the resulting commit would include unrelated changes, so fail early with a
# clear message unless the caller explicitly opts in with --allow-dirty.
if [ "$ALLOW_DIRTY" != true ] && [ -n "$(git status --porcelain)" ]; then
    echo -e "${RED}❌ ERROR: working tree is not clean. Commit or stash changes first, or pass --allow-dirty.${NC}" >&2
    exit 1
fi

# The proposal must be cut from the tip of the base branch; a stale checkout would list the wrong
# commits and bump from the wrong base. Verify HEAD matches the freshly-fetched origin/$BASE_BRANCH.
if [ "$CHECK_SYNC" = true ]; then
    echo -e "${BLUE}--- Checking sync with origin/$BASE_BRANCH ---${NC}"
    if ! git fetch --quiet origin "$BASE_BRANCH"; then
        echo -e "${RED}❌ ERROR: failed to fetch origin/$BASE_BRANCH${NC}" >&2
        exit 1
    fi
    local_head="$(git rev-parse HEAD)"
    remote_head="$(git rev-parse FETCH_HEAD)"
    if [ "$local_head" != "$remote_head" ]; then
        echo -e "${RED}❌ ERROR: HEAD is not in sync with the latest origin/$BASE_BRANCH commit.${NC}" >&2
        echo "   HEAD:                $local_head" >&2
        echo "   origin/$BASE_BRANCH: $remote_head" >&2
        echo "   Update to the latest $BASE_BRANCH (e.g. git pull --ff-only origin $BASE_BRANCH), or pass --no-sync-check." >&2
        exit 1
    fi
    echo -e "${GREEN}✓ In sync with origin/$BASE_BRANCH ($remote_head)${NC}"
fi

require_tool() {
    local tool="$1" hint="$2"
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo -e "${RED}❌ ERROR: $tool is required but was not found ($hint).${NC}" >&2
        exit 1
    fi
}
require_tool git-cliff "install: cargo install git-cliff"
require_tool cargo-release "install: cargo install cargo-release"
require_tool jq "install it via your package manager, e.g. apt-get install jq / brew install jq"

# macOS ships a BSD sed whose `-i` syntax differs from GNU sed (it requires a backup suffix
# argument and lacks some GNU extensions). Use GNU sed (`gsed`) on macOS and plain `sed` on Linux.
# Homebrew installs GNU sed as `gsed` (via the `gnu-sed` formula) to avoid shadowing the system BSD sed.
if [ "$(uname -s)" = "Darwin" ]; then
    if command -v gsed >/dev/null 2>&1; then
        SED="gsed"
    else
        echo -e "${RED}❌ ERROR: 'gsed' (GNU sed) is required on macOS but was not found.${NC}" >&2
        echo -e "   Install it with Homebrew: ${BLUE}brew install gnu-sed${NC}" >&2
        exit 1
    fi
else
    SED="sed"
fi

# A shallow clone hides older commits and tags
if [ "$(git rev-parse --is-shallow-repository)" = "true" ]; then
    echo -e "${RED}❌ ERROR: shallow clone detected; the changelog needs full history and tags.${NC}" >&2
    echo "   Run 'git fetch --unshallow --tags', or checkout with fetch-depth: 0 in CI." >&2
    exit 1
fi

crate_version() {
    cargo metadata --format-version=1 --no-deps \
        | jq -r --arg p "$PACKAGE" '.packages[] | select(.name == $p) | .version'
}

PREV_VERSION="$(crate_version)"
echo -e "${BLUE}Current version: $PREV_VERSION${NC}"

# Validate the argument: a semver level (including the prerelease levels), or an exact version
# (stable X.Y.Z or a prerelease X.Y.Z-<suffix>). For exact versions the requested value must differ
# from the current one and, when both are stable, be strictly greater. The monotonic check is
# limited to stable-vs-stable because `sort -V` mis-orders prereleases (it ranks 1.0.0-rc.1 above
# 1.0.0), which would otherwise wrongly reject finalizing a prerelease.
case "$LEVEL_OR_VERSION" in
    major|minor|patch|release|rc|beta|alpha) ;;
    *)
        if ! printf '%s' "$LEVEL_OR_VERSION" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'; then
            echo -e "${RED}❌ ERROR: '$LEVEL_OR_VERSION' is not a valid version or release level${NC}" >&2
            echo "   Expected a level (major|minor|patch|release|rc|beta|alpha) or a semver version (e.g. 0.6.0 or 0.6.0-rc.1)." >&2
            exit 1
        fi
        if [ "$LEVEL_OR_VERSION" = "$PREV_VERSION" ]; then
            echo -e "${RED}❌ ERROR: version $LEVEL_OR_VERSION is the same as the current version${NC}" >&2
            exit 1
        fi
        # Only guard ordering when neither version is a prerelease (contains a '-').
        case "$PREV_VERSION$LEVEL_OR_VERSION" in
            *-*) ;;
            *)
                highest="$(printf '%s\n%s\n' "$PREV_VERSION" "$LEVEL_OR_VERSION" | sort -V | tail -n1)"
                if [ "$highest" != "$LEVEL_OR_VERSION" ]; then
                    echo -e "${RED}❌ ERROR: version $LEVEL_OR_VERSION must be greater than the current version $PREV_VERSION${NC}" >&2
                    exit 1
                fi
                ;;
        esac
        ;;
esac

# 1. Bump the version (shared across the workspace via [workspace.package]).
echo -e "${BLUE}--- Bumping version ($LEVEL_OR_VERSION) ---${NC}"
cargo release version "$LEVEL_OR_VERSION" --package "$PACKAGE" --execute --no-confirm

# 2. Apply pre-release replacements (version references in docs). cargo-release skips them when
# bumping to a pre-release, since none of them sets `prerelease = true` (see
# datadog-opentelemetry/Cargo.toml).
echo -e "${BLUE}--- Updating version references ---${NC}"
cargo release replace --package "$PACKAGE" --execute --no-confirm

NEW_VERSION="$(crate_version)"
echo -e "${GREEN}Bumped $PREV_VERSION -> $NEW_VERSION${NC}"

if [ "$NEW_VERSION" = "$PREV_VERSION" ]; then
    echo -e "${RED}❌ ERROR: version did not change${NC}" >&2
    exit 1
fi

case "$NEW_VERSION" in
    *-*) IS_PRERELEASE=true ;;
    *)   IS_PRERELEASE=false ;;
esac

# The instrumentation crates are a separate workspace, so cargo-release does not touch them.
# Bump their datadog-opentelemetry dependency pin (kept as major.minor to match the existing
# style) and refresh that workspace's lockfile so it stays consistent with the released version.
# For a stable release keep the pin as major.minor; for a prerelease pin the exact version, since a
# caret requirement on major.minor (e.g. "0.6") does not match a prerelease (0.6.0-rc.1 < 0.6.0).
case "$NEW_VERSION" in
    *-*) version_req="$NEW_VERSION" ;;
    *)   version_req="$(printf '%s' "$NEW_VERSION" | cut -d. -f1,2)" ;;
esac
lambda_manifest="instrumentation/datadog-aws-lambda/Cargo.toml"
echo -e "${BLUE}--- Bumping datadog-opentelemetry pin in $lambda_manifest to $version_req ---${NC}"
"$SED" -i -E "s|(datadog-opentelemetry = \{ version = \")[^\"]+|\1${version_req}|g" "$lambda_manifest"
cargo update --manifest-path instrumentation/Cargo.toml --package datadog-opentelemetry

# 3. Prepend a changelog section listing the commits since the last stable release.
if [ "$IS_PRERELEASE" = true ]; then
    echo -e "${BLUE}--- Skipping changelog for pre-release $NEW_VERSION ---${NC}"
else
    echo -e "${BLUE}--- Populating changelog for $NEW_VERSION ---${NC}"
    CHANGELOG="$PACKAGE/CHANGELOG.md"
    # The previous tag: the most recent stable release tag reachable from HEAD (not merely the
    # highest version, which may live on another branch). Pre-release tags are excluded, so the
    # stable release after a pre-release lists everything since the previous stable release.
    previous_tag="$(git describe --tags --abbrev=0 --match "$PACKAGE-v*" --exclude "$PACKAGE-v*-*" 2>/dev/null || true)"

    # Only commits touching the released crates belong in their changelog; the repository also hosts
    # unrelated crates (e.g. dd-dial9, instrumentation/*) whose commits must not be listed here.
    cliff_paths=(--include-path "$PACKAGE/**" --include-path "$API_PACKAGE/**")

    # git-cliff renders the entries: a plain list with PR links, omitting chore/ci/docs/test (see
    # cliff.toml). Pass an explicit range when there is a previous tag; otherwise omit the range so
    # git-cliff walks all history. (An empty-string range argument makes git-cliff error, so the two
    # cases are branched rather than relying on array expansion.) The range must come before
    # --include-path, which takes multiple values and would otherwise swallow it as a path pattern.
    # Strip leading blank lines it emits.
    if [ -n "$previous_tag" ]; then
        echo "Listing commits since $previous_tag" >&2
        commits="$(git cliff --config cliff.toml "$previous_tag..HEAD" "${cliff_paths[@]}" 2>/dev/null | "$SED" '/./,$!d')"
    else
        echo "No previous $PACKAGE release tag found; listing all history" >&2
        commits="$(git cliff --config cliff.toml "${cliff_paths[@]}" 2>/dev/null | "$SED" '/./,$!d')"
    fi
    if [ -z "$commits" ]; then
        commits="- _No changes._"
    fi

    # Insert a new "## <version> (<date>)" section right after the "# Changelog" title line.
    release_date="$(date +'%b %d, %Y')"
    tmp="$(mktemp)"
    {
        printf '# Changelog\n\n'
        printf '## %s (%s)\n\n' "$NEW_VERSION" "$release_date"
        printf '%s\n\n' "$commits"
        # everything after the original "# Changelog" title line (drop its following blank line)
        tail -n +2 "$CHANGELOG" | "$SED" '1{/^$/d}'
    } > "$tmp"
    mv "$tmp" "$CHANGELOG"
fi

# 3a. Verify rustdocs still build (mirrors docs/releasing.md).
echo -e "${BLUE}--- Building rustdocs (+$DOC_TOOLCHAIN) ---${NC}"
RUSTDOCFLAGS="--cfg docsrs" cargo "+$DOC_TOOLCHAIN" doc --package "$PACKAGE" --package "$API_PACKAGE" --no-deps

# 3b. Verify every version reference now points at the new version.
echo -e "${BLUE}--- Verifying version references ---${NC}"
fail=0
check() {
    local description="$1" file="$2" pattern="$3"
    if ! grep -qF "$pattern" "$file"; then
        echo -e "${RED}  ✗ $description not updated in $file (expected '$pattern')${NC}" >&2
        fail=1
    else
        echo -e "${GREEN}  ✓ $description${NC}"
    fi
}
# A pre-release leaves the documented version and the changelog untouched (see steps 2 and 3).
if [ "$IS_PRERELEASE" != true ]; then
    check "README install snippet"  "README.md"                          "datadog-opentelemetry = { version = \"$NEW_VERSION\" }"
    check "README docs.rs link"     "README.md"                          "docs.rs/datadog-opentelemetry/$NEW_VERSION/"
    check "lib.rs install snippet"  "$PACKAGE/src/lib.rs"                "datadog-opentelemetry = { version = \"$NEW_VERSION\" }"
    check "bug report template"     ".github/ISSUE_TEMPLATE/bug_report.yml" "placeholder: \"$NEW_VERSION\""
    check "changelog section"       "$PACKAGE/CHANGELOG.md"              "## $NEW_VERSION"
fi
check "aws-lambda dep pin"      "$lambda_manifest"                   "datadog-opentelemetry = { version = \"$version_req\""
check "$API_PACKAGE version"    "$API_PACKAGE/Cargo.toml"            "version.workspace = true"
check "$API_PACKAGE requirement" "Cargo.toml"                       "$API_PACKAGE = { path = \"$API_PACKAGE\", version = \"$NEW_VERSION\" }"
if [ "$fail" -ne 0 ]; then
    echo -e "${RED}❌ ERROR: version reference verification failed${NC}" >&2
    exit 1
fi

# 3c. Verify the crate still packages/publishes cleanly against the updated lockfile.
if [ "$RUN_PUBLISH_DRY_RUN" = true ]; then
    echo -e "${BLUE}--- cargo publish --dry-run ---${NC}"
    cargo publish --package "$API_PACKAGE" --package "$PACKAGE" --all-features --locked --dry-run --allow-dirty
fi

echo -e "${GREEN}✓ Release proposal prepared: $PREV_VERSION -> $NEW_VERSION${NC}"

# Expose results to GitHub Actions when running in CI.
if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
        echo "prev_version=$PREV_VERSION"
        echo "new_version=$NEW_VERSION"
    } >> "$GITHUB_OUTPUT"
fi
