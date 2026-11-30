#!/usr/bin/env bash
# Unit tests for release-guard-tag-input.sh and release-guard-tag-version.sh.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

expect_fail() {
    local desc="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        echo "FAIL ($desc): expected non-zero exit" >&2
        exit 1
    fi
}

# 1. Missing COFFERPRESSER_RELEASE_TAG fails (no fallback to VERSION).
expect_fail "missing tag" env -u COFFERPRESSER_RELEASE_TAG -u RELEASE_TAG bash "$script_dir/release-guard-tag-input.sh"

# 2. Generic RELEASE_TAG set (even empty!) fails even when COFFERPRESSER_RELEASE_TAG is valid, and fails outside git.
tmp_outside="$(mktemp -d)"
trap 'rm -rf "$tmp_outside"' EXIT
(
    cd "$tmp_outside"
    expect_fail "empty RELEASE_TAG alias" env RELEASE_TAG="" COFFERPRESSER_RELEASE_TAG="v0.1.0" bash "$script_dir/release-guard-tag-version.sh"
    expect_fail "non-empty RELEASE_TAG alias" env RELEASE_TAG="v0.1.0" COFFERPRESSER_RELEASE_TAG="v0.1.0" bash "$script_dir/release-guard-tag-input.sh"
)

# 3. Malformed semver fails.
expect_fail "missing v prefix" env -u RELEASE_TAG COFFERPRESSER_RELEASE_TAG="0.1.0" bash "$script_dir/release-guard-tag-input.sh"
expect_fail "leading zero" env -u RELEASE_TAG COFFERPRESSER_RELEASE_TAG="v01.1.0" bash "$script_dir/release-guard-tag-input.sh"

# 4. COFFERPRESSER_VERSION_FILE environment override is explicitly rejected (even if empty).
printf '0.1.0\n' > "$tmp_outside/fake-version"
expect_fail "version file override rejected" env -u RELEASE_TAG COFFERPRESSER_VERSION_FILE="$tmp_outside/fake-version" COFFERPRESSER_RELEASE_TAG="v0.1.0" bash "$script_dir/release-guard-tag-version.sh"
expect_fail "empty version file override rejected" env -u RELEASE_TAG COFFERPRESSER_VERSION_FILE="" COFFERPRESSER_RELEASE_TAG="v0.1.0" bash "$script_dir/release-guard-tag-version.sh"

# 5. Isolated checkout fixture tests: pre-release 0.0.0 refused; release VERSION match accepted; mismatch refused.
fixture_repo="$tmp_outside/fixture-repo"
mkdir -p "$fixture_repo/scripts"
cp "$script_dir/release-guard-tag-input.sh" "$script_dir/release-guard-tag-version.sh" "$fixture_repo/scripts/"

printf '0.0.0\n' > "$fixture_repo/VERSION"
expect_fail "pre-release 0.0.0 refused" env -u RELEASE_TAG -u COFFERPRESSER_VERSION_FILE COFFERPRESSER_RELEASE_TAG="v0.0.0" bash "$fixture_repo/scripts/release-guard-tag-version.sh"
expect_fail "pre-release 0.0.0 rejects v0.1.0" env -u RELEASE_TAG -u COFFERPRESSER_VERSION_FILE COFFERPRESSER_RELEASE_TAG="v0.1.0" bash "$fixture_repo/scripts/release-guard-tag-version.sh"

printf '0.1.0\n' > "$fixture_repo/VERSION"
env -u RELEASE_TAG -u COFFERPRESSER_VERSION_FILE COFFERPRESSER_RELEASE_TAG="v0.1.0" bash "$fixture_repo/scripts/release-guard-tag-version.sh" >/dev/null
expect_fail "release VERSION mismatch refused" env -u RELEASE_TAG -u COFFERPRESSER_VERSION_FILE COFFERPRESSER_RELEASE_TAG="v0.2.0" bash "$fixture_repo/scripts/release-guard-tag-version.sh"

echo "OK: release tag input & version guard tests passed"
