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

# 4. Pre-release VERSION 0.0.0 is refused even when COFFERPRESSER_RELEASE_TAG="v0.0.0".
printf '0.0.0\n' > "$tmp_outside/VERSION.zero"
expect_fail "pre-release 0.0.0 refused" env -u RELEASE_TAG COFFERPRESSER_VERSION_FILE="$tmp_outside/VERSION.zero" COFFERPRESSER_RELEASE_TAG="v0.0.0" bash "$script_dir/release-guard-tag-version.sh"

# 5. Valid explicit COFFERPRESSER_RELEASE_TAG matching a release VERSION succeeds.
printf '0.1.0\n' > "$tmp_outside/VERSION.release"
env -u RELEASE_TAG COFFERPRESSER_VERSION_FILE="$tmp_outside/VERSION.release" COFFERPRESSER_RELEASE_TAG="v0.1.0" bash "$script_dir/release-guard-tag-version.sh" >/dev/null
echo "OK: release tag input & version guard tests passed"
