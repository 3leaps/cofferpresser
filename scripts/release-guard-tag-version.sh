#!/usr/bin/env bash
# Check COFFERPRESSER_RELEASE_TAG input BEFORE running any git or filesystem lookup,
# refuse pre-release 0.0.0, and verify tag == v$(cat VERSION).
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/release-guard-tag-input.sh
source "$script_dir/release-guard-tag-input.sh"
release_guard_tag_input

repo_root="$(cd "$script_dir/.." && pwd)"
version_file="${COFFERPRESSER_VERSION_FILE:-$repo_root/VERSION}"
version="$(tr -d '[:space:]' < "$version_file")"
if [[ "$version" == "0.0.0" ]]; then
    echo "error: refusing release tag for pre-release VERSION 0.0.0 (bump VERSION in a release-pack commit first)" >&2
    exit 1
fi
expected="v${version}"
if [[ "$COFFERPRESSER_RELEASE_TAG" != "$expected" ]]; then
    echo "error: COFFERPRESSER_RELEASE_TAG ($COFFERPRESSER_RELEASE_TAG) != VERSION ($expected)" >&2
    exit 1
fi
echo "OK: release tag $COFFERPRESSER_RELEASE_TAG matches VERSION $version"
