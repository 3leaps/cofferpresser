#!/usr/bin/env bash
# Check COFFERPRESSER_RELEASE_TAG input BEFORE running any git or filesystem lookup,
# refuse pre-release 0.0.0, and verify tag == v$(cat VERSION) from the repository root.
set -euo pipefail

if [[ -n "${COFFERPRESSER_VERSION_FILE+x}" ]]; then
    echo "error: COFFERPRESSER_VERSION_FILE override is forbidden; release guard always reads repository VERSION" >&2
    exit 1
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/release-guard-tag-input.sh
source "$script_dir/release-guard-tag-input.sh"
release_guard_tag_input

repo_root="$(cd "$script_dir/.." && pwd)"
version="$(tr -d '[:space:]' < "$repo_root/VERSION")"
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
