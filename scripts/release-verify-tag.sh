#!/usr/bin/env bash
# Verify the tag with an isolated keyring imported only from the committed pin.
set -euo pipefail
# shellcheck source=scripts/release-guard-tag-input.sh
source "$(dirname "$0")/release-guard-tag-input.sh"
release_guard_tag_input || exit 1
# shellcheck source=scripts/release-tag-common.sh
source "$(dirname "$0")/release-tag-common.sh"

pinned_object=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --object)
            [[ $# -ge 2 && "$2" =~ ^[0-9a-f]{40}$ ]] || tag_die 'usage: release-verify-tag.sh [--object 40HEX]'
            pinned_object="$2"
            shift 2
            ;;
        *) tag_die "unexpected argument '$1'" ;;
    esac
done

cd "$tag_root"
tag_version
tag_identity
tag_selector_shape
tag_checkout
ref_object="$(git --no-replace-objects rev-parse --verify --quiet "refs/tags/$COFFERPRESSER_RELEASE_TAG")" ||
    tag_die 'local release tag does not exist'
if [[ -n "$pinned_object" ]]; then
    [[ "$ref_object" == "$pinned_object" ]] || tag_die 'local release tag moved from captured object'
    object="$pinned_object"
else
    object="$ref_object"
fi
expected="$(mktemp)"
trap 'rm -f "$expected"' EXIT
tag_expected_message > "$expected"
tag_verify_object "$object" "$expected"
"$tag_root/scripts/verify-pinned-tag.sh" --object "$object"
[[ "$(awk '$1=="gpg" {print $2}' keys/expected-fingerprints.txt)" == "$COFFERPRESSER_GPG_SIGNING_FINGERPRINT" ]] || tag_die 'authorized primary differs from committed anchor'
