#!/usr/bin/env bash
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
            [[ $# -ge 2 && "$2" =~ ^[0-9a-f]{40}$ ]] || tag_die 'usage: release-verify-remote-tag.sh [--object 40HEX]'
            pinned_object="$2"
            shift 2
            ;;
        *) tag_die "unexpected argument '$1'" ;;
    esac
done

cd "$tag_root"
if [[ -n "$pinned_object" ]]; then
    local_object="$pinned_object"
else
    local_object="$(git --no-replace-objects rev-parse --verify --quiet "refs/tags/$COFFERPRESSER_RELEASE_TAG")" ||
        tag_die 'local release tag does not exist'
fi
"$tag_root/scripts/release-verify-tag.sh" --object "$local_object"
[[ "$(git --no-replace-objects rev-parse --verify --quiet "refs/tags/$COFFERPRESSER_RELEASE_TAG" || true)" == "$local_object" ]] ||
    tag_die 'local release tag moved during verification'
remote_object="$(release_gh api "repos/3leaps/cofferpresser/git/ref/tags/$COFFERPRESSER_RELEASE_TAG" --jq 'select(.object.type == "tag") | .object.sha' 2> /dev/null || true)"
[[ -n "$remote_object" && "$remote_object" == "$local_object" ]] || tag_die 'remote tag object differs from local tag'
tag_ref="$(release_gh api "repos/3leaps/cofferpresser/git/ref/tags/$COFFERPRESSER_RELEASE_TAG")"
[[ "$(jq -r '.object.type' <<< "$tag_ref")" == tag && "$(jq -r '.object.sha' <<< "$tag_ref")" == "$local_object" ]] || tag_die 'GitHub tag ref mismatch'
tag_json="$(release_gh api "repos/3leaps/cofferpresser/git/tags/$local_object")"
jq -e --arg commit "$(git --no-replace-objects rev-parse "${local_object}^{commit}")" --arg tag "$COFFERPRESSER_RELEASE_TAG" \
    '.tag == $tag and .object.type == "commit" and .object.sha == $commit and .verification.verified == true and .verification.reason == "valid"' \
    <<< "$tag_json" > /dev/null || tag_die 'GitHub does not report verified tag at HEAD'
echo '[ok] remote signed tag matches local object and GitHub verification'
