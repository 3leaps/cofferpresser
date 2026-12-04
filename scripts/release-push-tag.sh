#!/usr/bin/env bash
# Publish an already-created local signed tag by capturing its immutable tag OID
# once, verifying that exact OID, pushing OID:refs/tags/<tag> (so a concurrent
# ref mutation cannot substitute an unverified object), and verifying the remote
# tag against that same OID.
set -euo pipefail
# shellcheck source=scripts/release-guard-tag-input.sh
source "$(dirname "$0")/release-guard-tag-input.sh"
release_guard_tag_input || exit 1
# shellcheck source=scripts/release-tag-common.sh
source "$(dirname "$0")/release-tag-common.sh"
cd "$tag_root"
tag_oid="$(git --no-replace-objects rev-parse --verify --quiet "refs/tags/$COFFERPRESSER_RELEASE_TAG")" ||
    tag_die 'local release tag does not exist'
[[ "$tag_oid" =~ ^[0-9a-f]{40}$ && "$(git --no-replace-objects cat-file -t "$tag_oid" 2> /dev/null || true)" == tag ]] ||
    tag_die 'annotated tag required'
tag_body="$(mktemp)"
tag_raw="$(mktemp)"
trap 'rm -f "$tag_body" "$tag_raw"' EXIT
trap 'rm -f "$tag_body" "$tag_raw"; exit 143' TERM INT
git --no-replace-objects cat-file tag "$tag_oid" > "$tag_raw"
"$tag_root/scripts/release-tag-body.sh" "$tag_oid" > "$tag_body"
tag_check_message_hygiene "$tag_raw" 1
tag_check_message_hygiene "$tag_body" 1
rm -f "$tag_body" "$tag_raw"
"$tag_root/scripts/release-verify-tag.sh" --object "$tag_oid"
"$tag_root/scripts/release-inspect-tag-ruleset.sh" "$COFFERPRESSER_RELEASE_TAG"
remote_tag_absent || tag_die 'remote tag already exists'
git --no-replace-objects -c push.followTags=false push --no-follow-tags origin "${tag_oid}:refs/tags/${COFFERPRESSER_RELEASE_TAG}"
"$tag_root/scripts/release-verify-remote-tag.sh" --object "$tag_oid"
