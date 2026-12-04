#!/usr/bin/env bash
# shellcheck disable=SC2016
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
while IFS= read -r target; do
    grep -Eq "^${target}:" "$root/Makefile" || {
        echo 'error: release checklist names a missing make target' >&2
        exit 1
    }
done < <(grep -oE 'make [a-z][a-z0-9-]+' "$root/RELEASE_CHECKLIST.md" | awk '{print $2}' | sort -u)
grep -Eq 'git -c gpg\.format=openpgp' "$root/scripts/release-tag.sh" || {
    echo 'error: signed tag must force OpenPGP (gpg.format=openpgp)' >&2
    exit 1
}
scratch="$("$root/scripts/safe-scratch-dir.sh")"
trap 'rm -rf "$scratch"' EXIT

# Key-generating test suites must refuse a TMPDIR that resolves inside any Git repository,
# even when .git/config is malformed or git discovery fails.
mkdir -p "$scratch/in-repo-tmp/sub"
git init -q "$scratch/in-repo-tmp"
if TMPDIR="$scratch/in-repo-tmp/sub" "$root/scripts/safe-scratch-dir.sh" > /dev/null 2>&1; then
    echo 'error: safe-scratch-dir accepted a TMPDIR inside a Git working tree' >&2
    exit 1
fi
printf '[broken\n\tbad = \n' >> "$scratch/in-repo-tmp/.git/config"
if TMPDIR="$scratch/in-repo-tmp/sub" "$root/scripts/safe-scratch-dir.sh" > /dev/null 2>&1; then
    echo 'error: safe-scratch-dir failed open on malformed .git/config' >&2
    exit 1
fi
mkdir -p "$scratch/broken-git-bin" "$scratch/nonrepo-short"
for tool in bash env cd pwd mktemp chmod rm dirname tr; do
    tp="$(command -v "$tool" 2> /dev/null || true)"
    [[ -n "$tp" ]] && ln -sf "$tp" "$scratch/broken-git-bin/$tool"
done
printf '#!/bin/sh\necho "fatal: bad config line 1" >&2\nexit 128\n' > "$scratch/broken-git-bin/git"
chmod +x "$scratch/broken-git-bin/git"
if PATH="$scratch/broken-git-bin" TMPDIR="$scratch/nonrepo-short" "$root/scripts/safe-scratch-dir.sh" > /dev/null 2>&1; then
    echo 'error: safe-scratch-dir failed open on non-standard git discovery error' >&2
    exit 1
fi
[[ -z "$(ls -A "$scratch/in-repo-tmp/sub")" ]]
rm -rf "$scratch/in-repo-tmp" "$scratch/broken-git-bin" "$scratch/nonrepo-short"
mkdir -p "$scratch/anchor-stage" "$scratch/anchor-dest"
for ext in txt ndjson; do
    printf 'new\n' > "$scratch/anchor-stage/expected-fingerprints.$ext"
    printf 'old\n' > "$scratch/anchor-dest/expected-fingerprints.$ext"
done
if "$root/scripts/install-release-anchors.sh" \
    "$scratch/anchor-stage" "$scratch/anchor-dest" > /dev/null 2>&1; then
    echo 'error: expected overwrite refusal' >&2
    exit 1
fi
for ext in txt ndjson; do
    [[ "$(cat "$scratch/anchor-dest/expected-fingerprints.$ext")" == old ]]
done
rm -f "$scratch/anchor-dest"/expected-fingerprints.*
if COFFERPRESSER_TEST_FAIL_ANCHOR_INSTALL=1 "$root/scripts/install-release-anchors.sh" \
    "$scratch/anchor-stage" "$scratch/anchor-dest" > /dev/null 2>&1; then
    echo 'error: expected pair rollback' >&2
    exit 1
fi
for ext in txt ndjson; do
    [[ ! -e "$scratch/anchor-dest/expected-fingerprints.$ext" ]]
done
"$root/scripts/install-release-anchors.sh" "$scratch/anchor-stage" "$scratch/anchor-dest"
for ext in txt ndjson; do
    [[ "$(cat "$scratch/anchor-dest/expected-fingerprints.$ext")" == new ]]
done
if "$root/scripts/install-release-anchors.sh" \
    "$scratch/anchor-stage" "$scratch/anchor-dest" > /dev/null 2>&1; then
    echo 'error: second install overwrote existing anchors' >&2
    exit 1
fi
for ext in txt ndjson; do
    [[ "$(cat "$scratch/anchor-dest/expected-fingerprints.$ext")" == new ]]
done
# Concurrent lock contention or pre-existing .new file must never delete installed anchors.
mkdir "$scratch/anchor-dest/.install-anchors.lock"
if "$root/scripts/install-release-anchors.sh" \
    "$scratch/anchor-stage" "$scratch/anchor-dest" > /dev/null 2>&1; then
    echo 'error: concurrent locked install was accepted' >&2
    exit 1
fi
rmdir "$scratch/anchor-dest/.install-anchors.lock"
for ext in txt ndjson; do
    [[ "$(cat "$scratch/anchor-dest/expected-fingerprints.$ext")" == new ]]
done
rm -f "$scratch/anchor-dest/expected-fingerprints.txt"
printf 'foreign-new\n' > "$scratch/anchor-dest/expected-fingerprints.txt.new"
if "$root/scripts/install-release-anchors.sh" \
    "$scratch/anchor-stage" "$scratch/anchor-dest" > /dev/null 2>&1; then
    echo 'error: install accepted pre-existing .new file' >&2
    exit 1
fi
[[ "$(cat "$scratch/anchor-dest/expected-fingerprints.ndjson")" == new ]]
[[ "$(cat "$scratch/anchor-dest/expected-fingerprints.txt.new")" == foreign-new ]]
rm -f "$scratch/anchor-dest/expected-fingerprints.txt.new" "$scratch/anchor-dest/expected-fingerprints.ndjson"
# A copy failure (unreadable staging file) after exclusive .new creation cleans up owned partial files.
chmod 000 "$scratch/anchor-stage/expected-fingerprints.ndjson"
if [[ ! -r "$scratch/anchor-stage/expected-fingerprints.ndjson" ]]; then
    if "$root/scripts/install-release-anchors.sh" \
        "$scratch/anchor-stage" "$scratch/anchor-dest" > /dev/null 2>&1; then
        chmod 644 "$scratch/anchor-stage/expected-fingerprints.ndjson"
        echo 'error: install succeeded with unreadable staging file' >&2
        exit 1
    fi
    for ext in txt ndjson; do
        [[ ! -e "$scratch/anchor-dest/expected-fingerprints.$ext" ]]
        [[ ! -e "$scratch/anchor-dest/expected-fingerprints.$ext.new" ]]
    done
    [[ ! -d "$scratch/anchor-dest/.install-anchors.lock" ]]
fi
chmod 644 "$scratch/anchor-stage/expected-fingerprints.ndjson"
"$root/scripts/install-release-anchors.sh" "$scratch/anchor-stage" "$scratch/anchor-dest"
mkdir -p "$scratch/v1.2.3"
valid_msg=$'Release 1.2.3\n\nRelease summary.\n\nRole: devlead\nCo-authored-by: Example Model <noreply@3leaps.net>\nCommitter-of-Record: @3leapsdave\n'
printf '%s' "$valid_msg" > "$scratch/v1.2.3/v1.2.3.txt"
export COFFERPRESSER_RELEASE_TAG=v1.2.3
export COFFERPRESSER_TAG_MESSAGE_DIR="$scratch/v1.2.3"
export COFFERPRESSER_TAGGER_NAME='3 Leaps Infosec Team'
export COFFERPRESSER_TAGGER_EMAIL='infosec@3leaps.net'
source "$root/scripts/release-tag-common.sh"
expect_fail() { if "$@" > /dev/null 2>&1; then
    echo "expected rejection: $*" >&2
    exit 1
fi; }
tag_identity
[[ "$(tag_message_file)" == "$scratch/v1.2.3/v1.2.3.txt" ]]
ln -s "$scratch" "$scratch/symlink-parent"
expect_fail env COFFERPRESSER_TAG_MESSAGE_DIR="$scratch/symlink-parent/v1.2.3" bash -c 'source "$1"; tag_message_file' _ "$root/scripts/release-tag-common.sh"
printf 'Release 1.2.3' > "$scratch/v1.2.3/v1.2.3.txt"
expect_fail tag_message_file
printf 'Release 1.2.3  \n' > "$scratch/v1.2.3/v1.2.3.txt"
expect_fail tag_message_file
printf 'Generated by <model>\n' > "$scratch/v1.2.3/v1.2.3.txt"
expect_fail tag_message_file
printf 'Generated by <REPLACE-model>\n' > "$scratch/v1.2.3/v1.2.3.txt"
expect_fail tag_message_file
printf 'Release 1.2.3\n\nMissing footer.\n' > "$scratch/v1.2.3/v1.2.3.txt"
expect_fail tag_message_file
printf 'Release 9.9.9\n\nMismatched subject version.\n\nRole: devlead\nCo-authored-by: Example Model <noreply@3leaps.net>\nCommitter-of-Record: @3leapsdave\n' > "$scratch/v1.2.3/v1.2.3.txt"
expect_fail tag_message_file
printf 'Release 1.2.3\n\nForbidden footer domain.\n\nRole: devlead\nCo-authored-by: Example Model <noreply@3leaps.dev>\nCommitter-of-Record: @3leapsdave\n' > "$scratch/v1.2.3/v1.2.3.txt"
expect_fail tag_message_file
# Edited external tag messages containing tokens, private-key armor, local home paths, or removal markers are refused.
u_seg='Us''ers' name_seg='jd''oe' rm_seg='DO_NOT_''COMMIT' pk_seg='-----BEGIN OPEN''SSH PRIVATE KEY-----'
tok_seg="gh""p_$(printf 'T%.0s' $(seq 1 24))"
for contaminated in \
    "Token $tok_seg in body." \
    "$pk_seg" \
    "Local path /$u_seg/$name_seg/private in body." \
    "Marker $rm_seg in body."
do
    printf 'Release 1.2.3\n\n%s\n\nRole: devlead\nCo-authored-by: Example Model <noreply@3leaps.net>\nCommitter-of-Record: @3leapsdave\n' "$contaminated" > "$scratch/v1.2.3/v1.2.3.txt"
    expect_fail tag_message_file
done
lim_bin=""
if [[ -n "${COFFERPRESSER_LIMENSAFE_BIN+x}" ]]; then
    lim_bin="$COFFERPRESSER_LIMENSAFE_BIN"
    [[ -n "$lim_bin" && "$lim_bin" == /* && -f "$lim_bin" && ! -L "$lim_bin" && -x "$lim_bin" ]] || {
        echo 'error: COFFERPRESSER_LIMENSAFE_BIN must be an executable regular file at an absolute path' >&2
        exit 1
    }
else
    lim_bin="$(command -v limensafe 2> /dev/null || true)"
fi
if [[ -n "$lim_bin" && -x "$lim_bin" ]]; then
    printf 'zqtagsecret==>Codename\ntagcanary7711==>CofferpresserCanary\n' > "$scratch/tag-terms.txt"
    "$lim_bin" catalog build --from-termlist "$scratch/tag-terms.txt" --out "$scratch/tag-catalog.yaml" \
        --catalog-id cofferpresser-release > /dev/null 2>&1
    printf 'Release 1.2.3\n\nContains zqtagsecret codename.\n\nRole: devlead\nCo-authored-by: Example Model <noreply@3leaps.net>\nCommitter-of-Record: @3leapsdave\n' > "$scratch/v1.2.3/v1.2.3.txt"
    expect_fail env COFFERPRESSER_LIMENSAFE_BIN="$lim_bin" LIMENSAFE_CATALOG_PATH="$scratch/tag-catalog.yaml" \
        bash -c 'source "$1"; tag_message_file' _ "$root/scripts/release-tag-common.sh"
elif [[ "${CI:-}" == "true" ]]; then
    echo 'error: limensafe is required in CI' >&2
    exit 1
fi
# release-tag.sh and release-push-tag.sh require catalog hygiene (refuse missing catalog).
printf '%s' "$valid_msg" > "$scratch/v1.2.3/v1.2.3.txt"
expect_fail env -u LIMENSAFE_CATALOG_PATH bash -c 'source "$1"; tag_check_message_hygiene "$2" 1' _ "$root/scripts/release-tag-common.sh" "$scratch/v1.2.3/v1.2.3.txt"
printf '%s' "$valid_msg" > "$scratch/v1.2.3/v1.2.3.txt"
expect_fail env COFFERPRESSER_TAGGER_NAME=$'bad\nname' bash -c 'source "$1"; tag_identity' _ "$root/scripts/release-tag-common.sh"
expect_fail env COFFERPRESSER_TAGGER_EMAIL='a<b>' bash -c 'source "$1"; tag_identity' _ "$root/scripts/release-tag-common.sh"
expect_fail env -u COFFERPRESSER_TAG_MESSAGE_DIR bash -c 'source "$1"; tag_message_file' _ "$root/scripts/release-tag-common.sh"
expect_fail env COFFERPRESSER_TAG_MESSAGE_DIR="$scratch" bash -c 'source "$1"; tag_message_file' _ "$root/scripts/release-tag-common.sh"
# The operator signing selector must equal the committed signing-subkey file
# plus the exact-selection "!". Each case changes one thing.
sel_root="$scratch/selector-root"
mkdir -p "$sel_root/config/release"
sel_sub="$(printf '%040d' 0 | tr 0 B)"
printf '%s\n' "$sel_sub" > "$sel_root/config/release/signing-subkey.txt"
selector_check() { COFFERPRESSER_PGP_KEY_ID="$1" bash -c 'source "$1"; tag_root="$2"; tag_committed_selector' _ "$root/scripts/release-tag-common.sh" "$sel_root"; }
selector_check "$sel_sub!" > /dev/null 2>&1 || {
    echo 'error: committed selector positive control rejected' >&2
    exit 1
}
expect_fail selector_check "$sel_sub"
expect_fail selector_check "$(printf '%040d' 0 | tr 0 C)!"
expect_fail selector_check ""
printf '%s\n' "$(printf '%039d' 0 | tr 0 B)" > "$sel_root/config/release/signing-subkey.txt"
expect_fail selector_check "$(printf '%039d' 0 | tr 0 B)!"
rm "$sel_root/config/release/signing-subkey.txt"
ln -s /dev/null "$sel_root/config/release/signing-subkey.txt"
expect_fail selector_check "$sel_sub!"
rm "$sel_root/config/release/signing-subkey.txt"
expect_fail selector_check "$sel_sub!"
echo '[ok] committed signing-subkey selector controls passed'
export COFFERPRESSER_PGP_KEY_ID=0123456789ABCDEF
expect_fail tag_selector_shape
# 40-hex without the trailing '!' must be refused.
export COFFERPRESSER_PGP_KEY_ID=0123456789ABCDEF0123456789ABCDEF01234567
export COFFERPRESSER_GPG_SIGNING_FINGERPRINT=0123456789ABCDEF0123456789ABCDEF01234567
expect_fail tag_selector_shape
export COFFERPRESSER_PGP_KEY_ID=0123456789ABCDEF0123456789ABCDEF01234567!
tag_selector_shape
unset COFFERPRESSER_PGP_KEY_ID
expect_fail tag_selector_shape
git init -q -b main "$scratch/repo"
git -C "$scratch/repo" config user.name fixture
git -C "$scratch/repo" config user.email fixture@example.invalid
printf 'x\n' > "$scratch/repo/file"
git -C "$scratch/repo" add file
git -C "$scratch/repo" commit -qm fixture
git -C "$scratch/repo" tag v1.2.3
export COFFERPRESSER_PGP_KEY_ID=0123456789ABCDEF0123456789ABCDEF01234567!
(
    cd "$scratch/repo"
    expect_fail tag_verify_object refs/tags/v1.2.3 'Release v1.2.3'
)
mkdir -p "$scratch/bin"
cat > "$scratch/bin/gh" << 'SH'
#!/usr/bin/env bash
[[ "${GH_TEST_FAIL:-0}" == 0 ]] || exit 1
if [[ "$*" == *'rulesets?includes_parents=true&per_page=100'* ]]; then
    cat "$RULESET_LIST"
else
    cat "$RULESET_FIXTURE"
fi
SH
chmod +x "$scratch/bin/gh"
export PATH="$scratch/bin:$PATH" RULESET_FIXTURE="$scratch/ruleset.json" RULESET_LIST="$scratch/list.json"
printf '[[{"id":7,"name":"Unrelated display name","target":"tag","enforcement":"active"}]]\n' > "$RULESET_LIST"
cat > "$RULESET_FIXTURE" << 'JSON'
{"name":"Unrelated display name","source_type":"Organization","source":"3leaps","target":"tag","enforcement":"active","conditions":{"ref_name":{"exclude":[],"include":["refs/tags/v*"]}},"rules":[{"type":"creation"},{"type":"deletion"},{"type":"non_fast_forward"},{"type":"update"}],"bypass_actors":[{"actor_id":null,"actor_type":"OrganizationAdmin","bypass_mode":"always"}]}
JSON
report() { COFFERPRESSER_RELEASE_TAG=v1.2.3 "$root/scripts/release-inspect-tag-ruleset.sh" "$@"; }
[[ "$(report v1.2.3)" == FOUND:* ]]
jq 'del(.bypass_actors)' "$scratch/ruleset.json" > "$scratch/hidden.json"
export RULESET_FIXTURE="$scratch/hidden.json"
[[ "$(report v1.2.3)" == UNKNOWN:* ]]
export RULESET_FIXTURE="$scratch/ruleset.json"
jq '.conditions.ref_name.exclude = ["refs/tags/v1.2.3"]' "$RULESET_FIXTURE" > "$scratch/excluded.json"
export RULESET_FIXTURE="$scratch/excluded.json"
[[ "$(report v1.2.3)" == ABSENT:* ]]
jq '.conditions.ref_name.exclude = ["~UNSUPPORTED"]' "$scratch/ruleset.json" > "$scratch/unknown.json"
export RULESET_FIXTURE="$scratch/unknown.json"
[[ "$(report v1.2.3)" == UNKNOWN:* ]]
jq '.rules = [] | .name = "Tag Publish Protection"' "$scratch/ruleset.json" > "$scratch/empty.json"
export RULESET_FIXTURE="$scratch/empty.json"
[[ "$(report v1.2.3)" == ABSENT:* ]]
jq '.enforcement = "disabled" | .name = "Tag Publish Protection"' "$scratch/ruleset.json" > "$scratch/inactive.json"
export RULESET_FIXTURE="$scratch/inactive.json"
[[ "$(report v1.2.3)" == ABSENT:* ]]
export RULESET_FIXTURE="$scratch/ruleset.json"
[[ "$(GH_TEST_FAIL=1 report v1.2.3)" == UNKNOWN:* ]]
jq '.bypass_actors = [{"actor_type":"Team","bypass_mode":"always","actor_id":2}]' "$RULESET_FIXTURE" > "$scratch/team-bypass.json"
export RULESET_FIXTURE="$scratch/team-bypass.json"
[[ "$(report v1.2.3)" == *'bypass=Team:always'* ]]
jq 'del(.target)' "$scratch/ruleset.json" > "$scratch/incomplete.json"
export RULESET_FIXTURE="$scratch/incomplete.json"
[[ "$(report v1.2.3)" == UNKNOWN:* ]]
export RULESET_FIXTURE="$scratch/ruleset.json"
printf '[]\n' > "$RULESET_LIST"
[[ "$(report v1.2.3)" == ABSENT:* ]]
printf 'bad json\n' > "$RULESET_LIST"
[[ "$(report v1.2.3)" == UNKNOWN:* ]]
printf '[[{"id":7,"target":"tag","enforcement":"active"}]]\n' > "$RULESET_LIST"
export RULESET_FIXTURE="$scratch/ruleset.json"
git -C "$scratch/repo" tag -d v1.2.3 > /dev/null
# Effective origin validation: reject alternate pushurl, multi-url, insteadOf, and pushInsteadOf rewrites.
git -C "$scratch/repo" remote remove origin 2> /dev/null || true
git -C "$scratch/repo" remote add origin https://github.com/3leaps/cofferpresser.git
(cd "$scratch/repo" && tag_origin)
git -C "$scratch/repo" remote set-url --push origin "$scratch/evil-push.git"
expect_fail bash -c 'source "$1"; cd "$2" && tag_origin' _ "$root/scripts/release-tag-common.sh" "$scratch/repo"
git -C "$scratch/repo" config --unset-all remote.origin.pushurl
git -C "$scratch/repo" remote set-url --add --push origin https://github.com/3leaps/cofferpresser.git
git -C "$scratch/repo" remote set-url --add --push origin "$scratch/evil-push.git"
expect_fail bash -c 'source "$1"; cd "$2" && tag_origin' _ "$root/scripts/release-tag-common.sh" "$scratch/repo"
git -C "$scratch/repo" config --unset-all remote.origin.pushurl
git -C "$scratch/repo" config --add remote.origin.url "$scratch/evil-fetch.git"
expect_fail bash -c 'source "$1"; cd "$2" && tag_origin' _ "$root/scripts/release-tag-common.sh" "$scratch/repo"
git -C "$scratch/repo" remote remove origin
git -C "$scratch/repo" remote add origin https://github.com/3leaps/cofferpresser.git
git -C "$scratch/repo" config "url.$scratch/evil-rewrite.insteadOf" https://github.com/3leaps/cofferpresser.git
expect_fail bash -c 'source "$1"; cd "$2" && tag_origin' _ "$root/scripts/release-tag-common.sh" "$scratch/repo"
git -C "$scratch/repo" config --unset-all "url.$scratch/evil-rewrite.insteadOf"
git -C "$scratch/repo" config "url.$scratch/evil-pushrewrite/.pushInsteadOf" https://github.com/
expect_fail bash -c 'source "$1"; cd "$2" && tag_origin' _ "$root/scripts/release-tag-common.sh" "$scratch/repo"
git -C "$scratch/repo" config --unset-all "url.$scratch/evil-pushrewrite/.pushInsteadOf"
(cd "$scratch/repo" && tag_origin)
git -C "$scratch/repo" update-ref refs/remotes/origin/main "$(git -C "$scratch/repo" rev-parse HEAD)"
tag_expected_message > "$scratch/expected-message"
cmp -s "$scratch/expected-message" "$scratch/v1.2.3/v1.2.3.txt"
printf 'Changed message\n' > "$scratch/wrong-message"
(
    cd "$scratch/repo"
    GIT_COMMITTER_NAME="$COFFERPRESSER_TAGGER_NAME" GIT_COMMITTER_EMAIL="$COFFERPRESSER_TAGGER_EMAIL" \
        git tag -a --cleanup=verbatim v1.2.3 -F "$scratch/expected-message"
)
(
    cd "$scratch/repo"
    tag_verify_object refs/tags/v1.2.3 "$scratch/expected-message"
)
(
    cd "$scratch/repo"
    expect_fail tag_verify_object refs/tags/v1.2.3 "$scratch/wrong-message"
)
printf 'Release v1.2.3\n\n' > "$scratch/extra-blank-lines"
(
    cd "$scratch/repo"
    GIT_COMMITTER_NAME="$COFFERPRESSER_TAGGER_NAME" GIT_COMMITTER_EMAIL="$COFFERPRESSER_TAGGER_EMAIL" \
        git tag -fa --cleanup=verbatim v1.2.3 -F "$scratch/extra-blank-lines" > /dev/null
    expect_fail tag_verify_object refs/tags/v1.2.3 "$scratch/expected-message"
)
# Throwaway GPG home only: refuse the default homedir (never touch real keys).
fake_home="$scratch/fake-home"
mkdir -p "$fake_home/.gnupg"
chmod 700 "$fake_home/.gnupg"
export COFFERPRESSER_GPG_SIGNING_FINGERPRINT=0CACA49B3119B6BC12B2CA11B9B485F294B9FE07
export COFFERPRESSER_PGP_KEY_ID=0123456789ABCDEF0123456789ABCDEF01234567!
reject_default_home() {
    local path="$1"
    export HOME="$fake_home"
    export COFFERPRESSER_GPG_HOMEDIR="$path"
    set +e
    out="$(tag_bind_operator_gnupg_home 2>&1)"
    rc=$?
    set -e
    [[ "$rc" -ne 0 ]]
    [[ "$out" == *'must not be the default homedir'* ]]
}
reject_default_home "$fake_home/.gnupg"
reject_default_home "$fake_home/.gnupg/"
reject_default_home "$fake_home/./.gnupg"
mkdir -p "$fake_home/tmp/nested"
reject_default_home "$fake_home/tmp/nested/../../.gnupg"
reject_default_home "$fake_home/tmp/../.gnupg"
(
    export HOME="$fake_home"
    export COFFERPRESSER_GPG_HOMEDIR="$fake_home/.gnupg"
    expect_fail tag_bind_operator_gnupg_home
)
throwaway="$scratch/gnupg-throwaway"
mkdir -m 700 "$throwaway"
(
    export HOME="$fake_home"
    unset GNUPGHOME
    export COFFERPRESSER_GPG_HOMEDIR="$throwaway"
    tag_bind_operator_gnupg_home
    # Validation alone does not change the selected GnuPG home.
    [[ "${GNUPGHOME:-}" != "$throwaway" ]]
    [[ "$(tag_stat_mode "$throwaway")" == 700 ]]
)
# Existing non-0700 operator dirs are refused (do not chmod them into compliance).
mode755="$scratch/inherited-0755"
mkdir -m 755 "$mode755"
(
    export HOME="$fake_home"
    export COFFERPRESSER_GPG_HOMEDIR="$mode755"
    set +e
    out="$(tag_bind_operator_gnupg_home 2>&1)"
    rc=$?
    set -e
    [[ "$rc" -ne 0 ]]
    [[ "$out" == *'mode 0700'* ]]
    [[ "$(tag_stat_mode "$mode755")" == 755 ]]
)
# Relative symlink to an inherited 0755 home must be refused (do not follow).
ln -s "$mode755" "$scratch/rel-link"
(
    export HOME="$fake_home"
    export COFFERPRESSER_GPG_HOMEDIR="./rel-link"
    expect_fail tag_bind_operator_gnupg_home
)
ln -s "$mode755" "$scratch/abs-link"
(
    export HOME="$fake_home"
    export COFFERPRESSER_GPG_HOMEDIR="$scratch/abs-link"
    expect_fail tag_bind_operator_gnupg_home
)
tag_fresh_verify_gnupg_home
[[ -d "$TAG_VERIFY_GNUPGHOME" && ! -L "$TAG_VERIFY_GNUPGHOME" ]]
[[ "$(tag_stat_mode "$TAG_VERIFY_GNUPGHOME")" == 700 ]]
verify_home="$TAG_VERIFY_GNUPGHOME"
tag_discard_verify_home
[[ ! -e "$verify_home" ]]
# An export-refusing signer models non-exportable card-backed key custody.
# Only disposable software keys are used; no physical card is required.
real_gpg="$(command -v gpg)"
real_gpgconf="$(command -v gpgconf)"
op_home="$scratch/op-sign"
mkdir -m 700 "$op_home"
gpg --homedir "$op_home" --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key 'sign@test.invalid' ed25519 cert never > /dev/null 2>&1
op_primary="$(gpg --homedir "$op_home" --with-colons --fingerprint sign@test.invalid | awk -F: '/^fpr:/ {print $10; exit}')"
gpg --homedir "$op_home" --batch --pinentry-mode loopback --passphrase '' \
    --quick-add-key "$op_primary" ed25519 sign never > /dev/null 2>&1
op_subkey="$(gpg --homedir "$op_home" --with-colons --with-subkey-fingerprint --list-keys "$op_primary" | awk -F: '$1=="sub" {s=1;next} s && $1=="fpr" {print $10;exit}')"
mkdir "$scratch/no-export-bin"
cat > "$scratch/no-export-bin/gpg" << 'SH'
#!/usr/bin/env bash
for arg in "$@"; do
    case "$arg" in
        --export-secret-keys | --export-secret-subkeys)
            printf 'attempted\n' >> "$NO_EXPORT_MARKER"
            echo 'fixture: secret key is not exportable' >&2
            exit 90
            ;;
    esac
done
exec "$REAL_GPG" "$@"
SH
cat > "$scratch/no-export-bin/gpgconf" << 'SH'
#!/usr/bin/env bash
case " $* " in
    *" --homedir $OPERATOR_HOME --kill "*)
        printf 'attempted\n' >> "$OPERATOR_AGENT_MARKER"
        echo 'fixture: operator agent must stay running' >&2
        exit 91
        ;;
esac
exec "$REAL_GPGCONF" "$@"
SH
chmod +x "$scratch/no-export-bin/gpg" "$scratch/no-export-bin/gpgconf"
printf 'operator-owned\n' > "$op_home/preserve"
(
    export HOME="$fake_home"
    unset GNUPGHOME
    export COFFERPRESSER_GPG_HOMEDIR="$op_home"
    export COFFERPRESSER_PGP_KEY_ID="${op_subkey}!"
    export PATH="$scratch/no-export-bin:$PATH" REAL_GPG="$real_gpg"
    export NO_EXPORT_MARKER="$scratch/secret-export-attempt"
    export REAL_GPGCONF="$real_gpgconf" OPERATOR_HOME="$op_home"
    export OPERATOR_AGENT_MARKER="$scratch/operator-gpg-kill-attempt"
    # Prove this boundary refuses secret export before exercising production.
    expect_fail gpg --homedir "$op_home" --export-secret-keys "$op_subkey"
    rm "$NO_EXPORT_MARKER"
    tag_prepare_signing_home
    [[ "$GNUPGHOME" == "$op_home" ]]
    printf 'signing fixture\n' > "$scratch/sign-input"
    gpg --batch --local-user "$COFFERPRESSER_PGP_KEY_ID" --detach-sign \
        --output "$scratch/sign-input.sig" "$scratch/sign-input"
    gpg --batch --status-fd 1 --verify "$scratch/sign-input.sig" "$scratch/sign-input" \
        > "$scratch/sign-status" 2> /dev/null
    grep -q "^\[GNUPG:\] VALIDSIG $op_subkey " "$scratch/sign-status"
    [[ ! -e "$NO_EXPORT_MARKER" ]]
    # Cleanup removes only the public verification home, never operator state.
    tag_fresh_verify_gnupg_home
    verify_home="$TAG_VERIFY_GNUPGHOME"
    tag_cleanup_homes
    [[ ! -e "$verify_home" ]]
    [[ "$GNUPGHOME" == "$op_home" ]]
    [[ "$(cat "$op_home/preserve")" == operator-owned ]]
    [[ ! -e "$OPERATOR_AGENT_MARKER" ]]
    gpg --batch --list-secret-keys "$op_subkey" > /dev/null 2>&1
    # Inherited TAG_VERIFY_GNUPGHOME (+ TAG_VERIFY_GNUPGHOME_OWNED=1) pointing at
    # an operator keyring must never be stopped or deleted on an early failure in release-tag.sh.
    expect_fail env TAG_VERIFY_GNUPGHOME="$op_home" TAG_VERIFY_GNUPGHOME_OWNED=1 \
        COFFERPRESSER_RELEASE_TAG=v9.9.9 "$root/scripts/release-tag.sh"
    [[ -d "$op_home" ]]
    [[ "$(cat "$op_home/preserve")" == operator-owned ]]
    [[ ! -e "$OPERATOR_AGENT_MARKER" ]]
    gpg --batch --list-secret-keys "$op_subkey" > /dev/null 2>&1
)
gpgconf --homedir "$op_home" --kill all > /dev/null 2>&1 || true
cleanup_rc=0
python3 - "$root/scripts/release-tag.sh" << 'PY_CHECK' || cleanup_rc=$?
from pathlib import Path
import re
import sys
text = Path(sys.argv[1]).read_text()
lines = text.splitlines()
def stmt(pat):
    for i, ln in enumerate(lines):
        if re.match(pat, ln):
            return i
    return -1
trap = stmt(r"^trap 'tag_cleanup_homes")
selector = stmt(r"^tag_key_selector$")
signing = stmt(r"^tag_prepare_signing_home$")
if trap < 0 or selector < 0 or signing < 0 or not (trap < selector < signing):
    raise SystemExit(f'order trap={trap} selector={selector} signing={signing}')
signal_traps = [ln for ln in lines if re.match(r"^trap 'tag_cleanup_homes", ln) and 'exit 143' in ln]
if len(signal_traps) < 2 or not all(re.search(r"' (TERM INT|INT TERM)$", ln) for ln in signal_traps):
    raise SystemExit('every cleanup signal trap must include TERM and INT')
PY_CHECK
if [[ $cleanup_rc -ne 0 ]]; then
    echo 'error: release-tag.sh must arm cleanup before creating verification homes' >&2
    exit 1
fi
# TERM discards only this run's verification home and preserves the operator.
term_path="$scratch/term-verify-path"
rm -f "$term_path"
bash -s -- "$root/scripts/release-tag-common.sh" "$term_path" << 'TERM_TEST' &
set -euo pipefail
source "$1"
trap tag_cleanup_homes EXIT
tag_fresh_verify_gnupg_home
sleep 60 &
sleeper=$!
trap 'kill "$sleeper" > /dev/null 2>&1 || true; exit 143' TERM INT
printf "%s\n" "$TAG_VERIFY_GNUPGHOME" > "$2"
wait "$sleeper"
TERM_TEST
term_child=$!
for _ in $(seq 1 50); do
    [[ -s "$term_path" ]] && break
    sleep 0.1
done
[[ -s "$term_path" ]] || {
    kill "$term_child" > /dev/null 2>&1 || true
    echo 'error: verification home was not created for TERM test' >&2
    exit 1
}
term_home="$(cat "$term_path")"
[[ -d "$term_home" ]]
kill -s TERM "$term_child" > /dev/null 2>&1 || true
wait "$term_child" > /dev/null 2>&1 || true
[[ ! -e "$term_home" ]] || {
    echo 'error: verification home leaked on TERM' >&2
    rm -rf "$term_home"
    exit 1
}
[[ "$(cat "$op_home/preserve")" == operator-owned ]]
echo '[ok] signed-tag controls and non-exportable signing path passed'
