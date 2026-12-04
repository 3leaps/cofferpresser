#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fixture="$(mktemp -d "${TMPDIR:-/tmp}/cofferpresser-release-guard.XXXXXX")"
remote="$(mktemp -d "${TMPDIR:-/tmp}/cofferpresser-release-remote.XXXXXX")"
zero_fixture="$(mktemp -d "${TMPDIR:-/tmp}/cofferpresser-zero-guard.XXXXXX")"
trap 'rm -rf "$fixture" "$fixture.bin" "$fixture.out" "$remote" "$zero_fixture"' EXIT

mkdir -p "$fixture/scripts"
cp "$SCRIPT_DIR/release-guard-tag-version.sh" "$fixture/scripts/release-guard-tag-version.sh"
cp "$SCRIPT_DIR/release-gh.sh" "$fixture/scripts/release-gh.sh"
cp "$SCRIPT_DIR/release-guard-tag-input.sh" "$fixture/scripts/release-guard-tag-input.sh"
chmod +x "$fixture/scripts/release-guard-tag-version.sh" "$fixture/scripts/release-guard-tag-input.sh"
printf '1.2.3\n' > "$fixture/VERSION"
git init -q -b main "$fixture"
git init -q --bare -b main "$remote"
git -C "$fixture" config user.name "release guard test"
git -C "$fixture" config user.email "noreply@example.invalid"
git -C "$fixture" add VERSION scripts/
git -C "$fixture" commit -qm "fixture"
git -C "$fixture" tag -a v1.2.3 -m "fixture"
git -C "$fixture" remote add origin https://github.com/3leaps/cofferpresser.git
git -C "$fixture" push -q "$remote" main refs/tags/v1.2.3
mkdir -p "$fixture.bin"
ln -s "$SCRIPT_DIR/testdata/fake-gh-api.sh" "$fixture.bin/gh"
export PATH="$fixture.bin:$PATH" FIXTURE_REMOTE="$remote" GH_TOKEN=fixture-token

run_guard() {
    (
        cd "$fixture"
        env -u COFFERPRESSER_RELEASE_TAG \
            -u COFFERPRESSER_REQUIRE_TAG \
            -u COFFERPRESSER_VERSION_FILE \
            -u RELEASE_TAG \
            "$@"
    )
}

expect_fail() {
    if "$@" > /dev/null 2>&1; then
        echo "expected failure: $*" >&2
        exit 1
    fi
}

# No tag is ever derived from VERSION.
if run_guard ./scripts/release-guard-tag-version.sh > "$fixture.out" 2>&1; then
    echo 'expected failure without COFFERPRESSER_RELEASE_TAG' >&2
    exit 1
fi
grep -q 'COFFERPRESSER_RELEASE_TAG is required' "$fixture.out"
run_guard COFFERPRESSER_RELEASE_TAG=v1.2.3 ./scripts/release-guard-tag-version.sh > /dev/null
for invalid in 1.2.3 vv1.2.3 "v1.2.3 " v1.2.3-rc.1 v1.2.3+build; do
    expect_fail run_guard COFFERPRESSER_RELEASE_TAG="$invalid" ./scripts/release-guard-tag-version.sh
done
expect_fail run_guard COFFERPRESSER_RELEASE_TAG=v1.2.4 ./scripts/release-guard-tag-version.sh
expect_fail run_guard RELEASE_TAG=v1.2.3 ./scripts/release-guard-tag-version.sh

# COFFERPRESSER_VERSION_FILE overrides (even empty) are forbidden.
expect_fail run_guard COFFERPRESSER_VERSION_FILE="$fixture/VERSION" COFFERPRESSER_RELEASE_TAG=v1.2.3 ./scripts/release-guard-tag-version.sh
expect_fail run_guard COFFERPRESSER_VERSION_FILE="" COFFERPRESSER_RELEASE_TAG=v1.2.3 ./scripts/release-guard-tag-version.sh

# Pre-release VERSION 0.0.0 is refused even when COFFERPRESSER_RELEASE_TAG=v0.0.0.
mkdir -p "$zero_fixture/scripts"
cp "$SCRIPT_DIR/release-guard-tag-version.sh" "$zero_fixture/scripts/"
cp "$SCRIPT_DIR/release-guard-tag-input.sh" "$zero_fixture/scripts/"
printf '0.0.0\n' > "$zero_fixture/VERSION"
if env -u RELEASE_TAG -u COFFERPRESSER_VERSION_FILE COFFERPRESSER_RELEASE_TAG=v0.0.0 \
    "$zero_fixture/scripts/release-guard-tag-version.sh" > "$fixture.out" 2>&1; then
    echo 'expected failure for pre-release VERSION 0.0.0' >&2
    exit 1
fi
grep -q '0.0.0' "$fixture.out"

# Strict mode requires detached clean checkout matching remote tag and origin/main.
expect_fail run_guard COFFERPRESSER_RELEASE_TAG=v1.2.3 \
    COFFERPRESSER_REQUIRE_TAG=1 ./scripts/release-guard-tag-version.sh

git -C "$fixture" checkout -q --detach v1.2.3
run_guard COFFERPRESSER_RELEASE_TAG=v1.2.3 \
    COFFERPRESSER_REQUIRE_TAG=1 ./scripts/release-guard-tag-version.sh > /dev/null
# insteadOf / pushInsteadOf / pushurl rewrites on origin are rejected in strict mode.
git -C "$fixture" config "url.$remote.insteadOf" https://github.com/3leaps/cofferpresser.git
expect_fail run_guard COFFERPRESSER_RELEASE_TAG=v1.2.3 \
    COFFERPRESSER_REQUIRE_TAG=1 ./scripts/release-guard-tag-version.sh
git -C "$fixture" config --unset-all "url.$remote.insteadOf"
git -C "$fixture" remote set-url --push origin "$remote"
expect_fail run_guard COFFERPRESSER_RELEASE_TAG=v1.2.3 \
    COFFERPRESSER_REQUIRE_TAG=1 ./scripts/release-guard-tag-version.sh
git -C "$fixture" config --unset-all remote.origin.pushurl
original_tag="$(git -C "$fixture" rev-parse refs/tags/v1.2.3)"
git -C "$fixture" tag -d v1.2.3 > /dev/null
expect_fail run_guard COFFERPRESSER_RELEASE_TAG=v1.2.3 \
    COFFERPRESSER_REQUIRE_TAG=1 ./scripts/release-guard-tag-version.sh
git -C "$fixture" update-ref refs/tags/v1.2.3 "$original_tag"
git -C "$fixture" tag -fa v1.2.3 -m 'different object' HEAD
git -C "$fixture" push -q --force "$remote" refs/tags/v1.2.3
git -C "$fixture" update-ref refs/tags/v1.2.3 "$original_tag"
expect_fail run_guard COFFERPRESSER_RELEASE_TAG=v1.2.3 \
    COFFERPRESSER_REQUIRE_TAG=1 ./scripts/release-guard-tag-version.sh

git -C "$fixture" checkout -q main
printf 'next\n' > "$fixture/next"
git -C "$fixture" add next
git -C "$fixture" commit -qm "move main"
git -C "$fixture" push -q "$remote" main
git -C "$fixture" checkout -q --detach v1.2.3
expect_fail run_guard COFFERPRESSER_RELEASE_TAG=v1.2.3 \
    COFFERPRESSER_REQUIRE_TAG=1 ./scripts/release-guard-tag-version.sh

echo "[ok] release tag guard tests passed"
