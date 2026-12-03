#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Install a checksum-pinned CI helper binary (gitleaks or actionlint) from
# config/release/ci-tools-sha256.txt into an existing, empty directory.
#
# Usage: install-ci-tool.sh TOOL OS_ARCH DEST_DIR
#   TOOL: gitleaks (OS_ARCH=linux_x64) or actionlint (OS_ARCH=linux_amd64)
set -euo pipefail

die() {
    echo "error: $*" >&2
    exit 1
}

[[ $# -eq 3 ]] || die "usage: install-ci-tool.sh TOOL OS_ARCH DEST_DIR"
tool="$1"
platform="$2"
dest="$3"
[[ "$tool" == "gitleaks" || "$tool" == "actionlint" ]] || die "unsupported tool '$tool'"
[[ "$platform" =~ ^[a-z0-9]+_[a-z0-9]+$ ]] || die "invalid platform '$platform'"
[[ -d "$dest" && ! -L "$dest" ]] || die "destination $dest must exist and not be a symlink"
[[ -z "$(ls -A "$dest")" ]] || die "destination $dest must be empty"
dest="$(cd "$dest" && pwd -P)"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
pins="${COFFERPRESSER_CI_TOOLS_PINS:-$root/config/release/ci-tools-sha256.txt}"
[[ -f "$pins" && ! -L "$pins" ]] || die "missing $pins"

matches="$(awk -v t="${tool}_" -v s="_${platform}.tar.gz" '
    $1 !~ /^#/ && NF >= 2 && index($2, t) == 1 && substr($2, length($2) - length(s) + 1) == s { print $1, $2 }
' "$pins")"
[[ -n "$matches" && "$matches" != *$'\n'* ]] || die "expected exactly one pinned archive for ${tool} (${platform})"
read -r digest archive <<< "$matches"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "malformed digest for $archive"
[[ "$archive" =~ ^${tool}_([0-9]+\.[0-9]+\.[0-9]+)_${platform}\.tar\.gz$ ]] ||
    die "malformed archive name '$archive'"
version="${BASH_REMATCH[1]}"

if [[ "$tool" == "gitleaks" ]]; then
    url="https://github.com/gitleaks/gitleaks/releases/download/v${version}/${archive}"
else
    url="https://github.com/rhysd/actionlint/releases/download/v${version}/${archive}"
fi

curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
    "$url" --output "$dest/$archive"

if command -v sha256sum > /dev/null 2>&1; then
    actual="$(sha256sum "$dest/$archive" | awk '{print $1}')"
else
    actual="$(shasum -a 256 "$dest/$archive" | awk '{print $1}')"
fi
[[ "$actual" == "$digest" ]] || die "$archive digest $actual does not match pinned $digest"

tar -xzf "$dest/$archive" -C "$dest" "$tool"
rm -f "$dest/$archive"
[[ -f "$dest/$tool" && ! -L "$dest/$tool" ]] || die "archive did not yield a regular $tool binary"
chmod 755 "$dest/$tool"

if [[ "$tool" == "gitleaks" ]]; then
    reported="$("$dest/gitleaks" version)"
    [[ "$reported" == "$version" ]] || die "installed gitleaks reported '$reported' != '$version'"
else
    reported="$("$dest/actionlint" -version | head -n 1)"
    [[ "$reported" == "$version" ]] || die "installed actionlint reported '$reported' != '$version'"
fi

printf '%s\n' "$dest/$tool"
