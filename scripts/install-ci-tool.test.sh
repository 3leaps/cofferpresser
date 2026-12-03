#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Offline negative and positive controls for scripts/install-ci-tool.sh.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

mkdir -p "$scratch/bin" "$scratch/pkg" "$scratch/dest_ok" "$scratch/dest_bad" "$scratch/dest_ver"

# Create a synthetic gitleaks binary and archive.
cat > "$scratch/pkg/gitleaks" << 'SH'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_VER:-8.30.1}"
SH
chmod 755 "$scratch/pkg/gitleaks"
tar -czf "$scratch/gitleaks_8.30.1_linux_x64.tar.gz" -C "$scratch/pkg" gitleaks

if command -v sha256sum > /dev/null 2>&1; then
    good_sha="$(sha256sum "$scratch/gitleaks_8.30.1_linux_x64.tar.gz" | awk '{print $1}')"
else
    good_sha="$(shasum -a 256 "$scratch/gitleaks_8.30.1_linux_x64.tar.gz" | awk '{print $1}')"
fi
printf '%s  gitleaks_8.30.1_linux_x64.tar.gz\n' "$good_sha" > "$scratch/pins-ok.txt"
printf '0000000000000000000000000000000000000000000000000000000000000000  gitleaks_8.30.1_linux_x64.tar.gz\n' > "$scratch/pins-bad.txt"

# Stub curl to copy the local archive instead of touching the network.
cat > "$scratch/bin/curl" << 'SH'
#!/usr/bin/env bash
set -euo pipefail
out=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --output) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
cp "$FAKE_ARCHIVE" "$out"
SH
chmod 755 "$scratch/bin/curl"
export PATH="$scratch/bin:$PATH" FAKE_ARCHIVE="$scratch/gitleaks_8.30.1_linux_x64.tar.gz"

# 1. Valid archive + matching pin + matching version succeeds.
installed="$(COFFERPRESSER_CI_TOOLS_PINS="$scratch/pins-ok.txt" "$root/scripts/install-ci-tool.sh" gitleaks linux_x64 "$scratch/dest_ok")"
[[ "$installed" == "$(cd "$scratch/dest_ok" && pwd -P)/gitleaks" ]]
[[ -x "$installed" ]]

# 2. Non-empty destination is refused.
if COFFERPRESSER_CI_TOOLS_PINS="$scratch/pins-ok.txt" "$root/scripts/install-ci-tool.sh" gitleaks linux_x64 "$scratch/dest_ok" > /dev/null 2>&1; then
    echo "error: non-empty destination was accepted" >&2
    exit 1
fi

# 3. Digest mismatch is refused and leaves no installed binary.
if COFFERPRESSER_CI_TOOLS_PINS="$scratch/pins-bad.txt" "$root/scripts/install-ci-tool.sh" gitleaks linux_x64 "$scratch/dest_bad" > /dev/null 2>&1; then
    echo "error: mismatched digest was accepted" >&2
    exit 1
fi
[[ ! -e "$scratch/dest_bad/gitleaks" ]]

# 4. Version mismatch after extraction is refused.
if FAKE_VER=9.9.9 COFFERPRESSER_CI_TOOLS_PINS="$scratch/pins-ok.txt" "$root/scripts/install-ci-tool.sh" gitleaks linux_x64 "$scratch/dest_ver" > /dev/null 2>&1; then
    echo "error: mismatched reported version was accepted" >&2
    exit 1
fi

echo "[ok] install-ci-tool controls: digest pin, empty destination, and version parity verified"
