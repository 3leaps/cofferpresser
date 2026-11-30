#!/usr/bin/env bash
# Enforce version parity across VERSION, .fulmen/app.yaml, Go defaults, Rust Cargo.toml, and CHANGELOG.md.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ver="$(tr -d '[:space:]' < "$repo_root/VERSION")"
if [[ ! "$ver" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    echo "error: VERSION ($ver) is not canonical bare semver" >&2
    exit 1
fi

check_match() {
    local label="$1"
    local actual="$2"
    if [[ "$actual" != "$ver" ]]; then
        echo "error: version mismatch in $label: got '$actual', expected '$ver'" >&2
        exit 1
    fi
}

app_ver="$(sed -n 's/^[[:space:]]*version:[[:space:]]*"\([^"]*\)".*/\1/p' "$repo_root/.fulmen/app.yaml" | head -n 1)"
check_match ".fulmen/app.yaml" "$app_ver"

buildinfo_ver="$(sed -n 's/^[[:space:]]*Version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$repo_root/internal/buildinfo/buildinfo.go" | head -n 1)"
check_match "internal/buildinfo/buildinfo.go" "$buildinfo_ver"

cargo_ver="$(sed -n 's/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$repo_root/drivers/rust-ed25519-dalek/Cargo.toml" | head -n 1)"
check_match "drivers/rust-ed25519-dalek/Cargo.toml" "$cargo_ver"

go_drv_ver="$(sed -n 's/^var driverVersion = "\([^"]*\)".*/\1/p' "$repo_root/drivers/go-ed25519/main.go" | head -n 1)"
check_match "drivers/go-ed25519/main.go" "$go_drv_ver"

fault_drv_ver="$(sed -n 's/^var driverVersion = "\([^"]*\)".*/\1/p' "$repo_root/drivers/test-fault-driver/main.go" | head -n 1)"
check_match "drivers/test-fault-driver/main.go" "$fault_drv_ver"

if [[ "$ver" == "0.0.0" ]]; then
    if ! grep -q '^## \[Unreleased\]$' "$repo_root/CHANGELOG.md"; then
        echo "error: pre-release VERSION 0.0.0 requires '## [Unreleased]' in CHANGELOG.md" >&2
        exit 1
    fi
else
    if ! grep -q "^## \\[${ver}\\]" "$repo_root/CHANGELOG.md"; then
        echo "error: release VERSION $ver requires '## [$ver]' section in CHANGELOG.md" >&2
        exit 1
    fi
fi

echo "OK: version sync verified ($ver)"
