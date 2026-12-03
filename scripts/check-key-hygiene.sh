#!/usr/bin/env bash
# Enforce C8 key-material and public-surface hygiene across repository sources and artifacts.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if [[ -f .gitleaks.toml || -f .gitleaksignore ]]; then
    echo "error: .gitleaks.toml / .gitleaksignore path exceptions are forbidden in cofferpresser" >&2
    exit 1
fi

decernor_bin="${COFFERPRESSER_DECERNOR_BIN:-$(command -v decernor || true)}"
if [[ -z "$decernor_bin" || ! -x "$decernor_bin" ]]; then
    echo "error: decernor is required for hygiene-check" >&2
    exit 1
fi

gitleaks_bin="${COFFERPRESSER_GITLEAKS_BIN:-$(command -v gitleaks || true)}"
if [[ -z "$gitleaks_bin" || ! -x "$gitleaks_bin" ]]; then
    echo "error: gitleaks is required for hygiene-check" >&2
    exit 1
fi

for target in "$repo_root/corpus" "$repo_root/packs" "$repo_root/runs" "$repo_root/config" "$repo_root/keys"; do
    if [[ -d "$target" ]]; then
        "$decernor_bin" scan "$target" --profile artifact --fail-on warn >/dev/null
    fi
done
if [[ -d "$repo_root/docs/security" ]]; then
    "$decernor_bin" scan "$repo_root/docs/security" --fail-on unsafe >/dev/null
fi

for scan_path in .github corpus packs runs config keys docs/security schemas cmd internal scripts drivers/go-ed25519 drivers/test-fault-driver drivers/rust-ed25519-dalek/src drivers/rust-ed25519-dalek/Cargo.toml README.md AGENTS.md SECURITY.md CHANGELOG.md RELEASE_CHECKLIST.md NOTICE; do
    if [[ -e "$repo_root/$scan_path" ]]; then
        "$gitleaks_bin" dir "$repo_root/$scan_path" --no-banner >/dev/null
    fi
done
"$gitleaks_bin" git "$repo_root" --no-banner >/dev/null

# Reject accidental local home paths in repository files.
if grep -rn -E '/(Users|home)/[a-zA-Z0-9_-]+' .github corpus packs runs config keys docs/security schemas cmd internal drivers/go-ed25519 drivers/test-fault-driver drivers/rust-ed25519-dalek/src scripts README.md AGENTS.md SECURITY.md CHANGELOG.md RELEASE_CHECKLIST.md NOTICE 2>/dev/null; then
    echo "error: absolute local user path leaked into repository files" >&2
    exit 1
fi

echo "OK: decernor artifact scan, gitleaks scan, and path-hygiene checks passed"
