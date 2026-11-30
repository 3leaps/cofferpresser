#!/usr/bin/env bash
# Enforce R2 & secrev #3: coordinator and oracle packages must never import
# subject drivers or cryptographic signature/curve packages.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

deps="$(CGO_ENABLED=0 go list -deps ./cmd/cofferpresser ./internal/...)"

forbidden=(
    "crypto/ed25519"
    "filippo.io/edwards25519"
    "github.com/hdevalence/ed25519consensus"
    "golang.org/x/crypto"
    "github.com/cloudflare/circl"
    "github.com/3leaps/cofferpresser/drivers"
)

for pkg in "${forbidden[@]}"; do
    if printf '%s\n' "$deps" | grep -E "^${pkg}(/|$)" >/dev/null; then
        echo "error: forbidden subject/crypto dependency '${pkg}' imported by coordinator/oracle graph" >&2
        exit 1
    fi
done

echo "OK: coordinator/oracle dependency graph is free of subject crypto packages"
