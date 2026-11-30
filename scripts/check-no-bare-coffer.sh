#!/usr/bin/env bash
# Enforce package/crate guardrail: never export or build a bare 'coffer' Go package, Rust crate, or binary.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if grep -rn --include='*.go' -E '^[[:space:]]*package[[:space:]]+coffer([[:space:]]|$)' . >/dev/null; then
    echo "error: bare Go 'package coffer' is forbidden" >&2
    exit 1
fi

if grep -rn --include='Cargo.toml' -E '^[[:space:]]*name[[:space:]]*=[[:space:]]*"coffer"[[:space:]]*$' . >/dev/null; then
    echo "error: bare Rust crate name = \"coffer\" is forbidden" >&2
    exit 1
fi

if [[ -e bin/coffer ]]; then
    echo "error: bare binary 'bin/coffer' is forbidden" >&2
    exit 1
fi

echo "OK: no bare 'coffer' package, crate, or binary present"
