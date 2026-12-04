#!/usr/bin/env bash
# Install a public anchor pair without overwrite. Serialize concurrent callers
# via an atomic directory lock, record ownership immediately upon exclusive
# file creation (before copying bytes), and roll back only files created by
# this invocation.
set -euo pipefail
staging="${1:?staging directory required}"
dest="${2:?destination required}"
shift 2
for name in expected-fingerprints.txt expected-fingerprints.ndjson; do
    [[ -s "$staging/$name" && ! -L "$staging/$name" ]] || {
        echo 'error: incomplete anchor pair' >&2
        exit 1
    }
done
mkdir -p "$dest"

lock_dir="$dest/.install-anchors.lock"
if ! mkdir "$lock_dir" 2> /dev/null; then
    echo "error: another anchor installation is already in progress in $dest" >&2
    exit 1
fi

owns_lock=1
owned_files=()
rollback() {
    trap - EXIT INT TERM HUP
    local f
    for f in ${owned_files[@]+"${owned_files[@]}"}; do
        rm -f "$f"
    done
    if [[ "$owns_lock" -eq 1 ]]; then
        rmdir "$lock_dir" 2> /dev/null || true
    fi
}
trap rollback EXIT
trap 'rollback; exit 130' INT
trap 'rollback; exit 143' TERM
trap 'rollback; exit 129' HUP

create_exclusive_and_copy() {
    local src="$1" dst="$2"
    (set -C && : > "$dst") 2> /dev/null || {
        echo "error: refusing to overwrite existing $dst" >&2
        exit 1
    }
    owned_files+=("$dst")
    cat "$src" > "$dst"
}

for name in expected-fingerprints.txt expected-fingerprints.ndjson; do
    if [[ -e "$dest/$name" || -L "$dest/$name" || -e "$dest/$name.new" || -L "$dest/$name.new" ]]; then
        echo "error: refusing to overwrite existing $dest/$name (fingerprint anchors already exist)" >&2
        exit 1
    fi
done
for name in expected-fingerprints.txt expected-fingerprints.ndjson; do
    create_exclusive_and_copy "$staging/$name" "$dest/$name.new"
done
create_exclusive_and_copy "$dest/expected-fingerprints.ndjson.new" "$dest/expected-fingerprints.ndjson"
rm -f "$dest/expected-fingerprints.ndjson.new"

if [[ "${COFFERPRESSER_TEST_FAIL_ANCHOR_INSTALL:-}" == 1 ]]; then
    echo 'error: interrupted pair installation' >&2
    exit 1
fi
create_exclusive_and_copy "$dest/expected-fingerprints.txt.new" "$dest/expected-fingerprints.txt"
rm -f "$dest/expected-fingerprints.txt.new"

if [[ "$#" -gt 0 ]]; then
    "$@"
fi

trap - EXIT INT TERM HUP
owns_lock=0
rmdir "$lock_dir"
