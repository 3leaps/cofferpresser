#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Allocate a 0700 temporary directory and verify its resolved physical path lies
# outside every Git working tree and .git directory before any caller generates
# throwaway cryptographic keys or stages catalog-derived material inside it.
set -euo pipefail

has_git_ancestor_marker() {
    local cur="$1"
    while true; do
        if [[ -e "$cur/.git" || -L "$cur/.git" ]]; then
            return 0
        fi
        if [[ -f "$cur/HEAD" && ( -d "$cur/objects" || -f "$cur/commondir" || -f "$cur/gitdir" ) ]]; then
            return 0
        fi
        [[ "$cur" != "/" ]] || break
        cur="$(dirname "$cur")"
        [[ -n "$cur" ]] || cur="/"
    done
    return 1
}

not_in_git_repo() {
    local probe="$1" err rc=0
    # Independent filesystem walk: reject worktrees and gitdirs even if git or .git/config is broken.
    if has_git_ancestor_marker "$probe"; then
        return 1
    fi
    err="$(
        env -i PATH="$PATH" HOME="$probe" \
            GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 \
            git -C "$probe" rev-parse --git-dir 2>&1
    )" || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        return 1
    fi
    # Fail closed on every error except Git's explicit non-repository diagnostic.
    case "$(printf '%s' "$err" | tr '[:upper:]' '[:lower:]')" in
        *"not a git repository"*) return 0 ;;
        *) return 1 ;;
    esac
}

safe_scratch_dir() {
    local base="${TMPDIR:-/tmp}" resolved_base alloc_base short_base raw resolved
    [[ -n "$base" && -d "$base" ]] || {
        echo "error: TMPDIR '$base' is not an existing directory" >&2
        return 1
    }
    resolved_base="$(cd "$base" && pwd -P)" || return 1
    if ! not_in_git_repo "$resolved_base"; then
        echo "error: refusing to allocate scratch directory inside a Git repository or under broken Git discovery ($resolved_base)" >&2
        return 1
    fi
    alloc_base="$resolved_base"
    # Keep scratch paths short so nested GnuPG homedirs stay below the 104-byte
    # macOS sockaddr_un.sun_path limit for S.gpg-agent.* sockets.
    if (( ${#alloc_base} > 40 )) && [[ -d /tmp && -w /tmp ]]; then
        short_base="$(cd /tmp && pwd -P)" || short_base=""
        if [[ -n "$short_base" && -w "$short_base" ]] && not_in_git_repo "$short_base"; then
            alloc_base="$short_base"
        fi
    fi
    raw="$(mktemp -d "${alloc_base%/}/cps.XXXXXX")"
    resolved="$(cd "$raw" && pwd -P)" || {
        rm -rf "$raw"
        return 1
    }
    if ! not_in_git_repo "$resolved"; then
        rm -rf "$resolved"
        echo "error: refusing to allocate scratch directory inside a Git repository or under broken Git discovery ($resolved)" >&2
        return 1
    fi
    chmod 700 "$resolved"
    printf '%s\n' "$resolved"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    safe_scratch_dir
fi
