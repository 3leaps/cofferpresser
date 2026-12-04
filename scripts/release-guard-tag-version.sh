#!/usr/bin/env bash
# Validate the sole release tag input, forbid COFFERPRESSER_VERSION_FILE overrides
# and pre-release 0.0.0, and in strict mode bind the tag to origin/main.
set -euo pipefail

# Read git objects as stored: no caller repository or object-store redirects
# (GIT_*), and no replacement refs.
for _git_var in $(compgen -e); do
    case "$_git_var" in
        GIT_COMMITTER_NAME | GIT_COMMITTER_EMAIL | GIT_AUTHOR_NAME | GIT_AUTHOR_EMAIL | GIT_CONFIG_NOSYSTEM) ;;
        GIT_*) unset "$_git_var" ;;
    esac
done
unset _git_var
export GIT_NO_REPLACE_OBJECTS=1

if [[ -n "${COFFERPRESSER_VERSION_FILE+x}" ]]; then
    echo "error: COFFERPRESSER_VERSION_FILE override is forbidden; release guard always reads repository VERSION" >&2
    exit 1
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/release-guard-tag-input.sh
source "$script_dir/release-guard-tag-input.sh"
release_guard_tag_input || exit 1

main() {
    local root version expected tag require_tag
    root="$(cd "$script_dir/.." && pwd)"
    cd "$root"

    version="$(tr -d ' \t\r\n' < "$root/VERSION")"
    if [[ ! "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
        echo "error: VERSION must contain one stable semantic version" >&2
        exit 1
    fi
    if [[ "$version" == "0.0.0" ]]; then
        echo "error: refusing release tag for pre-release VERSION 0.0.0 (bump VERSION in a release-pack commit first)" >&2
        exit 1
    fi

    expected="v${version}"
    tag="$COFFERPRESSER_RELEASE_TAG"
    require_tag="${COFFERPRESSER_REQUIRE_TAG:-0}"

    if [[ "$tag" != "$expected" ]]; then
        echo "error: release tag ($tag) does not match VERSION ($expected)" >&2
        exit 1
    fi

    if [[ "$require_tag" == "1" ]]; then
        # shellcheck source=scripts/release-gh.sh
        source "$script_dir/release-gh.sh"

        if git symbolic-ref -q HEAD > /dev/null; then
            echo "error: strict release work must use a detached checkout" >&2
            exit 1
        fi
        if [[ -n "$(git status --porcelain --untracked-files=normal)" ]]; then
            echo "error: strict release work requires a clean checkout" >&2
            exit 1
        fi
        check_approved_origin_url() {
            local candidate="$1" ssh_host resolved_host
            case "$candidate" in
                https://github.com/3leaps/cofferpresser | \
                    https://github.com/3leaps/cofferpresser.git | \
                    git@github.com:3leaps/cofferpresser | \
                    git@github.com:3leaps/cofferpresser.git) ;;
                git@*:3leaps/cofferpresser | git@*:3leaps/cofferpresser.git | \
                    ssh://git@*/3leaps/cofferpresser | ssh://git@*/3leaps/cofferpresser.git)
                    ssh_host="${candidate#ssh://}"
                    ssh_host="${ssh_host#git@}"
                    ssh_host="${ssh_host%%[:/]*}"
                    [[ -n "$ssh_host" && ! "$ssh_host" =~ [[:space:]] ]] || {
                        echo "error: origin SSH host must resolve to github.com" >&2
                        exit 1
                    }
                    resolved_host="$(ssh -G "$ssh_host" 2> /dev/null |
                        awk '$1 == "hostname" { print $2; exit }')"
                    [[ "$resolved_host" == "github.com" ]] || {
                        echo "error: origin SSH host must resolve to github.com" >&2
                        exit 1
                    }
                    ;;
                *)
                    echo "error: origin must identify github.com/3leaps/cofferpresser" >&2
                    exit 1
                    ;;
            esac
        }
        local raw_urls raw_pushurls fetch_urls push_urls
        raw_urls="$(git config --get-all remote.origin.url || true)"
        [[ -n "$raw_urls" && "$raw_urls" != *$'\n'* ]] || {
            echo "error: origin must identify github.com/3leaps/cofferpresser" >&2
            exit 1
        }
        check_approved_origin_url "$raw_urls"
        raw_pushurls="$(git config --get-all remote.origin.pushurl || true)"
        if [[ -n "$raw_pushurls" ]]; then
            [[ "$raw_pushurls" != *$'\n'* ]] || {
                echo "error: origin must not configure multiple push destinations" >&2
                exit 1
            }
            check_approved_origin_url "$raw_pushurls"
        fi
        fetch_urls="$(git remote get-url --all origin 2> /dev/null || true)"
        [[ -n "$fetch_urls" && "$fetch_urls" != *$'\n'* ]] || {
            echo "error: origin must resolve to a single approved fetch destination" >&2
            exit 1
        }
        check_approved_origin_url "$fetch_urls"
        push_urls="$(git remote get-url --push --all origin 2> /dev/null || true)"
        [[ -n "$push_urls" && "$push_urls" != *$'\n'* ]] || {
            echo "error: origin must resolve to a single approved push destination" >&2
            exit 1
        }
        check_approved_origin_url "$push_urls"
        if [[ -z "${GH_TOKEN:-}" ]]; then
            echo "error: strict release guard requires GH_TOKEN for remote lookups" >&2
            exit 1
        fi
        if [[ "$(git cat-file -t "refs/tags/$tag" 2> /dev/null || true)" != "tag" ]]; then
            echo "error: strict release tag must be annotated" >&2
            exit 1
        fi
        local remote_object local_object
        remote_object="$(release_gh api "repos/3leaps/cofferpresser/git/ref/tags/${tag}" --jq 'select(.object.type == "tag") | .object.sha' 2> /dev/null || true)"
        local_object="$(git rev-parse "refs/tags/${tag}")"
        if [[ -z "$remote_object" || "$remote_object" != "$local_object" ]]; then
            echo "error: remote and local annotated tag objects must match" >&2
            exit 1
        fi
        local tag_commit head_commit main_commit
        tag_commit="$(git rev-parse "refs/tags/${tag}^{}")"
        head_commit="$(git rev-parse HEAD)"
        main_commit="$(release_gh api "repos/3leaps/cofferpresser/git/ref/heads/main" --jq '.object.sha' 2> /dev/null || true)"
        if [[ "$tag_commit" != "$head_commit" ]]; then
            echo "error: release tag and HEAD must be identical" >&2
            exit 1
        fi
        if [[ "$tag_commit" != "$main_commit" ]]; then
            echo "error: release tag and origin/main must be identical" >&2
            exit 1
        fi
    fi

    echo "[ok] release guard passed for $tag"
}

main "$@"
