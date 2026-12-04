#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# content-check refuses each shape in a committed file (including JSON-escaped,
# \uXXXX-escaped, NUL-prefixed, and UTF-16 encoded forms), refuses unreviewed
# binary/NUL blobs, sanitizes GIT_* redirects and replacement refs, accepts
# synthetic fixture homes, and reads committed blobs at HEAD only.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
cleanup() { rm -rf "$scratch"; }
trap cleanup EXIT
repo="$scratch/repo"
git init -q "$repo"
git -C "$repo" config core.autocrlf false
git -C "$repo" config user.name fixture
git -C "$repo" config user.email fixture@example.invalid
check() { "${PYTHON:-python3}" -I -B "$root/scripts/content-check.py" "$repo" >"$scratch/out" 2>&1; }
plant() {
    printf '%s\n' "$1" >"$repo/f.txt"
    git -C "$repo" add -A
    git -C "$repo" commit -qm fixture --allow-empty
}
refused() {
    local reason="$1" text="$2"
    plant "$text"
    if check; then echo "error: accepted: $reason" >&2; exit 1; fi
    grep -q -- "$reason" "$scratch/out" || { echo "error: refused for another reason than '$reason'" >&2; cat "$scratch/out" >&2; exit 1; }
}
accepted() {
    plant "$1"
    check || { echo "error: refused: $1" >&2; cat "$scratch/out" >&2; exit 1; }
}
u='Us''ers' ul='us''ers' h='ho''me' r='ro''ot' name='jd''oe'
refused 'home directory' "see /$u/$name/projects/x"
refused 'home directory' "log /$h/$name/build"
refused 'home directory' "see /$u/Jane""Doe/projects/x"
refused 'home directory' "log /$h/j/work"
refused 'home directory' "end of line /$u/$name"
refused 'home directory' "quoted \"/$h/$name\""
refused 'home directory' "near miss /$h/someone2/x"
refused 'home directory' '{"path":"\u002f'"$u"'\u002f'"$name"'\u002fx"}'
refused 'home directory' "link file:///$u/$name/project"
refused 'home directory' "link file:/$u/$name/project"
refused 'home directory' "link file:/$h/$name/project"
refused 'home directory' "link file://127.0.0.1/$u/$name/project"
refused 'home directory' "link file:///$u/%6adoe/project"
refused 'home directory' "link file:///$u/user%20private/project"
refused 'home directory' "link file://localhost/$h/$name/project"
refused 'home directory' "spaces /$u/user private/project"
refused 'home directory' "spaces /$h/someone private/x"
refused 'home directory' "unicode /$u/élise/project"
refused 'home directory' "lower /$ul/$name/project"
refused 'home directory' "doubleslash //$u/$name/project"
refused 'home directory' "innerdoubleslash /$u//$name/project"
refused 'home directory' "dotseg /./$u/$name/project"
refused 'home directory' "mount /System/Volumes/Data/$u/$name/project"
refused 'home directory' "immutable /var/$h/$name/project"
refused 'home directory' "same-line /$u/user/example -> /$u/$name/private"
refused 'home directory' "same-line-home /$h/user/x /$h/alice/x"
refused 'home directory' "{\"example\":\"/$h/user/x\",\"actual\":\"/$h/$name/private\"}"
refused 'home directory' "apostrophe /$u/user'private/x"
refused 'home directory' "apostrophe-home /$h/user'name/x"
refused 'home directory' "glob-star /$u/user*private/x"
refused 'home directory' "glob-qmark /$u/user?private/x"
refused 'home directory' "angle-lt /$u/user<private/x"
refused 'home directory' "angle-gt /$u/user>private/x"
refused 'home directory' "pipe-char /$u/user|private/x"
refused 'home directory' "leading-space /$u/ user/x"
refused 'home directory' "trailing-space /$u/user /x"
refused 'home directory' "uri-host file://workstation/$u/$name/private"
refused 'home directory' "uri-localhost-dot file://localhost./$u/$name/private"
refused 'home directory' "parent-seg /usr/../$u/$name/private"
refused 'home directory' "synth-parent /$u/user/../$name/private"
refused 'home directory' "leak-parent-synth /$u/$name/../user/x"
refused 'home directory' "colon-path PATH=/usr/bin:/$u/$name/bin"
refused 'root home directory' "uri file:///$r/.ssh/id_ed25519"
refused 'root home directory' "uri1 file:/$r/.ssh/id_ed25519"
refused 'root home directory' "uri-host file://workstation/$r/.ssh/id_ed25519"
refused 'root home directory' "parent /usr/../$r/.ssh/id_ed25519"
refused 'root home directory' "bare /$r"
refused 'root home directory' "mount /System/Volumes/Data/$r/.bashrc"
refused 'Windows user profile' "C:\\$u\\$name\\code"
refused 'Windows user profile' "{\"win\":\"C:\\\\$u\\\\$name\\\\code\"}"
refused 'Windows user profile' '{"win":"C:\u005c'"$u"'\u005c'"$name"'\u005ccode"}'
refused 'Windows user profile' "d:/$u/$name/code"
refused 'Windows user profile' "C:\\$u\\Jane""Doe\\code"
refused 'Windows user profile' "C:\\$u\\Jane ""Doe\\code"
refused 'Windows user profile' "C:\\$u\\user name\\x"
refused 'Windows user profile' "C:\\$u\\someone private\\x"
refused 'Windows user profile' "C:\\$u\\user name"
refused 'Windows user profile' "C:\\$u\\someone private"
refused 'Windows user profile' "C:\\$u\\user\\x -> C:\\$u\\$name\\private"
refused 'Windows user profile' "{\"a\":\"C:\\\\$u\\\\user\\\\x\",\"b\":\"C:\\\\$u\\\\$name\\\\private\"}"
refused 'Windows user profile' "C:\\$u\\user'name\\x"
refused 'Windows user profile' "C:\\$u\\user'private\\x"
refused 'Windows user profile' "file:///C:/$u/user%27name/x"
refused 'Windows user profile' "file://workstation/C:/$u/$name/x"
refused 'Windows user profile' "C:\\Temp\\..\\$u\\$name\\x"
refused 'Windows user profile' "C:\\$u\\user\\..\\$name\\x"
refused 'Windows user profile' "\\\\workstation\\$u\\$name\\x"
refused 'Windows user profile' "\\\\workstation\\C\$\\$u\\$name\\private"
refused 'Windows user profile' "\\\\workstation\\D\$\\$u\\$name\\private"
refused 'Windows user profile' "\\\\?\\UNC\\workstation\\$u\\$name\\private"
refused 'Windows user profile' "\\\\.\\UNC\\workstation\\$u\\$name\\private"
refused 'Windows user profile' "\\\\?\\UNC\\workstation\\C\$\\$u\\$name\\private"
refused 'Windows user profile' "{\"unc\":\"\\\\\\\\workstation\\\\C\$\\\\$u\\\\$name\\\\private\"}"
refused 'Windows user profile' "{\"ext\":\"\\\\\\\\?\\\\UNC\\\\workstation\\\\C\$\\\\$u\\\\$name\\\\private\"}"
refused 'Windows user profile' "file://workstation/C\$/$u/$name/private"
refused 'Windows user profile' "file://workstation/C%24/$u/%61lice/private"
refused 'Windows user profile' "//workstation/C\$/$u/$name/private"
refused 'Windows user profile' "\\\\workstation\\share\\.\\$u\\$name\\private"
refused 'Windows user profile' "\\\\workstation\\share\\Temp\\..\\$u\\$name\\private"
refused 'Windows user profile' "{\"unc_dot\":\"\\\\\\\\workstation\\\\share\\\\.\\\\$u\\\\$name\\\\private\"}"
refused 'Windows user profile' "{\"unc_up\":\"\\\\\\\\workstation\\\\share\\\\Temp\\\\..\\\\$u\\\\$name\\\\private\"}"
refused 'Windows user profile' "\\\\?\\UNC\\workstation\\share\\.\\$u\\$name\\private"
refused 'Windows user profile' "\\\\.\\UNC\\workstation\\share\\Temp\\..\\$u\\$name\\private"
refused 'Windows user profile' "\\??\\UNC\\workstation\\share\\.\\$u\\$name\\private"
refused 'Windows user profile' "//workstation/share/./$u/$name/private"
refused 'Windows user profile' "file://workstation/share/./$u/$name/private"
refused 'Windows user profile' "file://workstation/share/%2e/$u/%6adoe/private"
refused 'Windows user profile' "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\.\\$u\\$name\\private"
refused 'Windows user profile' "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\$u\\$name\\private"
refused 'Windows user profile' "\\Device\\HarddiskVolume3\\$u\\$name\\private"
refused 'Windows user profile' "C:\\$u/$name/private"
refused 'Windows user profile' "C:\\$u\\runner\\../$name/private"
refused 'Windows user profile' "C:\\Temp\\..\\$u/alice/private"
refused 'Windows user profile' "\\\\workstation\\share\\$u/$name/private"
refused 'Windows user profile' "\\\\host\\share/$u\\alice/private"
refused 'Windows user profile' "\\$u/$name/private"
refused 'Windows user profile' "{\"mix\":\"C:\\\\$u/$name/private\"}"
refused 'Windows user profile' '{"mixu":"C:\u005c'"$u"'/'"$name"'/private"}'
refused 'Windows user profile' "C:\\$u%2f$name%2fprivate"
refused 'Windows user profile' "C:\\$u.\\$name\\private"
refused 'Windows user profile' "C:\\$u...\\$name\\private"
refused 'Windows user profile' "C:\\$u \\$name\\private"
refused 'Windows user profile' "C:/$u./$name/private"
refused 'Windows user profile' "C:\\$u./$name/private"
refused 'Windows user profile' "\\\\workstation\\C\$\\$u.\\$name\\private"
refused 'Windows user profile' "{\"tdot\":\"C:\\\\$u.\\\\$name\\\\private\"}"
refused 'Windows user profile' '{"tdotu":"C:\u005c'"$u"'.\u005c'"$name"'\u005cprivate"}'
refused 'Windows user profile' "file:///C:/$u./$name/private"
refused 'Windows user profile' "file:///C:/$u%2e/%6adoe/private"
refused 'Windows user profile' "C:\\$u.\\runner\\..\\$name\\private"
refused 'Windows user profile' "C:\\$u\\user.\\private"
u83='US''ERS~1'
refused 'Windows user profile' "C:\\$u83\\$name\\private"
refused 'Windows user profile' "C:\\$u::\$INDEX_ALLOCATION\\$name\\private"
refused 'home directory' "wsl /mnt/c/$u/$name/private"
refused 'Windows user profile' "C:\\$u\\élise\\project"
refused 'Windows user profile' "C:\\$u\\alice@corp.local\\x"
refused 'Windows user profile' "C:\\$u\\$(printf 'a%.0s' $(seq 1 80))\\x"
refused 'Windows user profile' "C:/$u/runner two/x"
refused 'Windows user profile' "{\"win\":\"C:\\\\$u\\\\example corp\\\\x\"}"
refused 'Windows user profile' "file:///C:/$u/$name/code"
refused 'Windows user profile' "file:///C:/$u/user%20private/project"
refused 'Windows user profile' "file:///C:/$u/%61lice/x"
refused 'private key block' "-----BEGIN OPEN""SSH PRIVATE KEY-----"
refused 'private key block' "-----BEGIN PRIVATE"" KEY-----"
refused 'GitHub token' "token gh""p_$(printf 'A%.0s' $(seq 1 24))"
refused 'GitHub token' "token github""_pat_$(printf 'b%.0s' $(seq 1 30))"
refused 'AWS access key' "key AK""IA$(printf 'Q%.0s' $(seq 1 16))"
refused 'remove-before-commit marker' "x = 'DO_NOT""_COMMIT'"

# Synthetic fixture homes, CI runners and HTTP(S) URLs are not local paths (including JSON-escaped and file:// synthetic).
accepted "fixture /$h/someone/x and C:/$u/someone/y and file:///$h/someone/x"
accepted "ci /$h/runner/work and C:\\$u\\runneradmin\\x and {\"ci\":\"C:\\\\$u\\\\runneradmin\\\\x\"}"
accepted "url https://example.com/$u/$name/ and https://example.com/$r and https://example.com/$r/index.html"
accepted "token ghp_short"
accepted 'plain text'

# NUL-prefixed and UTF-16LE/BE blobs never exempt prohibited markers, keys, tokens, or paths.
marker="DO_NOT""_COMMIT"
printf '\0%s\n' "$marker" >"$repo/f.txt"
git -C "$repo" add -A
git -C "$repo" commit -qm 'nul-prefixed marker'
if check; then echo 'error: accepted NUL-prefixed marker' >&2; exit 1; fi
grep -q 'remove-before-commit marker' "$scratch/out"
grep -q 'binary, NUL-containing, or non-UTF-8 blob is forbidden' "$scratch/out"

for enc in utf-16-le utf-16-be; do
    "${PYTHON:-python3}" -I -c 'import pathlib,sys; pathlib.Path(sys.argv[1]).write_bytes(("x = " + sys.argv[2] + "\n").encode(sys.argv[3]))' \
        "$repo/f.txt" "$marker" "$enc"
    git -C "$repo" add -A
    git -C "$repo" commit -qm "marker-$enc"
    if check; then echo "error: accepted $enc marker" >&2; exit 1; fi
    grep -q 'remove-before-commit marker' "$scratch/out"
done

# Unreviewed binary/NUL blob without text markers is also refused.
printf '\0\1\2\3binary\n' >"$repo/f.txt"
git -C "$repo" add -A
git -C "$repo" commit -qm 'raw-binary'
if check; then echo 'error: accepted raw NUL binary blob' >&2; exit 1; fi
grep -q 'binary, NUL-containing, or non-UTF-8 blob is forbidden' "$scratch/out"

# GIT_DIR redirection and git replace refs cannot bypass or mask committed blobs.
decoy="$scratch/decoy"
git init -q "$decoy"
git -C "$decoy" config user.name fixture
git -C "$decoy" config user.email fixture@example.invalid
printf 'clean\n' >"$decoy/clean.txt"
git -C "$decoy" add -A
git -C "$decoy" commit -qm 'clean decoy'

plant "token gh""p_$(printf 'D%.0s' $(seq 1 24))"
if GIT_DIR="$decoy/.git" check; then
    echo 'error: inherited GIT_DIR redirected content-check to decoy repository' >&2
    exit 1
fi
grep -q 'GitHub token' "$scratch/out"

bad_blob="$(git -C "$repo" rev-parse HEAD:f.txt)"
clean_blob="$(printf 'innocent\n' | git -C "$repo" hash-object -w --stdin)"
git -C "$repo" replace -f "$bad_blob" "$clean_blob"
if check; then
    echo 'error: git replace hid a committed token from content-check' >&2
    exit 1
fi
grep -q 'GitHub token' "$scratch/out"
git -C "$repo" replace -d "$bad_blob"

# Make content-check fails closed on an invalid repository rather than silently skipping.
mkdir -p "$scratch/not-a-repo/scripts"
cp "$root/Makefile" "$scratch/not-a-repo/"
printf '0.1.0\n' >"$scratch/not-a-repo/VERSION"
cp "$root/scripts/content-check.py" "$root/scripts/committed_tree.py" "$scratch/not-a-repo/scripts/"
if (cd "$scratch/not-a-repo" && make --no-print-directory content-check) >"$scratch/out" 2>&1; then
    echo 'error: make content-check skipped instead of failing closed outside git' >&2
    exit 1
fi

# Only committed blobs at HEAD are read: an untracked file is not, and a
# local edit cannot hide a committed leak.
plant 'clean'
printf 'see /%s/%s/x\n' "$u" "$name" >"$repo/untracked.txt"
check || { echo 'error: read an untracked file' >&2; cat "$scratch/out" >&2; exit 1; }
rm -f "$repo/untracked.txt"
plant "token gh""p_$(printf 'C%.0s' $(seq 1 24))"
printf 'scrubbed locally\n' >"$repo/f.txt"
if check; then echo 'error: an unstaged scrub hid a committed token' >&2; exit 1; fi
grep -q 'GitHub token' "$scratch/out"
git -C "$repo" checkout -q -- f.txt
plant 'clean'

# A committed symlink's target is a committed blob.
link_oid="$(printf '%s' "/$u/$name/projects/x" | git -C "$repo" hash-object -w --stdin)"
git -C "$repo" update-index --add --cacheinfo "120000,$link_oid,link"
git -C "$repo" commit -qm 'add link'
if check; then echo 'error: accepted a symlink to a home path' >&2; exit 1; fi
grep -q 'link:1: home directory' "$scratch/out"
git -C "$repo" update-index --force-remove link
git -C "$repo" commit -qm 'drop link'

# Another ref can be checked.
check_ref() { "${PYTHON:-python3}" -I -B "$root/scripts/content-check.py" "$repo" "$1" >"$scratch/out" 2>&1; }
if check_ref HEAD~1; then echo 'error: the earlier ref with a symlink passed' >&2; exit 1; fi

# --text-file mode checks external files (e.g. release tag messages) with the same rules.
printf 'Release 1.2.3\n\nClean summary.\n' > "$scratch/ext-clean.txt"
"${PYTHON:-python3}" -I -B "$root/scripts/content-check.py" --text-file "$scratch/ext-clean.txt" > /dev/null
printf 'Release 1.2.3\n\nLeak /%s/%s/private\n' "$u" "$name" > "$scratch/ext-bad.txt"
if "${PYTHON:-python3}" -I -B "$root/scripts/content-check.py" --text-file "$scratch/ext-bad.txt" > /dev/null 2>&1; then
    echo 'error: --text-file accepted a prohibited home path' >&2
    exit 1
fi
ln -s "$scratch/ext-clean.txt" "$scratch/ext-link.txt"
if "${PYTHON:-python3}" -I -B "$root/scripts/content-check.py" --text-file "$scratch/ext-link.txt" > /dev/null 2>&1; then
    echo 'error: --text-file accepted a symlink' >&2
    exit 1
fi

# The real tree is clean (even with hostile GIT_DIR set).
GIT_DIR="$scratch/nonexistent" "${PYTHON:-python3}" -I -B "$root/scripts/content-check.py" "$root" >/dev/null
echo '[ok] content-check: paths (incl. JSON/unicode-escaped), keys, tokens, markers, NUL/UTF-16, GIT_DIR/replace isolation, and fail-closed Make verified'
