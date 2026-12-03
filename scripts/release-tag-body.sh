#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Emit the annotated tag's message bytes, excluding the armored signature, after
# validating canonical tag headers and a strict single-final-signature envelope
# (no Comment or unknown armor headers, non-base64 armor lines, or trailing bytes
# after -----END PGP SIGNATURE-----).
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
object="${1:?tag object required}"
[[ "$(git cat-file -t "$object" 2> /dev/null)" == tag ]] || {
    echo 'error: annotated tag required' >&2
    exit 1
}
git cat-file tag "$object" | python3 -I -c '
import re
import sys

raw = sys.stdin.buffer.read()
if b"\r" in raw or b"\0" in raw or b"\n\n" not in raw:
    raise SystemExit("error: malformed tag object")
hdr_bytes, body = raw.split(b"\n\n", 1)
hdr_lines = hdr_bytes.decode("utf-8", "strict").split("\n")
if (
    len(hdr_lines) != 4
    or not re.fullmatch(r"object [0-9a-f]{40}", hdr_lines[0])
    or hdr_lines[1] != "type commit"
    or not re.fullmatch(r"tag [^\s]+", hdr_lines[2])
    or not re.fullmatch(r"tagger .+ [0-9]+ [+-][0-9]{4}", hdr_lines[3])
):
    raise SystemExit("error: unexpected or extra headers in tag object")

begin_marker = b"-----BEGIN PGP SIGNATURE-----\n"
end_marker = b"\n-----END PGP SIGNATURE-----\n"

if b"-----BEGIN PGP " in body or b"-----END PGP " in body:
    if body.count(begin_marker) != 1 or body.count(b"-----END PGP SIGNATURE-----") != 1:
        raise SystemExit("error: tag object must contain a single OpenPGP signature block")
    if not body.endswith(end_marker):
        raise SystemExit("error: trailing content after END PGP SIGNATURE is forbidden")
    if body.startswith(begin_marker):
        msg_body = b""
        armor_inner = body[len(begin_marker) : -len(end_marker)]
    else:
        offset = body.find(b"\n" + begin_marker)
        if offset < 0:
            raise SystemExit("error: malformed BEGIN PGP SIGNATURE boundary")
        msg_body = body[: offset + 1]
        armor_inner = body[offset + 1 + len(begin_marker) : -len(end_marker)]
    if b"\n\n" in armor_inner:
        armor_hdr_bytes, b64_bytes = armor_inner.split(b"\n\n", 1)
        for hline in armor_hdr_bytes.decode("ascii", "strict").split("\n"):
            if not re.fullmatch(r"Version: GnuPG v?[0-9][A-Za-z0-9._+-]{0,31}", hline):
                raise SystemExit("error: forbidden OpenPGP armor header in tag signature")
    elif armor_inner.startswith(b"\n"):
        b64_bytes = armor_inner[1:]
    else:
        raise SystemExit("error: missing blank separator in OpenPGP signature armor")
    b64_lines = b64_bytes.decode("ascii", "strict").split("\n")
    if not b64_lines:
        raise SystemExit("error: empty OpenPGP signature armor")
    for idx, bline in enumerate(b64_lines):
        if idx == len(b64_lines) - 1 and re.fullmatch(r"=[A-Za-z0-9+/]{4}", bline):
            continue
        if not re.fullmatch(r"[A-Za-z0-9+/]{1,76}={0,2}", bline):
            raise SystemExit("error: invalid base64 line in OpenPGP signature armor")
    body = msg_body

sys.stdout.buffer.write(body)
'
