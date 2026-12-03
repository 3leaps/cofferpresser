#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Refuse generic secret, local-path, and unreviewed binary shapes in tracked files.

Usage:
  content-check.py [ROOT [REF]]      (default: the repository root, HEAD)
  content-check.py --text-file PATH  (scan an external file such as a tag message)

Vocabulary-free and safe to run anywhere, including CI: it looks for shapes,
never for names. Outside HTTP(S) URLs, it refuses any user profile under Unix,
macOS, WSL/mount aliases, file URIs, UNC shares, extended UNC namespaces,
Windows volume GUIDs, NT/GLOBALROOT device paths, or administrative drive shares
(including percent-encoding, JSON/backslash-escaped, \\uXXXX/\\UXXXXXXXX, dot and
parent segments, Unicode, punctuation, and space-containing profile names),
except exact synthetic fixture directory names followed immediately by a path
separator. It also refuses the superuser home directory, private-key blocks
(OpenSSH, PKCS, EC or OpenPGP), GitHub and AWS access tokens, developer "remove
before commit" markers, and NUL-containing or non-UTF-8 binary blobs.

In repository mode, reads committed blobs at REF (symlink targets included) via
sanitized git calls with replacement refs disabled; the working tree is never
consulted.
"""

from __future__ import annotations

import re
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from committed_tree import committed  # noqa: E402

_U = "us" + "ers"
_H = "ho" + "me"
_R = "ro" + "ot"

SYNTHETIC_PATTERN = r"(?:someone|user|example|runner|runneradmin|ubuntu)"
SYNTHETIC_UNIX_ALLOW_RE = re.compile(SYNTHETIC_PATTERN + r"/(?=[^\s/])", re.IGNORECASE)
SYNTHETIC_WIN_ALLOW_RE = re.compile(SYNTHETIC_PATTERN + r"\\(?=[^\s\\])", re.IGNORECASE)

HTTP_URL_RE = re.compile(r"\bhttps?://[^\s\"'`<>\\,;|{})]+", re.IGNORECASE)
FILE_URI_WIN_RE = re.compile(
    r"\bfile:(?://[^/\s\"'`<>\\,;|{})]*)?[\\/]+([A-Za-z])[:$|](?=[\\/])",
    re.IGNORECASE,
)
FILE_URI_UNIX_RE = re.compile(
    r"\bfile:(?://[^/\s\"'`<>\\,;|{})]*)?/+",
    re.IGNORECASE,
)
WIN_SLASH_HINT_RE = re.compile(
    r"(?:\bfile:|//|[A-Za-z][:$|]/|/(?:"
    + _U
    + r"[. ]+|"
    + _U
    + r"~[0-9]+|"
    + _U
    + r":(?::\$index_allocation|\$i30:\$index_allocation))/)",
    re.IGNORECASE,
)
MOUNT_ALIAS_RE = re.compile(
    r"(?<![A-Za-z0-9_}])(?:/System/Volumes/Data|/(?:private/)?var|/export)(?=/(?:"
    + _U
    + "|"
    + _H
    + "|"
    + _R
    + r")(?:/|$))",
    re.IGNORECASE,
)

# Match only prefixes so finditer inspects every occurrence on a line independently.
# User-root segments are matched at any path depth; the Unix home segment is root-anchored.
UNIX_USERS_ANY_DEPTH_RE = re.compile(r"/" + _U + r"/", re.IGNORECASE)
UNIX_HOME_ROOT_RE = re.compile(r"/" + _H + r"/", re.IGNORECASE)
WIN_USERS_ANY_DEPTH_RE = re.compile(
    r"\\(?:" + _U + r"|" + _U + r"~[0-9]+)\\",
    re.IGNORECASE,
)
WIN32_DIR_STREAM_RE = re.compile(
    r":(?::\$index_allocation|\$i30:\$index_allocation)(?=\\)",
    re.IGNORECASE,
)
# Strip trailing dots and spaces from non-dot Win32 directory components while keeping . and .. intact.
WIN32_COMP_TAIL_RE = re.compile(r"(?<=\\)(?![. ]+\\)([^\\\r\n]*?[^\\\r\n. ])[. ]+(?=\\)")

ROOT_HOME_RE = re.compile(
    r"(?<![A-Za-z0-9_}])(?<![A-Za-z][:$|])/" + _R + r"(?:/|(?=$|[\s\"'<>),;|]))",
    re.IGNORECASE,
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}")
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
MARKER_RE = re.compile(
    r"\b(?:"
    + "|".join(
        "_".join(parts)
        for parts in (
            ("DO", "NOT", "COMMIT"),
            ("TODO", "REMOVE", "BEFORE", "PUSH"),
            ("REMOVE", "BEFORE", "COMMIT"),
            ("XXX", "REMOVE", "ME"),
        )
    )
    + r")\b"
)

UNICODE_ESCAPE_RE = re.compile(
    r"\\U([0-9a-fA-F]{8})|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})"
)


def _decode_serialized_escapes(line: str) -> str:
    def _sub(m: re.Match[str]) -> str:
        hex_digits = m.group(1) or m.group(2) or m.group(3)
        cp = int(hex_digits, 16)
        if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
            return m.group(0)
        return chr(cp)

    unescaped = UNICODE_ESCAPE_RE.sub(_sub, line)
    return unescaped.replace("\\\\", "\\").replace("\\/", "/")


def _unquote_bounded(s: str) -> str:
    for _ in range(3):
        if "%" not in s:
            break
        nxt = urllib.parse.unquote(s)
        if nxt == s:
            break
        s = nxt
    return s


def _unix_path_views(line: str) -> tuple[str, str]:
    s = HTTP_URL_RE.sub(" ", line)
    s = _unquote_bounded(s)
    s = FILE_URI_WIN_RE.sub(r"\1:", s)
    s = FILE_URI_UNIX_RE.sub("/", s)
    prev = None
    while prev != s:
        prev = s
        s = re.sub(r"/{2,}", "/", s)
        s = re.sub(r"/(?:\./)+", "/", s)
    no_dotdot = MOUNT_ALIAS_RE.sub("", s)

    collapsed = s
    prev = None
    while prev != collapsed:
        prev = collapsed
        collapsed = re.sub(
            r"/(?!\.\.(?:/|$))[^/\r\n]+/\.\.(?=/|$)", "/", collapsed
        )
        collapsed = re.sub(r"(?<![A-Za-z0-9_}])/\.\.(?=/|$)", "/", collapsed)
        collapsed = re.sub(r"/{2,}", "/", collapsed)
        collapsed = re.sub(r"/(?:\./)+", "/", collapsed)
    with_dotdot = MOUNT_ALIAS_RE.sub("", collapsed)
    return no_dotdot, with_dotdot


def _normalize_win_Candidate(w: str) -> tuple[str, str]:
    prev = None
    while prev != w:
        prev = w
        w = re.sub(r"\\{2,}", r"\\", w)
        w = re.sub(r"\\(?:\.\\)+", r"\\", w)
    no_dotdot = w

    collapsed = w
    prev = None
    while prev != collapsed:
        prev = collapsed
        collapsed = re.sub(
            r"\\(?!\.\.(?:\\|$))[^\\\r\n]+\\\.\.(?=\\|$)",
            r"\\",
            collapsed,
        )
        collapsed = re.sub(r"([A-Za-z][:$|])\\\.\.(?=\\|$)", r"\1\\", collapsed)
        collapsed = re.sub(r"\\{2,}", r"\\", collapsed)
        collapsed = re.sub(r"\\(?:\.\\)+", r"\\", collapsed)
    return no_dotdot, collapsed


def _strip_win32_component_tails(w: str) -> str:
    s = WIN32_DIR_STREAM_RE.sub("", w)
    prev = None
    while prev != s:
        prev = s
        s = re.sub(r"\\{2,}", r"\\", s)
        s = WIN32_COMP_TAIL_RE.sub(r"\1", s)
    return s


def _windows_path_views(line: str) -> list[str]:
    s = HTTP_URL_RE.sub(" ", line)
    s = _unquote_bounded(s)
    if "\\" in s or WIN_SLASH_HINT_RE.search(s):
        s_win = FILE_URI_WIN_RE.sub(r"\1:", s).replace("/", "\\")
        views = list(_normalize_win_Candidate(s_win))
        trimmed = _strip_win32_component_tails(s_win)
        if trimmed != s_win:
            views.extend(_normalize_win_Candidate(trimmed))
        return views
    return []


def _is_windows_drive_sep(text: str, slash_idx: int) -> bool:
    return (
        slash_idx >= 2
        and text[slash_idx - 1] in ":$|"
        and text[slash_idx - 2].isalpha()
        and (slash_idx == 2 or not text[slash_idx - 3].isalnum())
    )


def _has_unix_home(path_text: str) -> bool:
    for m in UNIX_USERS_ANY_DEPTH_RE.finditer(path_text):
        start = m.start()
        if _is_windows_drive_sep(path_text, start):
            continue
        rest = path_text[m.end() :]
        if not SYNTHETIC_UNIX_ALLOW_RE.match(rest):
            return True

    for m in UNIX_HOME_ROOT_RE.finditer(path_text):
        start = m.start()
        if start > 0:
            prev = path_text[start - 1]
            if prev.isalnum() or prev in "_}":
                continue
            if _is_windows_drive_sep(path_text, start):
                continue
        rest = path_text[m.end() :]
        if not SYNTHETIC_UNIX_ALLOW_RE.match(rest):
            return True
    return False


def _has_windows_profile(path_text: str) -> bool:
    for m in WIN_USERS_ANY_DEPTH_RE.finditer(path_text):
        rest = path_text[m.end() :]
        if not SYNTHETIC_WIN_ALLOW_RE.match(rest):
            return True
    return False


def _line_findings(raw_line: str) -> set[str]:
    found: set[str] = set()
    decoded = _decode_serialized_escapes(raw_line)
    for secret_view in (raw_line, decoded):
        if PRIVATE_KEY_RE.search(secret_view):
            found.add("private key block")
        if GITHUB_TOKEN_RE.search(secret_view):
            found.add("GitHub token")
        if AWS_KEY_RE.search(secret_view):
            found.add("AWS access key")
        if MARKER_RE.search(secret_view):
            found.add("remove-before-commit marker")

    for path_source in (raw_line, decoded):
        for win_view in _windows_path_views(path_source):
            if _has_windows_profile(win_view):
                found.add("Windows user profile")
        for unix_view in _unix_path_views(path_source):
            if _has_unix_home(unix_view):
                found.add("home directory")
            if ROOT_HOME_RE.search(unix_view):
                found.add("root home directory")
    return found


def _candidate_texts(data: bytes) -> tuple[list[str], bool]:
    has_nul = b"\0" in data
    views: list[str] = []
    if not has_nul:
        try:
            views.append(data.decode("utf-8", "strict"))
            return views, True
        except UnicodeDecodeError:
            pass

    views.append(data.decode("utf-8", "replace"))
    if has_nul:
        views.append(data.replace(b"\0", b"").decode("utf-8", "replace"))
        for enc in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            usable = len(data) - (len(data) % (4 if "32" in enc else 2))
            if usable > 0:
                views.append(data[:usable].decode(enc, "ignore"))
    return views, False


def _scan_blob(label: str, data: bytes) -> list[str]:
    findings: list[str] = []
    views, strict_utf8 = _candidate_texts(data)
    reported_labels: set[tuple[int, str]] = set()
    for text in views:
        # Split only on LF (after normalizing CRLF) so embedded CR, VT, FF,
        # NEL, or U+2028/U+2029 cannot split a path component across lines.
        for number, line in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
            for finding_label in sorted(_line_findings(line)):
                if (number, finding_label) not in reported_labels:
                    reported_labels.add((number, finding_label))
                    findings.append(f"{label}:{number}: {finding_label}")
    if not strict_utf8:
        findings.append(f"{label}:1: binary, NUL-containing, or non-UTF-8 blob is forbidden")
    return findings


def main() -> None:
    args = sys.argv[1:]
    if args and args[0] == "--text-file":
        if len(args) != 2 or not args[1]:
            print("error: usage: content-check.py --text-file PATH", file=sys.stderr)
            sys.exit(1)
        target = Path(args[1])
        if target.is_symlink() or not target.is_file():
            print(f"error: --text-file '{target}' must be a regular file", file=sys.stderr)
            sys.exit(1)
        try:
            raw = target.read_bytes()
        except OSError as exc:
            print(f"error: failed to read {target}: {exc}", file=sys.stderr)
            sys.exit(1)
        findings = _scan_blob(target.name, raw)
        for finding in findings:
            print(f"error: {finding}", file=sys.stderr)
        if findings:
            sys.exit(
                f"content-check: {len(findings)} finding(s) in external text; this content is public once pushed"
            )
        print("[ok] content-check: external text passed hygiene checks")
        return

    root = Path(args[0] if args else Path(__file__).resolve().parent.parent)
    ref = args[1] if len(args) > 1 else "HEAD"
    try:
        blobs = list(committed(root, ref))
    except Exception as exc:
        print(f"error: failed to read committed tree at {ref}: {exc}", file=sys.stderr)
        sys.exit(1)

    findings = []
    for rel, _mode, data in blobs:
        findings.extend(_scan_blob(rel, data))

    for finding in findings:
        print(f"error: {finding}", file=sys.stderr)
    if findings:
        sys.exit(
            f"content-check: {len(findings)} finding(s); this file is public once pushed"
        )
    print(
        "[ok] content-check: no local paths, keys, tokens or commit markers in tracked files"
    )


if __name__ == "__main__":
    main()
