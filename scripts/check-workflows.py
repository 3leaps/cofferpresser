#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Verify .github/workflows/*.yml against config/release/workflows.sha256 and security invariants.

Standard library only (no PyYAML required). Uses a strict, fail-closed indentation-tree YAML
subset parser on printable-ASCII LF-only workflow files. Rejects non-ASCII characters (including
YAML Unicode line breaks U+0085/U+2028/U+2029 and BOMs), control characters, quoted mapping keys,
flow mappings `{...}`, multi-document markers, anchors/aliases/tags, tabs, and unquoted multi-line
plain scalars before checking or recording digests.

Enforces:
1. Exact 1:1 file coverage and SHA-256 parity between .github/workflows/*.yml(.yaml) and
   config/release/workflows.sha256 (plus rejection of .github/actions/).
2. Top-level read-only permissions (`permissions: { contents: read }`) and zero `permissions`
   keys on jobs or steps.
3. Every step `uses` value is a canonical lowercase two-segment remote action pinned to a full
   40-hex commit SHA (`owner/repo@<40hex>`, rejecting `./local`, uppercase aliases, and subpaths).
4. Every `actions/checkout@` step has a `with` mapping setting `persist-credentials` to `false`
   (values inside block scalars such as `path: |` cannot spoof `with` keys).
5. Zero `${{ ... }}` GitHub expression interpolations inside any `run` command or block scalar
   (including `|`, `|-`, `|2`, `>`, quoted strings, etc.).
6. Zero `secrets` context references (parsed string-aware across `${{ ... }}` expressions and
   matched case-insensitively: `secrets.X`, `SECRETS['X']`, `format('}}', toJSON(Secrets))`, etc.).
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path
from typing import Any

# Canonical lowercase two-segment remote action: owner/repo@40hex (no local ./, no subpaths, no ..).
PINNED_USES_RE = re.compile(
    r"^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?)/([a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)@([0-9a-f]{40})$"
)
BARE_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+):(?:\s+(.*)|\s*)$")
BLOCK_HEADER_RE = re.compile(r"^[|>](?:[+-]?[1-9]?|[1-9][+-]?)$")
PRINTABLE_ASCII_LF_RE = re.compile(r"\A[\n\x20-\x7e]*\Z")
SECRETS_IDENT_RE = re.compile(r"\bsecrets\b", re.IGNORECASE)
SECRETS_DIRECT_RE = re.compile(r"\bsecrets\s*[.\[]", re.IGNORECASE)


class WorkflowParseError(Exception):
    pass


def _strip_comment_strict(raw_line: str, lineno: int, rel_path: str) -> str:
    in_sq = False
    in_dq = False
    idx = 0
    n = len(raw_line)
    while idx < n:
        ch = raw_line[idx]
        if ch == "'" and not in_dq:
            if in_sq and idx + 1 < n and raw_line[idx + 1] == "'":
                idx += 2
                continue
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "\\" and in_dq:
            idx += 2
            continue
        elif ch == "#" and not in_sq and not in_dq:
            if idx == 0 or raw_line[idx - 1] == " ":
                return raw_line[:idx].rstrip(" ")
        idx += 1
    if in_sq or in_dq:
        raise WorkflowParseError(f"{rel_path}:{lineno}: unterminated quoted scalar (multi-line quotes forbidden)")
    return raw_line.rstrip(" ")


def _check_no_flow_mappings_or_anchors(val_str: str, lineno: int, rel_path: str) -> None:
    """Reject YAML flow mappings `{...}`, anchors `&`, aliases `*`, and tags `!` outside quotes and `${{ ... }}`."""
    in_sq = False
    in_dq = False
    in_expr = 0
    in_expr_sq = False
    idx = 0
    n = len(val_str)
    while idx < n:
        ch = val_str[idx]
        if in_expr > 0:
            if in_expr_sq:
                if ch == "'":
                    if idx + 1 < n and val_str[idx + 1] == "'":
                        idx += 2
                        continue
                    in_expr_sq = False
                idx += 1
                continue
            if ch == "'":
                in_expr_sq = True
                idx += 1
                continue
            if val_str.startswith("}}", idx):
                in_expr -= 1
                idx += 2
                continue
            idx += 1
            continue

        if ch == "'" and not in_dq:
            if in_sq and idx + 1 < n and val_str[idx + 1] == "'":
                idx += 2
                continue
            in_sq = not in_sq
            idx += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            idx += 1
            continue
        if ch == "\\" and in_dq:
            idx += 2
            continue
        if not in_sq and not in_dq:
            if val_str.startswith("${{", idx):
                in_expr += 1
                idx += 3
                continue
            if ch in ("{", "}"):
                raise WorkflowParseError(f"{rel_path}:{lineno}: YAML flow mapping '{{...}}' is forbidden")
            if idx == 0 and ch in ("&", "*", "!"):
                raise WorkflowParseError(f"{rel_path}:{lineno}: YAML anchor/alias/tag '{ch}' is forbidden")
        idx += 1
    if in_expr != 0 or in_expr_sq:
        raise WorkflowParseError(f"{rel_path}:{lineno}: unbalanced '${{{{ ... }}}}' expression")


def _parse_scalar(val_str: str, lineno: int, rel_path: str) -> str | list[str]:
    val_str = val_str.strip(" ")
    _check_no_flow_mappings_or_anchors(val_str, lineno, rel_path)
    if val_str.startswith("["):
        if not val_str.endswith("]"):
            raise WorkflowParseError(f"{rel_path}:{lineno}: malformed flow sequence")
        inner = val_str[1:-1].strip(" ")
        if not inner:
            return []
        items: list[str] = []
        cur: list[str] = []
        in_sq = False
        in_dq = False
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "'" and not in_dq:
                in_sq = not in_sq
                cur.append(ch)
            elif ch == '"' and not in_sq:
                in_dq = not in_dq
                cur.append(ch)
            elif ch == "\\" and in_dq and i + 1 < len(inner):
                cur.append(ch)
                cur.append(inner[i + 1])
                i += 2
                continue
            elif ch == "," and not in_sq and not in_dq:
                item = "".join(cur).strip(" ")
                parsed = _parse_scalar(item, lineno, rel_path)
                if not isinstance(parsed, str) or (":" in item and not (item.startswith('"') or item.startswith("'"))):
                    raise WorkflowParseError(f"{rel_path}:{lineno}: nested or mapping flow item is forbidden")
                items.append(parsed)
                cur = []
            elif ch in ("[", "]") and not in_sq and not in_dq:
                raise WorkflowParseError(f"{rel_path}:{lineno}: nested flow sequence is forbidden")
            else:
                cur.append(ch)
            i += 1
        item = "".join(cur).strip(" ")
        parsed = _parse_scalar(item, lineno, rel_path)
        if not isinstance(parsed, str) or (":" in item and not (item.startswith('"') or item.startswith("'"))):
            raise WorkflowParseError(f"{rel_path}:{lineno}: nested or mapping flow item is forbidden")
        items.append(parsed)
        return items

    if val_str.startswith("'"):
        if len(val_str) < 2 or not val_str.endswith("'"):
            raise WorkflowParseError(f"{rel_path}:{lineno}: malformed single-quoted scalar")
        return val_str[1:-1].replace("''", "'")

    if val_str.startswith('"'):
        if len(val_str) < 2 or not val_str.endswith('"'):
            raise WorkflowParseError(f"{rel_path}:{lineno}: malformed double-quoted scalar")
        body = val_str[1:-1]
        out: list[str] = []
        i = 0
        while i < len(body):
            if body[i] == "\\" and i + 1 < len(body):
                nxt = body[i + 1]
                escapes = {"n": "\n", "\\": "\\", '"': '"', "/": "/"}
                if nxt in escapes:
                    out.append(escapes[nxt])
                    i += 2
                    continue
                if nxt == "u" and i + 5 < len(body):
                    ch_decoded = chr(int(body[i + 2 : i + 6], 16))
                    if not (ch_decoded == "\n" or 0x20 <= ord(ch_decoded) <= 0x7E):
                        raise WorkflowParseError(
                            f"{rel_path}:{lineno}: non-printable or non-ASCII escape in double-quoted scalar is forbidden"
                        )
                    out.append(ch_decoded)
                    i += 6
                    continue
                if nxt == "x" and i + 3 < len(body):
                    ch_decoded = chr(int(body[i + 2 : i + 4], 16))
                    if not (ch_decoded == "\n" or 0x20 <= ord(ch_decoded) <= 0x7E):
                        raise WorkflowParseError(
                            f"{rel_path}:{lineno}: non-printable or non-ASCII escape in double-quoted scalar is forbidden"
                        )
                    out.append(ch_decoded)
                    i += 4
                    continue
                raise WorkflowParseError(f"{rel_path}:{lineno}: unsupported escape '\\{nxt}' in double-quoted scalar")
            out.append(body[i])
            i += 1
        return "".join(out)

    return val_str


def parse_workflow_yaml(rel_path: str, text: str) -> dict[str, Any]:
    if not PRINTABLE_ASCII_LF_RE.match(text):
        raise WorkflowParseError(
            f"{rel_path}:1: workflow must contain printable ASCII and LF ('\\n') line breaks only"
        )
    raw_lines = text.split("\n")
    tokens: list[tuple[int, int, str]] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        lineno = i + 1
        raw = raw_lines[i]
        if raw.startswith("---") or raw.startswith("..."):
            raise WorkflowParseError(f"{rel_path}:{lineno}: multi-document YAML marker is forbidden")
        clean = _strip_comment_strict(raw, lineno, rel_path)
        if not clean.strip(" "):
            i += 1
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        stripped = clean[indent:]

        prefix_indent = indent
        check_part = stripped
        is_seq_map = False
        if stripped.startswith("- "):
            is_seq_map = True
            prefix_indent = indent + 2
            check_part = stripped[2:]
            if check_part.startswith(" "):
                raise WorkflowParseError(f"{rel_path}:{lineno}: irregular spaces after '-'")

        m_key = BARE_KEY_RE.match(check_part)
        if m_key and m_key.group(2) is not None and BLOCK_HEADER_RE.match(m_key.group(2).strip(" ")):
            parent_indent = prefix_indent if is_seq_map else indent
            block_lines: list[str] = []
            i += 1
            min_block_indent: int | None = None
            while i < n:
                b_raw = raw_lines[i]
                if not b_raw.strip(" "):
                    block_lines.append("")
                    i += 1
                    continue
                b_indent = len(b_raw) - len(b_raw.lstrip(" "))
                if b_indent <= parent_indent:
                    break
                if min_block_indent is None or b_indent < min_block_indent:
                    min_block_indent = b_indent
                block_lines.append(b_raw)
                i += 1
            cut = min_block_indent if min_block_indent is not None else parent_indent + 2
            joined = "\n".join(line[cut:] if len(line) >= cut else "" for line in block_lines)
            if is_seq_map:
                tokens.append((lineno, indent, "-"))
                tokens.append((lineno, prefix_indent, f"{m_key.group(1)}:"))
                tokens.append((lineno, prefix_indent + 2, "\x01BLOCK:" + joined))
            else:
                tokens.append((lineno, indent, f"{m_key.group(1)}:"))
                tokens.append((lineno, indent + 2, "\x01BLOCK:" + joined))
            continue

        if is_seq_map and m_key:
            tokens.append((lineno, indent, "-"))
            tokens.append((lineno, prefix_indent, check_part))
            i += 1
            continue

        tokens.append((lineno, indent, stripped))
        i += 1

    if not tokens:
        raise WorkflowParseError(f"{rel_path}:1: empty workflow file")

    pos = 0

    def parse_node(expected_indent: int) -> Any:
        nonlocal pos
        lineno, indent, content = tokens[pos]
        if indent != expected_indent:
            raise WorkflowParseError(
                f"{rel_path}:{lineno}: unexpected indentation {indent} (expected {expected_indent})"
            )
        if content.startswith("\x01BLOCK:"):
            pos += 1
            return content[len("\x01BLOCK:") :]

        if content == "-" or content.startswith("- "):
            items: list[Any] = []
            while pos < len(tokens):
                lno, ind, cnt = tokens[pos]
                if ind < expected_indent:
                    break
                if ind > expected_indent:
                    raise WorkflowParseError(f"{rel_path}:{lno}: unexpected indentation {ind} in sequence")
                if cnt == "-":
                    pos += 1
                    if pos >= len(tokens) or tokens[pos][1] <= expected_indent:
                        raise WorkflowParseError(f"{rel_path}:{lno}: empty sequence item is forbidden")
                    items.append(parse_node(tokens[pos][1]))
                elif cnt.startswith("- "):
                    scalar_part = cnt[2:].strip(" ")
                    if not scalar_part or BLOCK_HEADER_RE.match(scalar_part):
                        raise WorkflowParseError(f"{rel_path}:{lno}: unsupported sequence scalar '{cnt}'")
                    if BARE_KEY_RE.match(scalar_part):
                        raise WorkflowParseError(f"{rel_path}:{lno}: unexpected unsplit sequence mapping")
                    items.append(_parse_scalar(scalar_part, lno, rel_path))
                    pos += 1
                else:
                    break
            return items

        mapping: dict[str, Any] = {}
        while pos < len(tokens):
            lno, ind, cnt = tokens[pos]
            if ind < expected_indent:
                break
            if ind > expected_indent:
                raise WorkflowParseError(f"{rel_path}:{lno}: unexpected indentation {ind} in mapping")
            if cnt == "-" or cnt.startswith("- "):
                raise WorkflowParseError(f"{rel_path}:{lno}: sequence item at mapping indentation {ind}")
            m = BARE_KEY_RE.match(cnt)
            if not m:
                raise WorkflowParseError(
                    f"{rel_path}:{lno}: invalid or quoted mapping key / multi-line scalar '{cnt}'"
                )
            key, rest = m.group(1), m.group(2)
            if key == "<<":
                raise WorkflowParseError(f"{rel_path}:{lno}: YAML merge key '<<' is forbidden")
            if key in mapping:
                raise WorkflowParseError(f"{rel_path}:{lno}: duplicate YAML key '{key}'")
            pos += 1
            if rest is None or rest.strip(" ") == "":
                if pos < len(tokens) and tokens[pos][1] > expected_indent:
                    mapping[key] = parse_node(tokens[pos][1])
                else:
                    mapping[key] = {}
            else:
                val = _parse_scalar(rest, lno, rel_path)
                if pos < len(tokens) and tokens[pos][1] > expected_indent:
                    raise WorkflowParseError(
                        f"{rel_path}:{tokens[pos][0]}: unexpected nested block under scalar key '{key}'"
                    )
                mapping[key] = val
        return mapping

    root_obj = parse_node(0)
    if pos != len(tokens) or not isinstance(root_obj, dict):
        raise WorkflowParseError(f"{rel_path}:1: root YAML document must be a single mapping")
    return root_obj


def _extract_gha_expressions_without_strings(s: str, rel_path: str, errors: list[str]) -> list[str]:
    """Extract `${{ ... }}` expression bodies with single-quoted GHA string literals removed."""
    bodies: list[str] = []
    idx = 0
    n = len(s)
    while idx < n:
        start = s.find("${{", idx)
        if start < 0:
            break
        j = start + 3
        in_sq = False
        buf: list[str] = []
        closed = False
        while j < n:
            ch = s[j]
            if in_sq:
                if ch == "'":
                    if j + 1 < n and s[j + 1] == "'":
                        j += 2
                        continue
                    in_sq = False
                j += 1
                continue
            if ch == "'":
                in_sq = True
                buf.append(" ")
                j += 1
                continue
            if s.startswith("}}", j):
                closed = True
                j += 2
                break
            buf.append(ch)
            j += 1
        if not closed:
            errors.append(f"{rel_path}: unbalanced '${{{{ ... }}}}' expression")
            return bodies
        bodies.append("".join(buf))
        idx = j
    return bodies


def _scan_strings_for_secrets(node: Any, rel_path: str, errors: list[str]) -> None:
    if isinstance(node, str):
        for expr_code in _extract_gha_expressions_without_strings(node, rel_path, errors):
            if SECRETS_IDENT_RE.search(expr_code):
                errors.append(f"{rel_path}: workflow expression must not reference secrets context")
                return
        if SECRETS_DIRECT_RE.search(node):
            errors.append(f"{rel_path}: workflow must not reference secrets")
    elif isinstance(node, list):
        for item in node:
            _scan_strings_for_secrets(item, rel_path, errors)
    elif isinstance(node, dict):
        for k, v in node.items():
            _scan_strings_for_secrets(k, rel_path, errors)
            _scan_strings_for_secrets(v, rel_path, errors)


def audit_workflow_text(rel_path: str, text: str) -> list[str]:
    try:
        doc = parse_workflow_yaml(rel_path, text)
    except WorkflowParseError as exc:
        return [str(exc)]

    errors: list[str] = []
    _scan_strings_for_secrets(doc, rel_path, errors)

    perms = doc.get("permissions")
    if perms != {"contents": "read"}:
        errors.append(f"{rel_path}: top-level permissions must be strictly {{'contents': 'read'}} (got {perms!r})")

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        errors.append(f"{rel_path}: workflow must define a non-empty 'jobs' mapping")
        return errors

    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            errors.append(f"{rel_path}: job '{job_id}' must be a mapping")
            continue
        if "permissions" in job:
            errors.append(f"{rel_path}: job '{job_id}' must not override permissions")
        if "uses" in job:
            errors.append(f"{rel_path}: reusable workflow call on job '{job_id}' is forbidden")
        steps = job.get("steps")
        if not isinstance(steps, list) or not steps:
            errors.append(f"{rel_path}: job '{job_id}' must define a non-empty 'steps' list")
            continue
        for idx, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                errors.append(f"{rel_path}: job '{job_id}' step {idx} must be a mapping")
                continue
            if "permissions" in step:
                errors.append(f"{rel_path}: job '{job_id}' step {idx} must not declare permissions")
            has_uses = "uses" in step
            has_run = "run" in step
            if has_uses == has_run:
                errors.append(f"{rel_path}: job '{job_id}' step {idx} must have exactly one of 'uses' or 'run'")
                continue
            if has_uses:
                target = step["uses"]
                m_uses = PINNED_USES_RE.match(target) if isinstance(target, str) else None
                if not m_uses or ".." in m_uses.group(2):
                    errors.append(
                        f"{rel_path}: job '{job_id}' step {idx} invalid or unpinned uses {target!r} "
                        "(must be canonical lowercase owner/repo@<40hex> with no local path or subpath)"
                    )
                else:
                    slug = f"{m_uses.group(1)}/{m_uses.group(2)}".lower()
                    if slug == "actions/checkout":
                        with_map = step.get("with")
                        if not isinstance(with_map, dict) or with_map.get("persist-credentials") != "false":
                            errors.append(
                                f"{rel_path}: job '{job_id}' step {idx} actions/checkout must set with.persist-credentials: false"
                            )
            if has_run:
                cmd = step["run"]
                if not isinstance(cmd, str):
                    errors.append(f"{rel_path}: job '{job_id}' step {idx} 'run' must be a string")
                elif "${{" in cmd:
                    errors.append(
                        f"{rel_path}: job '{job_id}' step {idx} '${{{{ ... }}}}' expression inside run is forbidden; pass via env:"
                    )

    return errors


def _discover_workflows(root: Path) -> list[Path]:
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    return sorted(p for p in wf_dir.iterdir() if p.is_file() or p.is_symlink())


def record(root: Path) -> int:
    files = _discover_workflows(root)
    if not files:
        print("error: no workflows found in .github/workflows", file=sys.stderr)
        return 1
    out_lines = []
    for p in files:
        if p.is_symlink() or p.suffix not in (".yml", ".yaml"):
            print(f"error: invalid workflow entry {p}", file=sys.stderr)
            return 1
        rel = p.relative_to(root).as_posix()
        raw = p.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            print(f"error: {rel}: workflow is not valid UTF-8", file=sys.stderr)
            return 1
        errs = audit_workflow_text(rel, text)
        if errs:
            for e in errs:
                print(f"error: {e}", file=sys.stderr)
            return 1
        digest = hashlib.sha256(raw).hexdigest()
        out_lines.append(f"{digest}  {rel}\n")
    pin_file = root / "config" / "release" / "workflows.sha256"
    pin_file.parent.mkdir(parents=True, exist_ok=True)
    pin_file.write_text("".join(out_lines), encoding="utf-8")
    print(f"[ok] recorded {len(out_lines)} workflow digest(s) in config/release/workflows.sha256")
    return 0


def check(root: Path) -> int:
    errors: list[str] = []
    actions_dir = root / ".github" / "actions"
    if actions_dir.exists():
        errors.append(".github/actions directory is forbidden unless explicitly reviewed and pinned")

    pin_file = root / "config" / "release" / "workflows.sha256"
    if pin_file.is_symlink() or not pin_file.is_file():
        print("error: missing config/release/workflows.sha256", file=sys.stderr)
        return 1

    pin_raw = pin_file.read_bytes()
    if b"\r" in pin_raw:
        errors.append("config/release/workflows.sha256: must use LF line endings only")
    try:
        pin_text = pin_raw.decode("utf-8")
    except UnicodeDecodeError:
        print("error: config/release/workflows.sha256 is not valid UTF-8", file=sys.stderr)
        return 1

    pinned: dict[str, str] = {}
    for lineno, line in enumerate(pin_text.split("\n"), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.fullmatch(r"([0-9a-f]{64})  (\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml)", line)
        if not m:
            errors.append(f"config/release/workflows.sha256:{lineno}: malformed pin line")
            continue
        digest, rel = m.group(1), m.group(2)
        if rel in pinned:
            errors.append(f"config/release/workflows.sha256:{lineno}: duplicate entry for {rel}")
        pinned[rel] = digest

    files = _discover_workflows(root)
    actual_rels: set[str] = set()
    for p in files:
        rel = p.relative_to(root).as_posix()
        actual_rels.add(rel)
        if p.is_symlink() or not p.is_file():
            errors.append(f"{rel}: workflow must be a regular file, not a symlink")
            continue
        if p.suffix not in (".yml", ".yaml"):
            errors.append(f"{rel}: unexpected file in .github/workflows")
            continue
        raw = p.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{rel}: workflow is not valid UTF-8")
            continue
        got = hashlib.sha256(raw).hexdigest()
        want = pinned.get(rel)
        if want is None:
            errors.append(f"{rel}: unpinned workflow (missing from config/release/workflows.sha256)")
        elif got != want:
            errors.append(f"{rel}: sha256 {got} != pinned {want}")
        errors.extend(audit_workflow_text(rel, text))

    for rel in sorted(set(pinned) - actual_rels):
        errors.append(f"{rel}: pinned workflow is missing from .github/workflows")

    if errors:
        for e in errors:
            print(f"check-workflows: {e}", file=sys.stderr)
        return 1
    print(f"[ok] check-workflows: {len(actual_rels)} workflow(s) match sha256 pins and read-only invariants")
    return 0


def main(argv: list[str]) -> int:
    mode = argv[1] if len(argv) > 1 else "check"
    root = Path(argv[2]).resolve() if len(argv) > 2 else Path(__file__).resolve().parent.parent
    if mode == "check":
        return check(root)
    if mode == "record":
        return record(root)
    print("usage: check-workflows.py [check|record] [repo_root]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
