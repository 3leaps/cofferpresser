# SPDX-License-Identifier: MIT OR Apache-2.0
"""Read every committed blob in a tree through git, never the working tree.

Shared by content-check.py and export-committed-tree.py (surface-scan.sh).
Unlike `git archive`, this does not honour export-ignore or any other attribute:
what is committed is what gets checked. A symlink is a blob whose content is its
target path.

All caller `GIT_*` environment variables (such as `GIT_DIR`, `GIT_WORK_TREE`,
`GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, and
`GIT_REPLACE_REF_BASE`) are stripped and `--no-replace-objects` is enforced so a
caller environment or replacement ref cannot redirect or mask committed blobs.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def _sanitized_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["LC_ALL"] = "C"
    return env


def committed(root, ref):
    """Yield (path, mode, bytes) for every blob in the tree at REF."""
    root_path = Path(root).resolve()
    if not root_path.is_dir():
        raise RuntimeError(f"repository root does not exist: {root_path}")
    env = _sanitized_git_env()

    # Verify root_path is an actual git repository and ref resolves to a commit/tree.
    subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root_path), "rev-parse", "--verify", "--quiet", f"{ref}^{{tree}}"],
        env=env,
        capture_output=True,
        check=True,
    )

    listing = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root_path), "ls-tree", "-r", "-z", "--full-tree", ref],
        env=env,
        capture_output=True,
        check=True,
    ).stdout
    entries = []
    for record in listing.split(b"\0"):
        if not record:
            continue
        meta, _, name = record.partition(b"\t")
        mode, kind, oid = meta.split(b" ")
        if kind == b"blob":
            entries.append(
                (name.decode("utf-8", "surrogateescape"), mode.decode(), oid.decode())
            )
    if not entries:
        return
    batch = subprocess.run(
        ["git", "--no-replace-objects", "-C", str(root_path), "cat-file", "--batch"],
        input=b"".join(oid.encode() + b"\n" for _, _, oid in entries),
        env=env,
        capture_output=True,
        check=True,
    ).stdout
    offset = 0
    for name, mode, oid in entries:
        header_end = batch.index(b"\n", offset)
        header = batch[offset:header_end].split(b" ")
        if len(header) != 3 or header[0].decode() != oid or header[1] != b"blob":
            raise ValueError(f"unexpected git cat-file output for {name}")
        size = int(header[2])
        start = header_end + 1
        yield name, mode, batch[start : start + size]
        offset = start + size + 1
