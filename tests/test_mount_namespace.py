# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for the mount-namespace child and its bind mounts
"""A bind mount made at a hold is seen by the held child and by no one outside."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from mount_namespace import bind_over, in_mount_namespace
from syscall_stop import StopRule, run_inspected


def test_a_bind_mount_at_a_hold_changes_only_the_childs_view(tmp_path: Path) -> None:
    """The child reads the mounted content; the test still reads the original."""
    shown = tmp_path / "shown"
    shown.mkdir()
    (shown / "value").write_text("original", encoding="utf-8")
    other = tmp_path / "other"
    other.mkdir()
    (other / "value").write_text("mounted", encoding="utf-8")

    def mount_other(pid: int) -> int:
        bind_over(pid, other, shown)
        return os.stat(other).st_ino

    completed, inode = run_inspected(
        in_mount_namespace(
            [
                sys.executable,
                "-c",
                "import os, sys; os.fsync(os.open(sys.argv[1], os.O_RDONLY)); "
                "print(open(os.path.join(sys.argv[1], 'value')).read(), "
                "os.stat(sys.argv[1]).st_ino)",
                str(shown),
            ]
        ),
        StopRule("fsync", shown),
        mount_other,
    )
    assert completed.returncode == 0, completed.stderr
    content, seen_inode = completed.stdout.split()
    assert content == "mounted" and int(seen_inode) == inode
    assert (shown / "value").read_text(encoding="utf-8") == "original"
