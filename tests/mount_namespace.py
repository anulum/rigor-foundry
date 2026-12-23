# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — run a real child in its own mount namespace and bind over its paths
"""Run a real child in an unprivileged mount namespace, and bind mount over its paths.

A guard that compares a path's identity before and after a read is the only check
that can see a bind mount over that path: the mount changes the device and inode the
path resolves to, while the parent directory's entries and times stay as they were.
An unprivileged user owns a user namespace it creates, and with it a mount namespace
it may change. ``in_mount_namespace`` starts the child in such a namespace through
Bubblewrap, with the whole filesystem bound at the same paths; ``bind_over`` enters
that namespace from the test with ``nsenter`` and mounts a real directory or file over
a real path the child is about to check again.

CI's Linux test job installs Bubblewrap and requires strace; where either tool or
``nsenter`` is missing and strace is not required, these tests are skipped.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from syscall_stop import REQUIRE_ENVIRONMENT


def _tool(name: str) -> str:
    """Return a required tool's path, or skip where it is missing and not required.

    Parameters
    ----------
    name : str
        The executable's name.

    Returns
    -------
    str
        The executable's path.

    Raises
    ------
    RuntimeError
        The tool is missing where ``RIGOR_REQUIRE_STRACE=1`` requires the syscall tests.
    """
    found = shutil.which(name)
    if found is not None:
        return found
    if os.environ.get(REQUIRE_ENVIRONMENT) == "1":
        raise RuntimeError(f"{name} is required here but is not installed")
    pytest.skip(f"{name} is not installed; CI's Linux lanes require it")


def in_mount_namespace(command: Sequence[str]) -> list[str]:
    """Return ``command`` run as uid 0 of a new user namespace with its own mounts.

    Parameters
    ----------
    command : Sequence[str]
        The real child command.

    Returns
    -------
    list[str]
        The Bubblewrap command that runs it with the whole filesystem at the same paths.
    """
    return [
        _tool("bwrap"),
        "--unshare-user",
        "--uid",
        "0",
        "--gid",
        "0",
        "--cap-add",
        "CAP_SYS_ADMIN",
        "--dev-bind",
        "/",
        "/",
        "--",
        *command,
    ]


def bind_over(pid: int, source: Path, target: Path) -> None:
    """Bind mount ``source`` over ``target`` inside the namespace process ``pid`` is in.

    Parameters
    ----------
    pid : int
        A process in a namespace created by ``in_mount_namespace``.
    source : Path
        The real file or directory to show at ``target``.
    target : Path
        The real path the mount covers, of the same kind as ``source``.
    """
    subprocess.run(
        [
            _tool("nsenter"),
            "-t",
            str(pid),
            "-U",
            "-m",
            "--preserve-credentials",
            "mount",
            "--bind",
            str(source),
            str(target),
        ],
        check=True,
        capture_output=True,
        timeout=HANG_GUARD_SECONDS,
    )
