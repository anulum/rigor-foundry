# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Repository validation primitives
"""Shared, fail-closed primitives for repository validation tools."""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.path_presence import entry_exists
from tools.command_limit import COMMAND_SECONDS

ROOT = Path(__file__).resolve().parents[1]
_TEXTS: ContextVar[dict[Path, str | None] | None] = ContextVar("texts", default=None)


class RepositoryError(RuntimeError):
    """Report an inability to establish repository state."""


def redacted_guard_exit_code(
    label: str,
    validator: Callable[[], Collection[object]],
) -> int:
    """Run a validator and render fixed status without disclosing details.

    Parameters
    ----------
    label:
        Fixed human-readable guard name supplied by the caller.
    validator:
        In-process validator whose findings and exceptions remain private.

    Returns
    -------
    int
        Zero when no findings exist; otherwise one.
    """
    try:
        failed = bool(validator())
    except Exception:
        failed = True
    if failed:
        print(f"{label} failed; finding details are redacted from process output.")
        return 1
    print(f"{label} passed")
    return 0


def run(*argv: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    """Run one bounded repository command without a shell.

    Parameters
    ----------
    *argv:
        Command and arguments to execute.
    cwd:
        Working directory for the child process.

    Returns
    -------
    subprocess.CompletedProcess[str]
        Captured process result. Callers decide which exit codes are valid.
    """
    if argv and argv[0] == "git":
        completed = GitRunner().run(cwd, *argv[1:], check=False)
        return subprocess.CompletedProcess(
            args=completed.args,
            returncode=completed.returncode,
            stdout=completed.stdout.decode("utf-8"),
            stderr=completed.stderr.decode("utf-8"),
        )
    return subprocess.run(  # nosec B603
        argv,
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        timeout=COMMAND_SECONDS,
    )


def visible_files(root: Path = ROOT) -> tuple[Path, ...]:
    """Return Git-visible files, including untracked files on an unborn branch.

    Parameters
    ----------
    root:
        Git worktree to inspect.

    Returns
    -------
    tuple[pathlib.Path, ...]
        Sorted repository-relative paths not excluded by Git.

    Raises
    ------
    RepositoryError
        If Git cannot establish the visible worktree inventory.
    """
    result = run(
        "git",
        "ls-files",
        "--cached",
        "--others",
        "--exclude-standard",
        "-z",
        cwd=root,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or "Git inventory failed"
        raise RepositoryError(detail)
    paths = (
        Path(value) for value in result.stdout.split("\0") if value and entry_exists(root / value)
    )
    return tuple(sorted(paths, key=lambda path: path.as_posix()))


@contextmanager
def files_read_once() -> Iterator[None]:
    """Let ``read_text`` read each file once until the block ends.

    Several guards judge the same files. Inside the block they all get the text of the first
    reading, so a slow disk is asked once and every guard judges the same state.

    Yields
    ------
    None
        The block that shares the texts. They are forgotten when it ends.
    """
    before = _TEXTS.set({})
    try:
        yield
    finally:
        _TEXTS.reset(before)


def read_text(path: Path, root: Path = ROOT) -> str | None:
    """Read a visible text file, returning ``None`` for binary content.

    Inside ``files_read_once`` a file that was read before is not read again.

    Parameters
    ----------
    path:
        Repository-relative path.
    root:
        Repository root containing ``path``.

    Returns
    -------
    str | None
        UTF-8 text, or ``None`` when the file is binary or not UTF-8.
    """
    place = root / path
    texts = _TEXTS.get()
    if texts is None:
        return _text_of(place)
    if place not in texts:
        texts[place] = _text_of(place)
    return texts[place]


def _text_of(place: Path) -> str | None:
    """Return the UTF-8 text at ``place``, or ``None`` for binary content."""
    data = place.read_bytes()
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None
