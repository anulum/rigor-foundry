# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — programs that the configuration of a repository names
"""Keep Git from starting a program that an audited repository names in its configuration.

Two ways cannot be closed by a fixed list of settings before the command. Both are closed in
its environment, which Git hands on to the commands that it runs inside a submodule:

- **Content filters.** Git starts the programs under ``filter.<name>`` when it compares or
  writes the files of a worktree, for example in ``git status``. The names are free. The
  filters that the configuration names are therefore read first, which starts no program, and
  each of their settings is made empty: no command, and not required. ``-c`` would not do,
  because the name of a filter may hold an equals sign.
- **Missing objects.** When an object is missing, a repository that calls itself a partial
  clone makes Git fetch it, with the program that the configuration names for the connection.
  No command here may open a connection. Only an explicit ``fetch`` may read a file. Git from
  2.45 on does not even try to fetch a missing object.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from types import MappingProxyType
from typing import Final, Protocol


class GitAnswer(Protocol):
    """What a finished Git command leaves behind."""

    returncode: int
    stdout: bytes


GitQuery = Callable[..., GitAnswer]
"""Run one Git command in a folder and return its answer, whatever its exit status."""

_READS_NO_FILE: Final = frozenset(
    {
        "--version",
        "cat-file",
        "check-attr",
        "check-ignore",
        "config",
        "diff-tree",
        "for-each-ref",
        "init",
        "log",
        "ls-tree",
        "merge-base",
        "rev-list",
        "rev-parse",
        "show",
        "show-ref",
        "symbolic-ref",
    }
)
"""Commands that neither compare nor write a file of the worktree."""
_COMPARES: Final = re.compile(r"--m|-[^-]*m")
"""The option with which ``ls-files`` compares files, shortened or joined with others too."""
_OPTIONS_WITH_A_VALUE: Final = frozenset(
    {"-C", "-c", "--attr-source", "--config-env", "--git-dir", "--namespace", "--work-tree"}
)
NO_CONNECTION: Final = MappingProxyType({"GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1"})
"""The environment in which no command fetches anything."""
_MOST_SETTINGS: Final = 1000
"""More settings than any real repository has; the environment of a process is bounded."""


def isolated(cwd: Path, arguments: tuple[str, ...], query: GitQuery) -> dict[str, str]:
    """Return what one command adds to ``NO_CONNECTION`` to start no program of a repository.

    Parameters
    ----------
    cwd : Path
        The folder in which the command will run.
    arguments : tuple[str, ...]
        Its arguments, with the options of Git itself before the command.
    query : GitQuery
        Runs a reading Git command without a connection.

    Returns
    -------
    dict[str, str]
        An empty value for each setting of a filter when the command reads files of the
        worktree, which Git ranks above every configuration file, and the protocol of an
        explicit ``fetch``.

    Raises
    ------
    RuntimeError
        If the filters cannot be read, or if there are too many of them.
    """
    options, command, rest = _split(arguments)
    environment = {"GIT_ALLOW_PROTOCOL": "file"} if command == "fetch" else {}
    if not _reads_files(command, rest):
        return environment
    settings: set[str] = set()
    for place, place_options in _worktrees(cwd, options, query):
        listed = query(
            *(place, *place_options),
            *("config", "--null", "--name-only", "--get-regexp", r"^filter\."),
        )
        if listed.returncode not in {0, 1}:
            raise RuntimeError("Git cannot read which content filters the repository configures")
        settings.update(os.fsdecode(name) for name in listed.stdout.split(b"\0") if name)
    if len(settings) > _MOST_SETTINGS:
        raise RuntimeError(f"the repository has more than {_MOST_SETTINGS} settings of filters")
    if settings:
        environment["GIT_CONFIG_COUNT"] = str(len(settings))
    for number, name in enumerate(sorted(settings)):
        environment[f"GIT_CONFIG_KEY_{number}"] = name
        environment[f"GIT_CONFIG_VALUE_{number}"] = ""
    return environment


def _split(arguments: tuple[str, ...]) -> tuple[tuple[str, ...], str, tuple[str, ...]]:
    """Return the options of Git itself, the command and what follows it."""
    index = 0
    while index < len(arguments) - 1 and arguments[index].startswith("-"):
        index += 2 if arguments[index] in _OPTIONS_WITH_A_VALUE else 1
    return arguments[:index], "".join(arguments[index : index + 1]), arguments[index + 1 :]


def _reads_files(command: str, rest: tuple[str, ...]) -> bool:
    """Return whether a command compares or writes files of the worktree."""
    if command == "ls-files":
        return any(_COMPARES.match(item) for item in rest)
    return command not in _READS_NO_FILE or any(item.startswith("--fi") for item in rest)


def _worktrees(
    cwd: Path, options: tuple[str, ...], query: GitQuery
) -> Iterator[tuple[Path, tuple[str, ...]]]:
    """Yield the folder of the command and every checked-out submodule that Git would enter."""
    yield cwd, options
    settings = tuple(
        item
        for index in range(len(options) - 1)
        if options[index] == "-c"
        for item in options[index : index + 2]
    )
    pending = [(cwd, options)]
    seen: set[tuple[int, int]] = set()
    while pending:
        place, place_options = pending.pop()
        top = query(place, *place_options, "rev-parse", "--show-toplevel")
        if top.returncode != 0:
            continue
        root = Path(os.fsdecode(top.stdout.removesuffix(b"\n")))
        staged = query(
            place, *place_options, "ls-files", "--stage", "-z", "--full-name", "--", ":/"
        )
        if staged.returncode != 0:
            raise RuntimeError("Git cannot read which submodules the repository has")
        for entry in staged.stdout.split(b"\0"):
            if not entry.startswith(b"160000 "):
                continue
            submodule = root / os.fsdecode(entry.partition(b"\t")[2])
            if not os.path.lexists(submodule / ".git"):
                continue
            metadata = submodule.stat()
            if (metadata.st_dev, metadata.st_ino) in seen:
                continue
            seen.add((metadata.st_dev, metadata.st_ino))
            yield submodule, settings
            pending.append((submodule, settings))
