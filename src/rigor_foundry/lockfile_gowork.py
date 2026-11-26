# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Go workspace (go.work) reading
"""Read a ``go.work`` as Go 1.27.4's ``modfile.ParseWork`` and ``LoadWorkFile`` read it.

``go.work`` takes the ``go.mod`` line grammar. Its directives are ``go``, ``toolchain``,
``godebug``, ``use`` and ``replace``, and only ``godebug``, ``use`` and ``replace`` open
blocks; any other directive or block is an error. ``use`` names one member directory, and
``LoadWorkFile`` refuses a directory that appears twice. ``replace`` has ``go.mod``'s form.
Only ``use`` and ``replace`` matter to the sums, so ``go``, ``toolchain`` and ``godebug`` are
read for their grammar and not interpreted. Environment such as ``GOWORK`` is not tracked
content and is not read.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass
from typing import Final

from .lockfile_gomod import GoReplacement, go_replacement, go_statements, go_unquote
from .lockfile_model import LockfileRefusal

_BLOCKS: Final = frozenset({"godebug", "use", "replace"})
_IGNORED: Final = frozenset({"go", "toolchain", "godebug"})
_PUNCTUATION: Final = frozenset("()[]{},")


@dataclass(frozen=True)
class GoWorkMember:
    """One ``use`` directive.

    Attributes
    ----------
    directory : str
        The member directory as written.
    line : int
        The ``go.work`` line naming it.
    """

    directory: str
    line: int


@dataclass(frozen=True)
class GoWork:
    """The members and replacements of one ``go.work``.

    Attributes
    ----------
    members : tuple[GoWorkMember, ...]
        The ``use`` directories, in file order.
    replacements : tuple[GoReplacement, ...]
        The ``replace`` directives, in file order.
    """

    members: tuple[GoWorkMember, ...]
    replacements: tuple[GoReplacement, ...]

    def member_directories(self, work_dir: str) -> tuple[str, ...]:
        """Return each member as a repository-relative POSIX directory.

        Parameters
        ----------
        work_dir : str
            The directory holding ``go.work``; ``""`` for the root.

        Returns
        -------
        tuple[str, ...]
            One normalised directory per member, which may begin with ``..`` or ``/`` when the
            member lies outside the repository.
        """
        return tuple(
            member.directory
            if posixpath.isabs(member.directory)
            else posixpath.normpath(posixpath.join(work_dir, member.directory))
            for member in self.members
        )


def parse_go_work(text: str, work_dir: str) -> GoWork:
    """Read one ``go.work``.

    Parameters
    ----------
    text : str
        The file text.
    work_dir : str
        The directory holding it, to compare members as Go compares their joined paths.

    Returns
    -------
    GoWork
        Its members and replacements.

    Raises
    ------
    LockfileRefusal
        ``unparseable`` for a directive or block ``ParseWork`` refuses, a malformed ``use`` or
        ``replace``, or a member directory given twice; ``conflicting-entries`` for two different
        replacements of one module version.
    """
    members: list[GoWorkMember] = []
    replacements: list[GoReplacement] = []
    for verb, arguments, line in go_statements(text, _BLOCKS):
        if verb in _IGNORED:
            continue
        if set(arguments) & _PUNCTUATION or verb not in ("use", "replace"):
            raise LockfileRefusal("unparseable")
        if verb == "replace":
            replacements.append(go_replacement(arguments, line))
        elif len(arguments) == 1:
            members.append(GoWorkMember(go_unquote(arguments[0]), line))
        else:
            raise LockfileRefusal("unparseable")
    work = GoWork(tuple(members), tuple(replacements))
    directories = work.member_directories(work_dir)
    if len(set(directories)) != len(directories):
        raise LockfileRefusal("unparseable")
    targets: dict[tuple[str, str | None], tuple[str, str | None]] = {}
    for item in replacements:
        target = targets.setdefault((item.path, item.version), (item.target, item.target_version))
        if target != (item.target, item.target_version):
            raise LockfileRefusal("conflicting-entries")
    return work
