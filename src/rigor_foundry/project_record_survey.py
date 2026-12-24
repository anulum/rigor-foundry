# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — record folders of a deployment compared with its registry
"""Compare the record folders that exist with the projects that a registry names.

The coordination resolver of a registry names two folders for each project. A folder of an
area or of a group that is missing means that the layout is another one, so nothing may be
installed that names it. A project without a folder is no error: the folder comes with its
first record. The opposite is worth knowing too, because the records of a project can stand
under another spelling of its name.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .project_record_folders import COORDINATION_FOLDER, GROUPED_RECORDS
from .project_registry_models import PROJECT_REGISTRY_UNASSIGNED_GROUP, ProjectRegistry
from .stable_reads import open_directory_no_follow


class RecordFoldersInvalid(ValueError):
    """The record folders do not have the layout that the registry means.

    The message holds registered names only, so a command can print it.
    """


@dataclass(frozen=True)
class RecordFolderSurvey:
    """What the record folders and the registry do not share.

    Attributes
    ----------
    absent : tuple[str, ...], default=()
        The folders of registered projects that do not exist or are links.
    unregistered : tuple[str, ...], default=()
        The folders that belong to no registered group or project. Their names come from
        the file system, so they can hold any character.
    """

    absent: tuple[str, ...] = ()
    unregistered: tuple[str, ...] = ()


def _folders(coordination: Path, folder: str) -> dict[str, bool]:
    """Return the folders in a record folder, and which of them are no links.

    Parameters
    ----------
    coordination : Path
        The coordination folder.
    folder : str
        The area, or the area and the group.

    Returns
    -------
    dict[str, bool]
        Whether each folder is a real directory, by its name.

    Raises
    ------
    RecordFoldersInvalid
        If the folder is missing, is a link or cannot be read.
    """
    try:
        descriptor = open_directory_no_follow(coordination / folder)
        try:
            with os.scandir(descriptor) as entries:
                return {
                    entry.name: entry.is_dir(follow_symlinks=False)
                    for entry in entries
                    if entry.is_dir()
                }
        finally:
            os.close(descriptor)
    except OSError as error:
        raise RecordFoldersInvalid(
            f"the record folder {folder} is missing, is a link or cannot be read"
        ) from error


def survey_record_folders(monorepo_root: Path, registry: ProjectRegistry) -> RecordFolderSurvey:
    """Compare the grouped record folders with the groups and projects of a registry.

    Parameters
    ----------
    monorepo_root : Path
        The canonical root that holds the coordination folder.
    registry : ProjectRegistry
        The registry whose coordination resolver names the folders. Without such a
        consumer the registry names none, and nothing is compared.

    Returns
    -------
    RecordFolderSurvey
        The folders that only one side has, in order.

    Notes
    -----
    An area or a folder of a registered group that is missing, is a link or cannot be read
    is refused with ``RecordFoldersInvalid``.
    """
    if all(consumer.kind != "coordination-resolver" for consumer in registry.consumers):
        return RecordFolderSurvey()
    coordination = monorepo_root / COORDINATION_FOLDER
    groups = {group.group_id for group in registry.groups}
    members: dict[str, set[str]] = {group_id: set() for group_id in groups}
    for project in registry.projects:
        members.setdefault(project.owning_group_id, set()).add(project.project_id)
    absent: list[str] = []
    unregistered: list[str] = []
    for area in (GROUPED_RECORDS.sessions, GROUPED_RECORDS.handovers):
        present = _folders(coordination, area)
        unregistered += [f"{area}/{name}" for name in present.keys() - members.keys()]
        for group_id, projects in members.items():
            folder = f"{area}/{group_id}"
            optional = group_id == PROJECT_REGISTRY_UNASSIGNED_GROUP and group_id not in present
            inside = {} if optional else _folders(coordination, folder)
            absent += [f"{folder}/{name}" for name in projects if not inside.get(name, False)]
            unregistered += [f"{folder}/{name}" for name in inside.keys() - projects]
    return RecordFolderSurvey(tuple(sorted(absent)), tuple(sorted(unregistered)))
