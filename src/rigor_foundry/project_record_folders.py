# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — folders of a project's coordination records
"""Name the folders that hold the session logs and the handovers of one project.

The layout of these folders is part of two contracts: the scope of a clause and the parent
links of a project memory. Each contract names the layout by its own version identifier, so
a sealed result keeps the folders that it was made with.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

COORDINATION_FOLDER: Final = ".coordination"
"""The coordination folder of a deployment, which holds the areas of its records."""


@dataclass(frozen=True)
class RecordLayout:
    """Where the coordination folder of a deployment holds the records of its projects.

    Attributes
    ----------
    sessions : str
        The area of the session logs in the coordination folder.
    handovers : str
        The area of the handovers in the coordination folder.
    grouped : bool
        Whether a folder of the owning group stands between the area and the project.
    """

    sessions: str
    handovers: str
    grouped: bool

    def folders(self, *, group_id: str, project_id: str) -> tuple[str, str]:
        """Return the folder of the session logs and that of the handovers.

        Parameters
        ----------
        group_id : str
            The registered group that owns the project.
        project_id : str
            The registered project.

        Returns
        -------
        tuple[str, str]
            Both folders, relative to the coordination folder.
        """
        tail = f"{group_id}/{project_id}" if self.grouped else project_id
        return f"{self.sessions}/{tail}", f"{self.handovers}/{tail}"


FLAT_RECORDS: Final = RecordLayout("sessions", "handovers", False)
"""One folder for each project directly in the area."""

GROUPED_RECORDS: Final = RecordLayout("session_logs", "session_handovers", True)
"""One folder for each group in the area, and in it one for each project."""

RESOLVER_RECORDS: Final = {
    "registry-v1-interim": FLAT_RECORDS,
    "registry-v1-grouped-records": GROUPED_RECORDS,
}
"""The layout that each resolver version of a clause scope means."""
