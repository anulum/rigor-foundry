# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — whether a path names something
"""Tell a path that names nothing from one that cannot be looked at.

Since Python 3.14 ``Path.exists`` answers ``False`` for both, and so do ``is_file``, ``is_dir`` and
``is_symlink``. A check that asks them passes over a file in a folder without access as if the file
were not there.
"""

from __future__ import annotations

from pathlib import Path


def entry_exists(path: Path) -> bool:
    """Return whether a path names an entry of its folder, which may be a broken link.

    Parameters
    ----------
    path : Path
        The path to look at. A link at its end is not followed.

    Returns
    -------
    bool
        Whether the entry is there. ``False`` only when the file system says that it is not.
        When it cannot say, such as for a folder that may not be searched, its error goes on
        to the caller.
    """
    try:
        path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True
