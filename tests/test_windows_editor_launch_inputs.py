# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — editor launch inputs keep their on-disk spelling on Windows
"""Bind editor launch inputs with the exact spelling NTFS reports for them.

The editor compares the final path of each file it opens with the path it was given,
character for character. Windows lookups ignore case, so a path can name an existing file
with a spelling the file system never reports back. ``shutil.which`` returns ``git.EXE``,
in ``PATHEXT``'s case, for the installed ``git.exe``, and the editor then refuses Git with
"native file differs from its retained parent and name".
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from tools.bind_editor_launch_inputs import bind_git, create_temporary_root, exact_path


@unittest.skipUnless(sys.platform == "win32", "requires actual Windows NTFS and installed Git")
class WindowsEditorLaunchInputTests(unittest.TestCase):
    """Real NTFS lookups and the installed Git, without any substitute."""

    def setUp(self) -> None:
        """Allocate an owned temporary directory with its real spelling."""
        temporary = tempfile.TemporaryDirectory(prefix="rigor-editor-launch-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(os.path.realpath(temporary.name))

    def test_a_differently_cased_name_is_bound_as_its_entry_is_spelled(self) -> None:
        """An upper-case lookup of ``Tool.exe`` is bound as ``Tool.exe``."""
        (self.root / "Tool.exe").write_bytes(b"MZ")
        bound = exact_path(self.root / "TOOL.EXE", "tool")
        self.assertEqual(bound.name, "Tool.exe")
        self.assertEqual(bound, self.root / "Tool.exe")

    def test_git_found_through_pathext_is_bound_as_its_entry_is_spelled(self) -> None:
        """The installed ``git.exe`` is bound as the directory lists it, whatever ``which`` says."""
        search_path = str(Path(os.environ["PROGRAMFILES"]) / "Git" / "bin")
        found = shutil.which("git", path=search_path)
        self.assertIsNotNone(found)
        entries = [name for name in os.listdir(search_path) if name.casefold() == "git.exe"]
        self.assertEqual(len(entries), 1)
        bound = bind_git(search_path)
        self.assertEqual(bound.name, entries[0])
        self.assertEqual(str(bound), os.path.realpath(str(found)))

    def test_the_temporary_root_is_bound_with_its_real_spelling(self) -> None:
        """A new root under an upper-cased parent is bound under the parent's real spelling."""
        bound = create_temporary_root(Path(str(self.root).upper()) / "editor-temp")
        self.assertEqual(bound, self.root / "editor-temp")
        self.assertTrue(bound.is_dir())
