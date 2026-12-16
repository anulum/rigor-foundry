# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — SPDX header guard tests
"""Exercise direct header validation through an unborn Git worktree."""

from __future__ import annotations

import subprocess
from pathlib import Path

from tools.check_headers import (
    AGPL_HEADER_LINES,
    HEADER_LINES,
    HEADER_TITLE_PREFIX,
    agpl_paths,
    header_errors,
)


def test_header_guard_reads_untracked_files_on_unborn_branch(tmp_path: Path) -> None:
    """The guard covers migration state before an initial commit exists."""
    subprocess.run(
        ["git", "init", "--initial-branch=main", str(tmp_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    source = tmp_path / "module.py"
    source.write_text(
        "\n".join((*HEADER_LINES, f"{HEADER_TITLE_PREFIX}fixture module")) + "\n",
        encoding="utf-8",
    )
    assert header_errors(tmp_path) == []

    source.write_text("\n".join(HEADER_LINES) + "\n", encoding="utf-8")
    assert header_errors(tmp_path) == ["module.py: missing canonical Apache-2.0 header"]

    source.write_text("print('missing header')\n", encoding="utf-8")
    assert header_errors(tmp_path) == ["module.py: missing canonical Apache-2.0 header"]


def _unborn(root: Path) -> Path:
    """Return an unborn Git worktree at ``root``."""
    subprocess.run(
        ["git", "init", "--initial-branch=main", str(root)],
        check=True,
        capture_output=True,
        text=True,
    )
    return root


def _write(root: Path, relative: str, header: tuple[str, ...]) -> None:
    """Write a module at ``relative`` that starts with ``header`` and a title line."""
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join((*header, f"{HEADER_TITLE_PREFIX}fixture")) + "\n", encoding="utf-8")


def _reuse(root: Path, paths: str) -> None:
    """Write a REUSE.toml with an Apache annotation and one AGPL annotation of ``paths``."""
    (root / "REUSE.toml").write_text(
        "\n".join((*HEADER_LINES, f"{HEADER_TITLE_PREFIX}REUSE"))
        + '\nversion = 1\n\n[[annotations]]\npath = ["*.md"]\n'
        + 'SPDX-License-Identifier = "Apache-2.0"\n\n[[annotations]]\n'
        + f"path = {paths}\n"
        + 'precedence = "closest"\nSPDX-License-Identifier = "AGPL-3.0-or-later"\n',
        encoding="utf-8",
    )


def test_declared_hybrid_modules_carry_the_agpl_header_and_only_they_do(tmp_path: Path) -> None:
    """Exact AGPL paths need the AGPL header; a neighbour stays Apache-2.0."""
    root = _unborn(tmp_path)
    _reuse(root, '["pkg/ported.py"]')
    _write(root, "pkg/ported.py", AGPL_HEADER_LINES)
    _write(root, "pkg/native.py", HEADER_LINES)
    assert header_errors(root) == []

    _write(root, "pkg/ported.py", HEADER_LINES)
    _write(root, "pkg/native.py", AGPL_HEADER_LINES)
    assert header_errors(root) == [
        "pkg/native.py: missing canonical Apache-2.0 header",
        "pkg/ported.py: missing canonical AGPL-3.0-or-later header",
    ]


def test_an_agpl_annotation_must_list_exact_paths(tmp_path: Path) -> None:
    """A glob in the AGPL annotation is a finding, and it relicenses nothing."""
    root = _unborn(tmp_path)
    _reuse(root, '"pkg/*.py"')
    _write(root, "pkg/ported.py", HEADER_LINES)
    assert agpl_paths(root) == (
        frozenset(),
        ["REUSE.toml: AGPL annotation must list exact paths, not 'pkg/*.py'"],
    )
    assert header_errors(root) == [
        "REUSE.toml: AGPL annotation must list exact paths, not 'pkg/*.py'"
    ]

    _reuse(root, '"pkg/ported.py"')
    assert agpl_paths(root) == (frozenset({"pkg/ported.py"}), [])


def test_without_reuse_configuration_every_file_is_apache(tmp_path: Path) -> None:
    """With no REUSE.toml there is no hybrid path."""
    root = _unborn(tmp_path)
    _write(root, "module.py", AGPL_HEADER_LINES)
    assert agpl_paths(root) == (frozenset(), [])
    assert header_errors(root) == ["module.py: missing canonical Apache-2.0 header"]


def test_an_agpl_path_must_name_a_repository_file(tmp_path: Path) -> None:
    """A declared AGPL path that no longer exists is a finding, not a silent pass."""
    root = _unborn(tmp_path)
    _reuse(root, '["pkg/ported.py", "pkg/renamed.py"]')
    _write(root, "pkg/ported.py", AGPL_HEADER_LINES)
    assert header_errors(root) == [
        "REUSE.toml: AGPL annotation lists 'pkg/renamed.py', which is not a repository file"
    ]
