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
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from tools._repository import RepositoryError
from tools.check_headers import (
    HEADER_TITLE_PREFIX,
    agpl_paths,
    header_errors,
    header_lines,
    uncommitted_files,
)

THIS_YEAR = datetime.now(UTC).year
APACHE = header_lines(THIS_YEAR)
AGPL = header_lines(THIS_YEAR, agpl=True)
END_OF_2026 = datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
START_OF_2027 = datetime(2027, 1, 1, tzinfo=UTC)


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
        "\n".join((*APACHE, f"{HEADER_TITLE_PREFIX}fixture module")) + "\n",
        encoding="utf-8",
    )
    assert header_errors(tmp_path) == []

    source.write_text("\n".join(APACHE) + "\n", encoding="utf-8")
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
        "\n".join((*APACHE, f"{HEADER_TITLE_PREFIX}REUSE"))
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
    _write(root, "pkg/ported.py", AGPL)
    _write(root, "pkg/native.py", APACHE)
    assert header_errors(root) == []

    _write(root, "pkg/ported.py", APACHE)
    _write(root, "pkg/native.py", AGPL)
    assert header_errors(root) == [
        "pkg/native.py: missing canonical Apache-2.0 header",
        "pkg/ported.py: missing canonical AGPL-3.0-or-later header",
    ]


def test_a_lean_file_carries_the_header_in_its_own_comments(tmp_path: Path) -> None:
    """The same lines stand behind two dashes; behind a hash they are no comment in Lean."""
    root = _unborn(tmp_path)
    _write(root, "Proof.lean", APACHE)
    proof = root / "Proof.lean"
    hashes = proof.read_text(encoding="utf-8")
    proof.write_text(hashes.replace("# ", "-- "), encoding="utf-8")
    assert header_errors(root) == []

    proof.write_text(hashes, encoding="utf-8")
    assert header_errors(root) == ["Proof.lean: missing canonical Apache-2.0 header"]


def test_an_agpl_annotation_must_list_exact_paths(tmp_path: Path) -> None:
    """A glob in the AGPL annotation is a finding, and it relicenses nothing."""
    root = _unborn(tmp_path)
    _reuse(root, '"pkg/*.py"')
    _write(root, "pkg/ported.py", APACHE)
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
    _write(root, "module.py", AGPL)
    assert agpl_paths(root) == (frozenset(), [])
    assert header_errors(root) == ["module.py: missing canonical Apache-2.0 header"]


def test_an_agpl_path_must_name_a_repository_file(tmp_path: Path) -> None:
    """A declared AGPL path that no longer exists is a finding, not a silent pass."""
    root = _unborn(tmp_path)
    _reuse(root, '["pkg/ported.py", "pkg/renamed.py"]')
    _write(root, "pkg/ported.py", AGPL)
    assert header_errors(root) == [
        "REUSE.toml: AGPL annotation lists 'pkg/renamed.py', which is not a repository file"
    ]


def _repository(folder: Path) -> GitRepository:
    """Return an empty repository in which every file belongs to its test."""
    repository = GitRepository.create(folder / "repository")
    (repository.root / ".gitignore").unlink()
    return repository


def _module(year: int, title: str = "module") -> str:
    """Return a module whose header ends in ``year``."""
    return "\n".join((*header_lines(year), f"{HEADER_TITLE_PREFIX}{title}")) + "\n"


def _page(concepts: int, code: int) -> str:
    """Return a page whose comment states the two end years."""
    return f"<!--\n© Concepts 1996–{concepts} Owner.\n© Code 2020–{code} Owner.\n-->\n"


def _sidecar(year: int) -> str:
    """Return the ``.license`` file of a file that cannot hold a comment."""
    return "".join(
        f"SPDX-FileCopyrightText: {start}-{year} Owner <owner@example.invalid> ({kind})\n"
        for start, kind in ((1996, "concepts"), (2020, "code"))
    )


def test_the_turn_of_the_year_changes_nothing_that_nobody_touches(tmp_path: Path) -> None:
    """A changed or new file needs 2027 from the first second; the others keep 2026."""
    repository = _repository(tmp_path)
    repository.write_text("kept.py", _module(2026))
    repository.write_text("changed.py", _module(2026))
    repository.write_text("page.md", _page(2026, 2026))
    repository.commit()
    root = repository.root
    assert header_errors(root, END_OF_2026) == header_errors(root, START_OF_2027) == []

    repository.write_text("changed.py", _module(2026, "changed module"))
    repository.write_text("page.md", _page(2026, 2026) + "\nText.\n")
    repository.write_text("pkg/new.py", _module(2026))
    assert header_errors(root, END_OF_2026) == []
    late = "a changed file must end in 2027, not 2026"
    assert header_errors(root, START_OF_2027) == [
        f"changed.py: {late}",
        f"page.md: {late}",
        f"pkg/new.py: {late}",
    ]

    repository.write_text("changed.py", _module(2027, "changed module"))
    repository.write_text("page.md", _page(2027, 2027) + "\nText.\n")
    repository.write_text("pkg/new.py", _module(2027))
    assert header_errors(root, START_OF_2027) == []
    repository.commit()
    assert header_errors(root, START_OF_2027) == []


def test_the_year_is_the_one_of_utc(tmp_path: Path) -> None:
    """An hour after midnight in Zurich it is still the old year."""
    repository = _repository(tmp_path)
    repository.write_text("new.py", _module(2026))
    zurich = timezone(timedelta(hours=1))
    assert header_errors(repository.root, datetime(2027, 1, 1, 0, 59, tzinfo=zurich)) == []
    assert len(header_errors(repository.root, datetime(2027, 1, 1, 1, tzinfo=zurich))) == 1


def test_a_staged_or_moved_file_counts_as_changed(tmp_path: Path) -> None:
    """The commit hook sees the index, where a moved file is a new one."""
    repository = _repository(tmp_path)
    repository.write_text("old.py", _module(2026))
    repository.write_text("staged.py", _module(2026))
    repository.commit()
    repository.git_command("mv", "old.py", "moved.py")
    repository.write_text("staged.py", _module(2026, "staged module"))
    repository.git_command("add", "staged.py")
    assert uncommitted_files(repository.root) == {
        Path("old.py"),
        Path("moved.py"),
        Path("staged.py"),
    }
    assert [
        error.partition(":")[0] for error in header_errors(repository.root, START_OF_2027)
    ] == [
        "moved.py",
        "staged.py",
    ]


def test_a_sidecar_changes_with_the_file_that_it_describes(tmp_path: Path) -> None:
    """A JSON file cannot state its year; its ``.license`` file states it."""
    repository = _repository(tmp_path)
    for name in ("changed.json", "kept.json", "touched.json"):
        repository.write_text(name, "{}\n")
        repository.write_text(f"{name}.license", _sidecar(2026))
    repository.write_text("changed.json.md", _page(2026, 2026))
    repository.commit()
    repository.write_text("changed.json", "[]\n")
    repository.write_text("touched.json.license", _sidecar(2026) + "\n")
    assert header_errors(repository.root, END_OF_2026) == []
    assert header_errors(repository.root, START_OF_2027) == [
        f"{name}.json.license: a changed file must end in 2027, not 2026"
        for name in ("changed", "touched")
    ]


@pytest.mark.parametrize(
    ("concepts", "code", "detail"),
    [
        (2027, 2027, "2027 is after the current year 2026"),
        (2025, 2025, "an unchanged file must end in 2026 or later, not 2025"),
        (2026, 2025, "the lines end in [2025, 2026]"),
    ],
)
def test_an_impossible_year_is_refused_in_an_unchanged_file(
    tmp_path: Path, concepts: int, code: int, detail: str
) -> None:
    """No file is from the future, older than the rule or of two years."""
    repository = _repository(tmp_path)
    repository.write_text("page.md", _page(concepts, code))
    repository.commit()
    assert f"page.md: {detail}" in header_errors(repository.root, END_OF_2026)


def test_a_header_with_a_placeholder_or_without_an_end_year_is_refused(tmp_path: Path) -> None:
    """The form of the check itself is no header."""
    repository = _repository(tmp_path)
    text = _module(2026)
    repository.write_text("placeholder.py", text.replace("–2026", "–{year}"))
    repository.write_text("single.py", text.replace("–2026", ""))
    repository.commit()
    single = [f"line {line} states a single year" for line in (3, 4)]
    assert header_errors(repository.root, END_OF_2026) == [
        "single.py: missing canonical Apache-2.0 header",
        *(f"placeholder.py: {detail}" for detail in single),
        *(f"single.py: {detail}" for detail in single),
    ]


def test_a_page_with_one_of_the_two_lines_is_refused(tmp_path: Path) -> None:
    """The concepts and the code each have their own line."""
    repository = _repository(tmp_path)
    repository.write_text("page.md", _page(2026, 2026).replace("© Code", "Code"))
    assert header_errors(repository.root, END_OF_2026) == ["page.md: no code line"]


def test_binary_files_and_links_state_no_year(tmp_path: Path) -> None:
    """A link repeats the years of another file, and a binary file has no lines."""
    repository = _repository(tmp_path)
    (repository.root / "data.bin").write_bytes(b"\0" + _page(2025, 2025).encode())
    (repository.root / "link.md").symlink_to("missing.md")
    assert header_errors(repository.root, END_OF_2026) == []


def test_a_folder_without_a_repository_is_an_error(tmp_path: Path) -> None:
    """Without the last commit no file can be called unchanged; the message is Git's own."""
    with pytest.raises(RepositoryError, match="not a git repository"):
        uncommitted_files(tmp_path)
