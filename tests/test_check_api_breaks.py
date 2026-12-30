# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the comparison of the Python API
"""Compare real packages in real repositories with Griffe."""

from __future__ import annotations

from contextlib import chdir
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from tools.check_api_breaks import main

_PROJECT = '[project]\nname = "rigor-foundry"\nversion = "1.4.0"\n'
_PACKAGE = 'from .policy import AuditPolicy\n\n__all__ = ["AuditPolicy"]\n'
_POLICY = "class AuditPolicy:\n    def limit(self, lines: int = 1) -> int:\n        return lines\n"
_TOOLS = (
    "def first(a: int) -> int:\n    return a\n\n\ndef first_again(a: int) -> int:\n    return a\n"
)


def _repository(root: Path) -> GitRepository:
    """Commit a package with one stable name and two provisional ones."""
    repository = GitRepository.create(root / "repository")
    repository.write_text("pyproject.toml", _PROJECT)
    repository.write_text("CHANGELOG.md", "# Changelog\n\n- `rigor_foundry.tools.first` is new.\n")
    repository.write_text("changelog.d/README.md", "`rigor_foundry.tools.first`\n")
    repository.write_text("src/rigor_foundry/__init__.py", _PACKAGE)
    repository.write_text("src/rigor_foundry/policy.py", _POLICY)
    repository.write_text("src/rigor_foundry/tools.py", _TOOLS)
    repository.commit()
    return repository


def _reports(repository: GitRepository, capsys: pytest.CaptureFixture[str]) -> list[str]:
    """Return what the command reports, and hold its exit code to it."""
    code = main(["--root", str(repository.root)])
    captured = capsys.readouterr()
    assert (code, bool(captured.out)) in {(0, True), (1, False)}
    assert bool(captured.err) is (code == 1)
    return captured.err.splitlines()


def test_a_change_that_breaks_no_caller_is_accepted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A new function and a new argument with a default need no declaration.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    repository = _repository(tmp_path)
    more = (
        _TOOLS.replace("first(a: int)", "first(a: int, b: int = 0)")
        + "\n\ndef new() -> None: ...\n"
    )
    repository.write_text("src/rigor_foundry/tools.py", more)
    assert _reports(repository, capsys) == []


@pytest.mark.parametrize(
    ("path", "text", "accepted"),
    [
        ("changelog.d/+a.changed.md", "- `rigor_foundry.tools.first` needs `b`.\n", True),
        ("changelog.d/+a.removed.md", "- Gone: rigor_foundry.tools.first.\n", True),
        ("CHANGELOG.md", "# Changelog\n\n- `rigor_foundry.tools.first` needs `b`.\n", True),
        ("changelog.d/+a.added.md", "- `rigor_foundry.tools.first` needs `b`.\n", False),
        ("changelog.d/+a.changed.md", "- `rigor_foundry.tools` changed.\n", False),
        ("changelog.d/+a.changed.md", "- `rigor_foundry.tools.first_again` changed.\n", False),
        ("changelog.d/+a.changed.md", "- `rigor_foundry.tools.first.a` changed.\n", False),
        ("changelog.d/+a.changed.md", "- `my.rigor_foundry.tools.first` changed.\n", False),
        ("NEWS.md", "- `rigor_foundry.tools.first` needs `b`.\n", False),
    ],
)
def test_a_break_is_declared_by_its_whole_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], path: str, text: str, accepted: bool
) -> None:
    """Only a changed or removed fragment, or a new line of the changelog, declares it.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    path : str
        The file that names the break.
    text : str
        Its text.
    accepted : bool
        Whether that declares the break.
    """
    repository = _repository(tmp_path)
    repository.write_text(
        "src/rigor_foundry/tools.py", _TOOLS.replace("first(a: int)", "first(a: int, b: int)")
    )
    (undeclared,) = _reports(repository, capsys)
    assert undeclared.startswith("rigor_foundry.tools.first: Parameter was added as required: ")
    assert undeclared.endswith(": name this path in a changed or removed fragment")
    repository.write_text(path, text)
    assert _reports(repository, capsys) == ([] if accepted else [undeclared])


def test_a_stable_name_breaks_only_with_a_new_major_version(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A declaration does not allow it, whether the name or its implementation changes.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    repository = _repository(tmp_path)
    path = "rigor_foundry.policy.AuditPolicy.limit"
    repository.write_text(
        "changelog.d/+a.changed.md", f"- `{path}` and `rigor_foundry.AuditPolicy`.\n"
    )
    repository.write_text("src/rigor_foundry/policy.py", _POLICY.replace(" = 1", ""))
    (changed,) = _reports(repository, capsys)
    assert changed.startswith(f"{path}: ")
    assert changed.endswith(": a stable name breaks only with a new major version")
    repository.write_text("src/rigor_foundry/policy.py", _POLICY)
    repository.write_text("src/rigor_foundry/__init__.py", "")
    (gone,) = _reports(repository, capsys)
    assert gone.startswith("rigor_foundry.AuditPolicy: Public object was removed: ")
    repository.write_text("pyproject.toml", _PROJECT.replace("1.4.0", "2.0.0"))
    assert _reports(repository, capsys) == []


def test_only_a_name_that_a_release_has_needs_a_declaration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The newest release decides, also for an inherited name; without its tag all names count.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    repository = _repository(tmp_path)
    repository.git_command("tag", "v1.4.0")
    newer = f"{_TOOLS}\n\ndef newer(a: int) -> int:\n    return a\n"
    repository.write_text("src/rigor_foundry/tools.py", newer)
    repository.write_text("src/rigor_foundry/later.py", _POLICY)
    repository.commit("later")
    repository.write_text("src/rigor_foundry/tools.py", newer.replace("(a: int)", "()"))
    repository.write_text("src/rigor_foundry/later.py", "")
    assert main(["--root", str(repository.root)]) == 1
    captured = capsys.readouterr()
    assert [line.split(":")[0] for line in captured.err.splitlines()] == [
        "rigor_foundry.tools.first",
        "rigor_foundry.tools.first_again",
    ]
    unreleased = captured.out.splitlines()
    assert sorted(line.split(":")[0] for line in unreleased) == [
        "rigor_foundry.later.AuditPolicy",
        "rigor_foundry.tools.newer",
    ]
    assert all(line.endswith(": v1.4.0 does not have this name") for line in unreleased)
    repository.git_command("tag", "--delete", "v1.4.0")
    assert len(_reports(repository, capsys)) == 4


def test_a_side_that_cannot_be_read_does_not_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An unknown base, one without a project or a package, and a module with a fault fail.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    repository = _repository(tmp_path)
    assert main(["--root", str(repository.root), "--base", "0" * 40]) == 1
    assert f"cannot read the base {'0' * 40}" in capsys.readouterr().err
    empty = GitRepository.create(tmp_path / "empty")
    empty.write_text("CHANGELOG.md", "# Changelog\n")
    empty.commit()
    empty.write_text("pyproject.toml", _PROJECT)
    empty.write_text("src/rigor_foundry/__init__.py", "")
    assert _reports(empty, capsys) == ["the base HEAD has no pyproject.toml"]
    empty.git_command("add", "pyproject.toml")
    empty.git_command("commit", "-m", "project")
    (unread,) = _reports(empty, capsys)
    assert unread.startswith("cannot read the base HEAD: ")
    repository.write_text("src/rigor_foundry/tools.py", "def first(:\n")
    assert _reports(repository, capsys)
    for name in ("__init__", "policy", "tools"):
        (repository.root / f"src/rigor_foundry/{name}.py").unlink()
    assert _reports(repository, capsys)
    (repository.root / "src/rigor_foundry").rmdir()
    source = repository.root / "src"
    assert _reports(repository, capsys) == [f"rigor_foundry is not a package in {source}"]


@pytest.mark.parametrize(
    "files",
    [
        pytest.param({"rigor_foundry/policy.py": _POLICY}, id="folder-without-an-init-file"),
        pytest.param({"rigor_foundry/__init__.py": ""}, id="empty-init-file"),
        pytest.param({"rigor_foundry/__init__.pyi": _POLICY}, id="stub-file-alone"),
        pytest.param({"rigor_foundry.py": _POLICY}, id="one-module"),
        pytest.param(
            {"rigor_foundry.py": _POLICY, "rigor_foundry/__init__.py": _POLICY},
            id="module-beside-a-package",
        ),
        pytest.param(
            {"rigor_foundry/__init__.py": _POLICY, "rigor_foundry-stubs/__init__.pyi": _POLICY},
            id="package-with-its-stubs-beside-it",
        ),
        pytest.param(
            {"rigor_foundry/__init__.py": "from rigor_foundry import rigor_foundry\n"},
            id="package-that-imports-its-own-name",
        ),
        pytest.param(
            {
                "rigor_foundry/__init__.py": "from .rigor_foundry import rigor_foundry\n",
                "rigor_foundry/rigor_foundry.py": "class rigor_foundry:\n    pass\n",
            },
            id="class-with-the-name-of-the-package",
        ),
        pytest.param(
            {
                "rigor_foundry/__init__.py": (
                    "from pkgutil import extend_path\n\n"
                    "__path__ = extend_path(__path__, __name__)\n"
                )
            },
            id="package-over-several-folders",
        ),
    ],
)
def test_every_form_of_a_package_is_read_as_a_module(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], files: dict[str, str]
) -> None:
    """No form on disk gives another object, which the comparison would refuse.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    files : dict[str, str]
        The files below ``src`` and their text.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("pyproject.toml", _PROJECT)
    repository.write_text("CHANGELOG.md", "# Changelog\n")
    for name, text in files.items():
        repository.write_text(f"src/{name}", text)
    repository.commit()
    assert _reports(repository, capsys) == []


def test_the_folder_of_the_call_does_not_replace_the_base(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A call from the folder of the package still compares it with the base commit.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    repository = _repository(tmp_path)
    repository.write_text("src/rigor_foundry/tools.py", "")
    removed = _reports(repository, capsys)
    assert len(removed) == 2
    with chdir(repository.root / "src"):
        assert _reports(repository, capsys) == removed
