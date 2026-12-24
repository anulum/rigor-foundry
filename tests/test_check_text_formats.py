# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — YAML, Markdown and TOML format check tests
"""Run the real yamllint, PyMarkdown and Taplo over real repositories."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT, run
from tools.check_text_formats import (
    MARKDOWN_SUFFIXES,
    TOML_SUFFIXES,
    YAML_SUFFIXES,
    files_of,
    format_reports,
    main,
    nesting_reports,
)
from tools.lint_executables import TAPLO, default_path

_LEVELS = "the site needs 4 spaces for each list level"
_ITEM = "the site needs an empty line before this item"
_UNREAD = "PyMarkdown does not read this file; its suffix must be .md"
_DIFFERENT = "Taplo formats this file differently\n--- settings.toml\n+++ accepted\n"
_ACCEPTED = {
    "settings.yml": "key: value\n",
    "README.md": "# Title\n\nText.\n",
    "settings.toml": 'key = "value"\n',
}


def _repository(root: Path, files: dict[str, str]) -> Path:
    """Create a repository that holds the files.

    Parameters
    ----------
    root : Path
        Where the repository goes.
    files : dict[str, str]
        Relative paths and their text.

    Returns
    -------
    Path
        The repository.
    """
    repository = GitRepository.create(root)
    for name, text in files.items():
        repository.write_text(name, "")
        (repository.root / name).write_bytes(text.encode("utf-8"))
    return repository.root


def test_this_repository_is_accepted() -> None:
    """Every YAML, Markdown and TOML file of this repository passes its own policy."""
    assert format_reports(default_path(TAPLO)) == ()


def test_files_are_found_by_suffix_whatever_its_case(tmp_path: Path) -> None:
    """Each kind has its suffixes; a deleted file, a dangling link and other names are left out.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    names = ["a.yml", "b.YAML", "c.cff", "d.md", "e.MD", "f.toml", "g.json", "yml", "gone.md"]
    root = _repository(tmp_path / "repository", dict.fromkeys(names, ""))
    (root / "gone.md").unlink()
    (root / "dangling.md").symlink_to("nowhere.md")
    assert files_of(root, YAML_SUFFIXES) == ("a.yml", "b.YAML", "c.cff")
    assert files_of(root, MARKDOWN_SUFFIXES) == ("d.md", "e.MD")
    assert files_of(root, TOML_SUFFIXES) == ("f.toml",)


@pytest.mark.parametrize("missing", sorted(_ACCEPTED))
def test_a_repository_without_one_kind_is_reported(tmp_path: Path, missing: str) -> None:
    """The check never passes over an empty list.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    missing : str
        The kind's only file, which is left out.
    """
    files = {name: text for name, text in _ACCEPTED.items() if name != missing}
    root = _repository(tmp_path / "repository", files)
    (report,) = format_reports(default_path(TAPLO), root)
    assert report == "no YAML, no Markdown or no TOML file was found to check"


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        ("settings.yml", "key:  value\n", "settings.yml:1:6: [error] too many spaces after colon"),
        ("-c.yaml", "key:  value\n", "-c.yaml:1:6: [error] too many spaces after colon"),
        ("settings.yml", "key: value # note\n", ""),
        ("settings.yml", "key: value #note\n", "[warning] missing starting space in comment"),
        ("settings.yml", "key: {a: [1}\n", "[error] syntax error"),
        ("README.md", "# Title\n\nText:\n- item\n", "README.md:4:1: MD032"),
        ("-c.md", "# Title\n## Next\n", "-c.md:2:1: MD022"),
        ("README.md", "## Title\n", "README.md:1:1: MD041"),
        (".github/pull_request_template.md", "## Title\n", ""),
        ("changelog.d/+a.added.md", "- entry\n", ""),
        ("changelog.d/README.md", "- entry\n", "changelog.d/README.md:1:1: MD041"),
        ("changelog.d/+a.added.md", "Text:\n- item\n", "changelog.d/+a.added.md:2:1: MD032"),
        ("README.md", "# Title\n\n`, `\n", ""),
        ("settings.toml", 'key="value"\n', '-key="value"\n+key = "value"'),
        ("settings.toml", "key = [\n", "settings.toml: Taplo cannot read the file as TOML"),
        ("settings.toml", "key = [\n    1,\n]\n", ""),
        ("settings.toml", "key = [\n  1,\n]\n", f"settings.toml: {_DIFFERENT}"),
        ("settings.toml", "key = 1\r\n", f"{_DIFFERENT}@@ -1,2 +1,2 @@\n-key = 1\\r\n+key = 1\n"),
        ("settings.toml", "key = 1", f"{_DIFFERENT}@@ -1 +1,2 @@\n key = 1\n+"),
        ("docs/page.md", "# Title\n\n- a\n    - b\n\n        c\n\n- d\n", ""),
        ("README.md", "# Title\n\n- a\n    - b\n", "README.md:4:5: MD007"),
        ("docs/page.md", "# Title\n\n- a\n\n  b\n", f"docs/page.md:5: {_LEVELS}"),
        ("README.md", "# Title\n\n- a\n  - b\n\n    c\n- d\n", ""),
        ("UP.YAML", "key:  value\n", "UP.YAML:1:6: [error] too many spaces after colon"),
        ("UP.TOML", "key=1\n", "UP.TOML: Taplo formats this file differently"),
        ("UP.MD", "# Title\n## Next\n", f"UP.MD: {_UNREAD}"),
        ("Mixed.Md", "# Title\n", f"Mixed.Md: {_UNREAD}"),
    ],
)
def test_each_linter_reports_its_file(tmp_path: Path, name: str, text: str, expected: str) -> None:
    """A finding names its file; a construct that a policy admits gives none.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    name : str
        The file that changes.
    text : str
        Its text.
    expected : str
        Text the only report must contain; empty when there is none.
    """
    root = _repository(tmp_path / "repository", {**_ACCEPTED, name: text})
    reports = format_reports(default_path(TAPLO), root)
    if not expected:
        assert reports == ()
        return
    (report,) = reports
    assert expected in report
    assert f"{root}/" not in report


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("- a\n  continued\n    - b\n      continued\n    - c\n- d\n", ()),
        ("1. a\n\n    b\n    continued\n\n2. c\n", ()),
        ("- a\n\n    | b | c |\n    |---|---|\n", ()),
        ("- a\n  - b\n", (f"2: {_LEVELS}",)),
        ("- a\n   1. b\n", (f"2: {_LEVELS}",)),
        ("1. a\n\n   b\n   continued\n", (f"3: {_LEVELS}",)),
        ("- a\n    - b\n\n      c\n", (f"4: {_LEVELS}",)),
        ("- a\n\n    b\n- c\n", (f"4: {_ITEM}",)),
        ("- a\n\n    - b\n- c\n", (f"4: {_ITEM}",)),
        ("a\n- b\n", (f"2: {_ITEM}",)),
        ("a\n1) b\n", (f"2: {_ITEM}",)),
        ("a -b\n*b*\n1.5\n", ()),
        ("- a\n\n  ```sh\n  - b\n  ```\n", ("3: the site reads no fence inside a list",)),
        ("- a\n\n    ~~~\n    b\n    ~~~\n- c\n", ("3: the site reads no fence inside a list",)),
        ("a\n```sh\nb\n```\n- c\n", ()),
        ("```sh\n- a\n  - b\n\n  c\n```\n- d\n  - e\n", (f"8: {_LEVELS}",)),
        ("````\n```\n  - a\n````\n\n  b\n", (f"6: {_LEVELS}",)),
        ("```\n``` sh\n  - a\n```\n\n  b\n", (f"6: {_LEVELS}",)),
        ("~~~\n```\n  - a\n~~~\n\n  b\n", (f"6: {_LEVELS}",)),
    ],
)
def test_a_list_that_the_site_breaks_is_named_by_line(
    text: str, expected: tuple[str, ...]
) -> None:
    """Nested blocks have four spaces for each level and an empty line after a block.

    Parameters
    ----------
    text : str
        The text of a page.
    expected : tuple[str, ...]
        The line and the reason of each report.
    """
    assert nesting_reports("docs/page.md", text) == [f"docs/page.md:{end}" for end in expected]


def test_a_repository_without_a_readable_page_is_reported(tmp_path: Path) -> None:
    """The linter's own refusal is shown beside the pages that it does not read.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    files = {"settings.yml": "key: 1\n", "settings.toml": "key = 1\n", "README.MD": "# Title\n"}
    root = _repository(tmp_path / "repository", files)
    assert format_reports(default_path(TAPLO), root) == (
        "No matching files found.",
        f"README.MD: {_UNREAD}",
    )


def test_a_broken_settings_file_in_the_repository_is_not_read(tmp_path: Path) -> None:
    """PyMarkdown would stop at this file if it listed or scanned from the repository.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    settings = {".pymarkdown.yaml": "plugins:\n  md022:\n    enabled: 7\n"}
    root = _repository(tmp_path / "repository", {**_ACCEPTED, **settings})
    assert format_reports(default_path(TAPLO), root) == ()


def test_nothing_in_the_repository_can_lower_the_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Settings files, option variables and inline comments have no effect.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    capsys : pytest.CaptureFixture[str]
        Captures the command's messages.
    """
    pragma = "<!-- pyml disable-next-line blanks-around-headings-->\n"
    root = _repository(
        tmp_path / "repository",
        {
            ".yamllint": "rules: {}\n",
            ".pymarkdown.yaml": "plugins:\n  md022:\n    enabled: false\n",
            "taplo.toml": 'exclude = ["**"]\n',
            "disabled.yml": "# yamllint disable\nkey: value\n",
            "settings.yml": "key:  value\n",
            "README.md": f"# Title\n\n{pragma}Text.\n## Next\n",
            "settings.toml": "key=1\n",
        },
    )
    settings = {
        "YAMLLINT_CONFIG_FILE": str(root / ".yamllint"),
        "TAPLO_CONFIG": str(root / "taplo.toml"),
        "PYTHONPATH": os.pathsep.join([str(root), str(ROOT / "src")]),
    }
    completed = run(
        "env",
        *(f"{name}={value}" for name, value in settings.items()),
        *(sys.executable, "-m", "tools.check_text_formats", "--root", str(root)),
    )
    assert completed.returncode == 1
    assert "settings.yml:1:6: [error] too many spaces after colon" in completed.stderr
    assert "disabled.yml: an inline yamllint directive is not accepted" in completed.stderr
    assert "README.md:5:1: MD022" in completed.stderr
    assert "-key=1\n+key = 1\n" in completed.stderr
    assert main(["--root", str(root)]) == 1
    assert capsys.readouterr().err == completed.stderr


def test_the_command_accepts_a_clean_repository_and_refuses_another_taplo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Accepted files give 0; another executable, no repository and other bytes give 1.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    root = _repository(tmp_path / "repository", _ACCEPTED)
    assert main(["--root", str(root)]) == 0
    assert "Every YAML, Markdown and TOML file is accepted" in capsys.readouterr().out
    assert main(["--root", str(root), "--taplo", "/usr/bin/true"]) == 1
    assert "/usr/bin/true is not the pinned taplo 0.10.0" in capsys.readouterr().err
    assert main(["--root", str(tmp_path)]) == 1
    assert "not a git repository" in capsys.readouterr().err
    (root / "settings.toml").write_bytes(b"\xff\n")
    assert main(["--root", str(root)]) == 1
    assert "can't decode byte 0xff" in capsys.readouterr().err
