# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the change fragments
"""Render real fragments with towncrier and let it make a real release."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT
from tools.check_changelog import changelog_reports, main, release_notes, unreleased_reports

_README = (ROOT / "changelog.d/README.md").read_text(encoding="utf-8")
_HEADER = _README[: _README.index("# Change fragments")]
_MARKER = "<!-- towncrier release notes start -->\n"
_RELEASED = f"# Changelog\n\n{_MARKER}\n## [1.0.0] - 2026-07-21\n\n### Added\n\n- First.\n"
_LATE = "the section of version 1.0.0 must come first after the one line where towncrier"


def _repository(
    path: Path, *, version: str = "1.0.0", changelog: str = _RELEASED, **files: str
) -> GitRepository:
    """Commit this repository's settings and template with the fragments, named by word."""
    settings = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    start = settings.index("[tool.towncrier]")
    end = settings.index("[tool.pytest.ini_options]")
    repository = GitRepository.create(path)
    repository.write_text(
        "pyproject.toml", f'[project]\nversion = "{version}"\n\n{settings[start:end]}'
    )
    repository.write_text("CHANGELOG.md", changelog)
    for name in ("README.md", "template.md.j2"):
        text = (ROOT / "changelog.d" / name).read_text(encoding="utf-8")
        repository.write_text(f"changelog.d/{name}", text)
    for name, text in files.items():
        repository.write_text(f"changelog.d/{name}", text)
    repository.commit()
    return repository


def test_the_fragments_of_this_repository_are_ready() -> None:
    """The real fragments render, and the changelog begins with the current version."""
    assert changelog_reports() == ()


@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        ("+a-b2.fixed.md", f"{_HEADER}- One.\n- Two\n  lines.\n  - Deeper.\n", None),
        ("+a.added.md", f"{_HEADER}- [a](https://example.invalid/a)\n", None),
        ("+A.added.md", f"{_HEADER}- One.\n", "the name must be +<words-with-hyphens>."),
        ("12.added.md", f"{_HEADER}- One.\n", "the name must be +<words-with-hyphens>."),
        ("+a.added.txt", f"{_HEADER}- One.\n", "the name must be +<words-with-hyphens>."),
        ("+a.added.md", "- One.\n", "the header of seven lines and an empty line must"),
        ("+a.added.md", f"{_HEADER.strip()}\n- One.\n", "the header of seven lines and an"),
        ("+a.added.md", f"{_HEADER}One.\n", "the entries must be a list"),
        ("+a.added.md", _HEADER, "the entries must be a list"),
        ("+a.added.md", f"{_HEADER}- <mailto:a@example.invalid> [a](mailto:a@b.c)\n", None),
        ("+a.added.md", f"{_HEADER}- [a](docs/a.md)\n", "the link to docs/a.md needs its full"),
        (
            "+a.added.md",
            f"{_HEADER}- [a][b]\n\n[b]: ../docs/a.md\n",
            "the link to ../docs/a.md needs its full address",
        ),
        (
            "+a.added.md",
            f"{_HEADER}- One.\n\n  ```bash\n  ls\n  ```\n",
            "the text of a release joins the lines, so it cannot hold a code block",
        ),
    ],
)
def test_a_fragment_is_a_list_that_a_release_can_take(
    tmp_path: Path, name: str, text: str, expected: str | None
) -> None:
    """A fragment that would be lost or changed by a release is named with the reason.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    name : str
        The fragment's name.
    text : str
        Its content.
    expected : str | None
        How the one report goes on after the fragment's name; None for a good one.
    """
    reports = changelog_reports(_repository(tmp_path / "repository", **{name: text}).root)
    if expected is None:
        assert reports == ()
    else:
        (report,) = reports
        assert report.startswith(f"changelog.d/{name}: {expected}")


def test_an_entry_that_the_template_changes_is_reported(tmp_path: Path) -> None:
    """A template that alters the text of the entries does not pass."""
    repository = _repository(tmp_path / "repository", **{"+a.added.md": f"{_HEADER}- One.\n"})
    template = repository.root / "changelog.d/template.md.j2"
    text = template.read_text(encoding="utf-8")
    template.write_text(text.replace(".strip()", ".strip().upper()"), encoding="utf-8")
    assert changelog_reports(repository.root) == (
        "changelog.d/+a.added.md: the release would not hold these entries as they are written",
    )


def test_a_kind_that_towncrier_does_not_know_is_refused(tmp_path: Path) -> None:
    """A fragment of another kind would be missing from the release."""
    repository = _repository(tmp_path / "repository", **{"+a.feature.md": f"{_HEADER}- One.\n"})
    (report,) = changelog_reports(repository.root)
    assert report.startswith("towncrier cannot build a release: ")
    assert "Invalid news fragment name: +a.feature.md" in report


@pytest.mark.parametrize(
    ("version", "changelog"),
    [
        ("1.0.0", _RELEASED.replace(_MARKER, "")),
        ("1.0.0", _RELEASED + _MARKER),
        ("1.0.0", _RELEASED.replace(_MARKER, f"{_MARKER}\n## [Unreleased]\n\n- One.\n")),
        ("1.0.0", _RELEASED.replace(_MARKER, f"{_MARKER}\n- One.\n")),
        ("1.0.0", _RELEASED.replace("## [1.0.0]", "## [1.0.0rc1]")),
    ],
)
def test_the_current_version_comes_first(tmp_path: Path, version: str, changelog: str) -> None:
    """An entry written past the fragments and a missing marker are reported.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    version : str
        The version of the project.
    changelog : str
        Its changelog.
    """
    repository = _repository(tmp_path / "repository", version=version, changelog=changelog)
    (report,) = changelog_reports(repository.root)
    assert _LATE in report


def test_a_real_release_collects_the_fragments_in_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Towncrier writes the section and removes the fragments, and the check then passes.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    repository = _repository(
        tmp_path / "repository",
        version="1.1.0",
        **{
            "+a.security.md": f"{_HEADER}- Safe.\n",
            "+b.added.md": f"{_HEADER}- New\n  thing.\n  - Part.\n- Second.\n",
        },
    )
    root = repository.root
    assert main(["--root", str(root), "--release", "1.0.0"]) == 1
    left = "changelog.d: run towncrier build before the release of 1.0.0\n"
    assert capsys.readouterr().err == left
    notes = tmp_path / "notes.md"
    assert main(["--root", str(root), "--notes", str(notes)]) == 1
    assert "the section of version 1.1.0 must come first" in capsys.readouterr().err
    assert not notes.exists()
    subprocess.run(
        [
            sys.executable,
            "-m",
            "towncrier",
            *("build", "--version=1.1.0", "--date=2027-01-02", "--yes"),
        ],
        cwd=root,
        check=True,
        capture_output=True,
        timeout=HANG_GUARD_SECONDS,
    )
    section = (
        "\n## [1.1.0] - 2027-01-02\n\n### Added\n\n- New\n  thing.\n  - Part.\n- Second.\n\n"
        "### Security\n\n- Safe.\n"
    )
    assert (root / "CHANGELOG.md").read_text(encoding="utf-8") == _RELEASED.replace(
        _MARKER, f"{_MARKER}{section}"
    )
    assert sorted(path.name for path in (root / "changelog.d").iterdir()) == [
        "README.md",
        "template.md.j2",
    ]
    assert main(["--root", str(root), "--release", "1.1.0", "--notes", str(notes)]) == 0
    assert capsys.readouterr().out == (
        "The change fragments and CHANGELOG.md are ready for a release\n"
    )
    assert notes.read_text(encoding="utf-8") == (
        "### Added\n\n- New thing.\n  - Part.\n- Second.\n\n### Security\n\n- Safe.\n"
    )


def test_the_text_of_a_release_keeps_its_paragraphs() -> None:
    """Only a line end inside a paragraph goes; an older section without entries is short."""
    section = "\n## [1.1.0] - 2027-01-02\n\n### Added\n\n- One\n  two.\n\n  Three\n  four.\n"
    assert release_notes(section) == "### Added\n\n- One two.\n\n  Three four.\n"
    assert release_notes("") == "\n"


def test_a_long_text_keeps_the_first_sentence_of_each_entry() -> None:
    """The whole text stays while GitHub takes it; one character more and it is shortened."""
    entries = (
        "### Added\n\n- `a.b c. d` reads 1.5 files. It\n  writes none.\n  - Part.\n- These went:\n"
        "  - One.\n\n  A paragraph.\n- No end\n- One ` alone. Two.\n\n### Fixed\n\n- "
    )
    joined = entries.replace("It\n  writes", "It writes")
    for extra in (0, 1):
        last = "b" * (125_000 + extra - len(joined) - len("c. Dd.\n"))
        section = f"\n## [1.1.0] - 2027-01-02\n\n{entries}{last}c. Dd.\n"
        notes = release_notes(section)
        if not extra:
            assert notes == f"{joined}{last}c. Dd.\n"
    assert notes == (
        "GitHub does not take the whole text of this release. Here stands the first sentence of "
        "each entry; [the changelog](https://github.com/anulum/rigor-foundry/blob/v1.1.0/"
        "CHANGELOG.md) has the rest.\n\n### Added\n\n- `a.b c. d` reads 1.5 files.\n"
        f"- These went.\n- No end.\n- One ` alone.\n\n### Fixed\n\n- {last}c.\n"
    )


@pytest.mark.parametrize("refused", [False, True])
def test_a_text_that_github_would_cut_is_refused(tmp_path: Path, refused: bool) -> None:
    """The limit holds for the fragments of the next release and for the released section.

    Parameters
    ----------
    tmp_path : Path
        Where the repositories are.
    refused : bool
        Whether one sentence alone is too long; otherwise the text has the last allowed size.
    """
    around = "### Added\n\n- \n"
    entry = "- " + "a" * (125_000 if refused else 125_000 - len(around)) + "\n"
    ahead = _repository(tmp_path / "ahead", **{"+a.added.md": f"{_HEADER}{entry}"})
    section = f"\n## [1.1.0] - 2027-01-02\n\n### Added\n\n{entry}"
    done = _repository(
        tmp_path / "done",
        version="1.1.0",
        changelog=_RELEASED.replace(_MARKER, f"{_MARKER}{section}"),
    )
    size = len(release_notes(section))
    assert (size > 125_000) is refused
    text = f"the text of the release has {size} characters and GitHub takes 125000"
    expected = (text,) if refused else ()
    assert changelog_reports(ahead.root) == expected
    assert changelog_reports(done.root, release="1.1.0") == expected


@pytest.mark.parametrize(
    ("name", "entry", "missing"),
    [
        ("+a.fixed.md", "- `rigor new-command` works. It did not.", ["new-command"]),
        ("+a.changed.md", "- `rigor_foundry.newer.Thing` moved.", ["newer"]),
        ("+a.removed.md", "- Two went: `python -m tools.newer`.", []),
        ("+a.deprecated.md", "- One:\n- `python -m\n  tools.newer` goes.", ["newer"]),
        ("+a.added.md", "- `rigor new-command` works.", []),
        ("+a.security.md", "- `rigor new-command` is safe.", []),
        ("+a.fixed.md", "- `rigor scan` works. So does `rigor new-command`.", []),
        ("+a.fixed.md", "- `rigor scan` works.\n  - `rigor new-command` too.", []),
        ("+a.changed.md", "- `rigor_foundry.scanner` and `tools.audit` are quicker.", []),
        ("+a.changed.md", "- `rigor scan-more` and `rigor can`.", ["scan-more", "can"]),
        ("+a.changed.md", "- `rigor new` reads `rigor_foundry.newer`.", ["new", "newer"]),
    ],
)
def test_a_change_is_told_only_of_what_the_newest_release_has(
    tmp_path: Path, name: str, entry: str, missing: list[str]
) -> None:
    """The first sentence of an entry about a change may name only what the release has.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    name : str
        The name of the fragment.
    entry : str
        Its entries.
    missing : list[str]
        The names that the release does not have.
    """
    repository = _repository(tmp_path / "repository", **{name: f"{_HEADER}{entry}\n"})
    repository.write_text("src/rigor_foundry/scanner.py", 'COMMANDS = ("scan",)\n')
    repository.write_text("tools/audit.py", "")
    repository.write_text("docs/newer.md", "new-command and newer\n")
    repository.commit("release")
    repository.git_command("tag", "v1.0.0")
    repository.write_text("src/rigor_foundry/newer.py", '"""new-command, scan-more"""\n')
    repository.commit("later")
    assert unreleased_reports(repository.root) == tuple(
        f"changelog.d/{name}: v1.0.0 has no {word}, so tell this where {word} is added"
        for word in missing
    )


def test_the_command_needs_the_tag_of_the_newest_release(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A copy without the tag cannot judge an entry about a change, and that is no pass.

    The commit of a release has no such entry left. It passes before its tag is made, or its
    hosted checks could never succeed, and the release waits for them.

    Parameters
    ----------
    tmp_path : Path
        Where the repository is.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    repository = _repository(tmp_path / "repository")
    root = ["--root", str(repository.root)]
    assert main(root) == 0
    assert main([*root, "--release", "1.0.0"]) == 0
    repository.write_text("changelog.d/+new.added.md", f"{_HEADER}- New.\n")
    repository.commit("an entry about nothing that a release has")
    assert main(root) == 0
    repository.write_text("changelog.d/+better.changed.md", f"{_HEADER}- Better.\n")
    repository.commit("an entry about a change")
    capsys.readouterr()
    assert main(root) == 1
    assert capsys.readouterr().err == (
        "the tag v1.0.0 of the newest release is not here; fetch it first\n"
    )
    repository.git_command("tag", "v1.0.0")
    assert main(root) == 0


def test_a_folder_that_is_no_repository_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command ends with 1 where nothing can be read.

    Parameters
    ----------
    tmp_path : Path
        The empty folder.
    capsys : pytest.CaptureFixture[str]
        Captures the messages.
    """
    assert main(["--root", str(tmp_path)]) == 1
    assert "pyproject.toml" in capsys.readouterr().err
