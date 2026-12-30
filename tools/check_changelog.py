# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — changes that no release has collected yet
"""Check the change fragments and that ``CHANGELOG.md`` belongs to the current version.

Each unreleased change is a file in ``changelog.d``; ``changelog.d/README.md`` says how to
write one. towncrier renders them here as a release would, without writing anything, so a
file of an unknown kind or a broken template is found with the change and not with the
release.

The newest section of ``CHANGELOG.md`` is the version of ``pyproject.toml``, so nobody can
write an entry past the fragments. With ``--release VERSION`` no fragment may be left either.
Without it, an entry about a change, a repair or a removal may not begin with a command or a
module that the newest release does not have: its readers never met the earlier state.
``--notes FILE`` writes the newest section as the text of the release on GitHub, or the first
sentence of each entry when the section is too long for that.

The patterns of the header and of the links, and the check for a release, come from the
fragment check of SYNAPSE CHANNEL and keep its licence.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from tools._repository import ROOT, RepositoryError, run, visible_files

FRAGMENTS: Final = "changelog.d"
_NAME: Final = re.compile(r"\+[a-z0-9]+(?:-[a-z0-9]+)*\.[a-z]+\.md")
# REUSE-IgnoreStart
_HEADER: Final = re.compile(
    r"<!--\nSPDX-License-Identifier: \S+\n[^\n]+\n"
    r"© Concepts 1996–20\d\d Miroslav Šotek\. All rights reserved\.\n"
    r"© Code 2020–20\d\d Miroslav Šotek\. All rights reserved\.\n"
    r"ORCID: 0009-0009-3560-0851\nContact: www\.anulum\.li \| protoscience@anulum\.li\n"
    r"[^\n]+ — [^\n]+\n-->\n\n"
)
# REUSE-IgnoreEnd
_LINK: Final = re.compile(r"\]\(\s*<?([^)\s>]+)|^ {0,3}\[[^\]]+\]:\s*<?([^\s>]+)", re.MULTILINE)
"""The target of a Markdown link, in the text or in a definition."""
_FULL_ADDRESS: Final = re.compile(r"(?:https?://|mailto:)")
_DRAFT: Final = ("build", "--draft", "--version=0.0.0", "--date=2000-01-01")
_NEXT_SECTION: Final = re.compile(r"(?<=\n)\n(?=## \[)")
_WRAPPED: Final = re.compile(r"(?<=\S)\n +(?!- )(?=\S)")
"""A line end inside a paragraph of a list entry, with the indentation of the next line."""
_NOTES_LIMIT: Final = 125_000
"""The characters that GitHub takes as the text of a release."""
_SENTENCE_END: Final = re.compile(r"`[^`]*`|([.:])(?:\s|$)")
"""The end of a sentence, or a piece of code, in which no sentence ends."""
_NAMED: Final = re.compile(r"\brigor ([a-z][\w-]*)|\brigor_foundry\.(\w+)|\btools\.(\w+)")
"""A command of the package, a module of it or a program of the repository."""
_ABOUT_A_RELEASE: Final = ("changed", "deprecated", "fixed", "removed")
"""The kinds of entries that speak of something that the reader already has."""
_SHORTENED: Final = (
    "GitHub does not take the whole text of this release. Here stands the first sentence of each "
    "entry; [the changelog](https://github.com/anulum/rigor-foundry/blob/v{}/CHANGELOG.md) has "
    "the rest."
)


def newest_section(root: Path = ROOT) -> str:
    """Return the newest section of the changelog with its heading.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository.

    Returns
    -------
    str
        Everything between the line where towncrier writes and the next section; empty when
        that line is not there exactly once.
    """
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    settings = project["tool"]["towncrier"]
    changelog = (root / settings["filename"]).read_text(encoding="utf-8")
    _, *parts = changelog.split(settings["start_string"])
    return _NEXT_SECTION.split(parts[0])[0] if len(parts) == 1 else ""


def _first_sentence(entry: str) -> str:
    """Return an entry up to the end of its first sentence, without its last sign."""
    ends = (found.start() for found in _SENTENCE_END.finditer(entry) if found[1])
    return entry[: next(ends, len(entry))]


def release_notes(section: str) -> str:
    """Return a section of the changelog as the text of a release on GitHub.

    Parameters
    ----------
    section : str
        The section with its heading, which the title of the release repeats.

    Returns
    -------
    str
        The entries with one line for each paragraph, because GitHub shows every line end
        of a release text as a line break. When GitHub would not take that text, each entry
        has its first sentence only, below a link to the whole section.
    """
    heading, _, entries = section.strip().partition("\n")
    text = _WRAPPED.sub(" ", entries.strip()) + "\n"
    if len(text) <= _NOTES_LIMIT:
        return text
    version = heading.partition("[")[2].partition("]")[0]
    short = [_SHORTENED.format(version)]
    for line in text.splitlines():
        if line.startswith("### "):
            short.append(f"\n{line}\n")
        elif line.startswith("- "):
            short.append(f"{_first_sentence(line)}.")
    return "\n".join(short) + "\n"


def release_tag(root: Path, version: str) -> str:
    """Return the tag of a release when this copy of the repository has it.

    Parameters
    ----------
    root : Path
        The repository.
    version : str
        The version of the release.

    Returns
    -------
    str
        The tag, or an empty text when it is not here.
    """
    tag = f"v{version}"
    found = run("git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}", cwd=root)
    return tag if found.returncode == 0 else ""


def unreleased_reports(root: Path = ROOT) -> tuple[str, ...]:
    """Return every entry that tells a change of something that no release has.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository.

    Returns
    -------
    tuple[str, ...]
        One report for each such name in the first sentence of an entry, or one that the tag
        of the newest release is missing here. Without an entry about a change no tag is
        needed: the commit of a release has collected them all, and its tag comes later.
    """
    told = [
        path
        for path in visible_files(root)
        if path.parent.as_posix() == FRAGMENTS and path.name.split(".")[-2] in _ABOUT_A_RELEASE
    ]
    if not told:
        return ()
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    version = project["project"]["version"]
    tag = release_tag(root, version)
    if not tag:
        return (f"the tag v{version} of the newest release is not here; fetch it first",)
    listed = run("git", "ls-tree", "-r", "--name-only", tag, "--", "src", "tools", cwd=root)
    modules = {Path(line).stem for line in listed.stdout.splitlines()}
    reports = []
    for path in told:
        text = _WRAPPED.sub(" ", (root / path).read_text(encoding="utf-8"))
        for name in _named_first(text):
            asked = run(
                *("git", "grep", "--quiet", "--word-regexp", "--fixed-strings"),
                *("-e", name, tag, "--", "src", "tools"),
                cwd=root,
            )
            if name not in modules and asked.returncode != 0:
                reports.append(f"{path}: {tag} has no {name}, so tell this where {name} is added")
    return tuple(reports)


def _named_first(text: str) -> list[str]:
    """Return the names of this product in the first sentence of each entry."""
    firsts = [_first_sentence(line) for line in text.splitlines() if line.startswith("- ")]
    return ["".join(names) for names in _NAMED.findall("\n".join(firsts))]


def fragment_reports(name: str, text: str, draft: str) -> list[str]:
    """Return why one fragment cannot be a part of a release.

    Parameters
    ----------
    name : str
        The file's name.
    text : str
        Its content.
    draft : str
        The section that towncrier makes of all fragments.

    Returns
    -------
    list[str]
        One report for each reason; empty for a good fragment.
    """
    header = _HEADER.match(text)
    entries = text[header.end() :] if header else text
    reports = []
    if not _NAME.fullmatch(name):
        reports.append("the name must be +<words-with-hyphens>.<kind>.md")
    if not header:
        reports.append("the header of seven lines and an empty line must come first")
    elif not entries.startswith("- "):
        reports.append("the entries must be a list")
    elif "```" in entries:
        reports.append("the text of a release joins the lines, so it cannot hold a code block")
    elif entries.strip() not in draft:
        reports.append("the release would not hold these entries as they are written")
    reports += [
        f"the link to {target} needs its full address, because a release moves the text"
        for target in (near or defined for near, defined in _LINK.findall(entries))
        if not _FULL_ADDRESS.match(target)
    ]
    return [f"{FRAGMENTS}/{name}: {report}" for report in reports]


def changelog_reports(root: Path = ROOT, *, release: str | None = None) -> tuple[str, ...]:
    """Return everything that a release would stumble over.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository.
    release : str | None, default=None
        The version that is being released; no fragment may be left for it.

    Returns
    -------
    tuple[str, ...]
        The reports; empty when the fragments and the changelog are in order.
    """
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    settings = project["tool"]["towncrier"]
    completed = run(sys.executable, "-m", "towncrier", *_DRAFT, f"--dir={root}", cwd=root)
    if completed.returncode != 0:
        return (f"towncrier cannot build a release: {completed.stderr.strip()}",)
    fragments = [
        path
        for path in visible_files(root)
        if path.parent.as_posix() == FRAGMENTS
        and path.name not in {*settings["ignore"], Path(settings["template"]).name}
    ]
    reports = [
        report
        for path in fragments
        for report in fragment_reports(
            path.name, (root / path).read_text(encoding="utf-8"), completed.stdout
        )
    ]
    if release and fragments:
        reports.append(f"{FRAGMENTS}: run towncrier build before the release of {release}")
    newest = newest_section(root)
    size = len(release_notes(newest if release else completed.stdout))
    if size > _NOTES_LIMIT:
        reports.append(
            f"the text of the release has {size} characters and GitHub takes {_NOTES_LIMIT}"
        )
    version = release or project["project"]["version"]
    if not newest.startswith(f"\n## [{version}] - "):
        reports.append(
            f"{settings['filename']}: the section of version {version} must come first after "
            "the one line where towncrier writes; an unreleased change belongs into a fragment"
        )
    return tuple(reports)


def main(argv: Sequence[str] | None = None) -> int:
    """Check the fragments and the changelog.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        ``[--root PATH] [--release VERSION] [--notes FILE]``; None reads the process
        arguments.

    Returns
    -------
    int
        0 when both are in order, 1 otherwise.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--release", metavar="VERSION")
    parser.add_argument("--notes", type=Path, metavar="FILE")
    arguments = parser.parse_args(argv)
    root = arguments.root.resolve()
    try:
        reports = changelog_reports(root, release=arguments.release)
        if not arguments.release:
            reports += unreleased_reports(root)
        if arguments.notes and not reports:
            arguments.notes.write_text(release_notes(newest_section(root)), encoding="utf-8")
    except (OSError, UnicodeError, RepositoryError) as error:
        print(error, file=sys.stderr)
        return 1
    for report in reports:
        print(report, file=sys.stderr)
    if reports:
        return 1
    print("The change fragments and CHANGELOG.md are ready for a release")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
