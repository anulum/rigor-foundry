# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Documentation of every release beside the site of main
"""Keep the documentation of every release beside the site of ``main``.

The site of ``main`` is the root of the branch ``gh-pages``. The pages of a release lie
under ``releases/vX.Y.Z/`` and never change again; ``releases/latest/`` leads to the newest
one. mike builds the pages and writes ``releases/versions.json``, from which the theme makes
its list of versions.

Two jobs do the work, so that no package of the documentation runs with a right to write:

- ``prepare`` builds the pages of a tag with mike on a local ``gh-pages`` and puts the new
  commits into a Git bundle. A tag that is there already gives no bundle.
- ``apply`` needs only Python and Git. It takes the bundle into a checkout of ``gh-pages``
  when that is still the state from which the bundle starts, and when the new commits
  change nothing but add this one release.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from tools.command_limit import COMMAND_SECONDS

BRANCH = "gh-pages"
FOLDER = "releases"
LATEST = "latest"
SITE = "https://anulum.github.io/rigor-foundry/"
BUNDLE = "archive.bundle"
RECORD = "archive.json"
MAX_DOCUMENT_BYTES = 262_144
_GIT = "/usr/bin/git"
_CANDIDATE = "refs/rigor/docs-candidate"
_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_COMMIT = re.compile(r"[0-9a-f]{40}")
_SPECIAL_MODES = frozenset({"120000", "160000"})
_CONFIGURATION = f"""\
INHERIT: mkdocs.yml
site_url: {SITE}{FOLDER}/
strict: true
extra:
  version:
    provider: mike
"""
_IDENTITY = {
    "GIT_CONFIG_COUNT": "2",
    "GIT_CONFIG_KEY_0": "user.name",
    "GIT_CONFIG_VALUE_0": "github-actions[bot]",
    "GIT_CONFIG_KEY_1": "user.email",
    "GIT_CONFIG_VALUE_1": "41898282+github-actions[bot]@users.noreply.github.com",
}


class ArchiveError(ValueError):
    """The documentation of a release cannot be added as it is."""


def _numbers(tag: str) -> tuple[int, ...]:
    """Return the three numbers of a release tag, refusing every other form."""
    match = _TAG.fullmatch(tag)
    if match is None:
        raise ArchiveError(f"{tag!r} is not a release tag vX.Y.Z")
    return tuple(map(int, match.groups()))


def _run(command: Sequence[str], folder: Path, **variables: str) -> str:
    """Run a program in a folder and return its output, refusing a failure."""
    completed = subprocess.run(
        list(command),
        cwd=folder,
        env={**os.environ, **variables},
        capture_output=True,
        text=True,
        timeout=COMMAND_SECONDS,
        check=False,
    )
    if completed.returncode != 0:
        name = Path(command[0]).name
        raise ArchiveError(f"{name} {command[1]} failed: {completed.stderr.strip()}")
    return completed.stdout


def _git(repository: Path, *arguments: str) -> str:
    """Return the output of one Git command in a repository."""
    return _run((_GIT, *arguments), repository)


def _commit(repository: Path, name: str) -> str:
    """Return the id of the commit that a name stands for."""
    return _git(repository, "rev-parse", "--verify", f"{name}^{{commit}}").strip()


def _entries(repository: Path, commit: str, path: str) -> dict[str, tuple[str, str]]:
    """Return the mode and the object of every entry of a folder; none when it is missing."""
    listing = _git(repository, "ls-tree", "-z", commit, f"{path}/")
    entries: dict[str, tuple[str, str]] = {}
    for line in listing.split("\0")[:-1]:
        facts, _, name = line.partition("\t")
        mode, _, identifier = facts.split(" ")
        entries[name.rpartition("/")[2]] = (mode, identifier)
    return entries


def _versions(text: str) -> dict[str, tuple[str, ...]]:
    """Return the aliases of every version in the list that mike keeps."""
    try:
        document = json.loads(text) if len(text) <= MAX_DOCUMENT_BYTES else None
    except (ValueError, RecursionError):
        document = None
    versions: dict[str, tuple[str, ...]] = {}
    for entry in document if isinstance(document, list) else [None]:
        match entry:
            case {"version": str(version), "aliases": list(aliases)} if version not in versions:
                _numbers(version)
                versions[version] = tuple(map(str, aliases))
            case _:
                raise ArchiveError(f"{FOLDER}/versions.json is not a list of versions")
    return versions


def archived(repository: Path, commit: str) -> dict[str, str]:
    """Return the releases whose documentation a commit of the site holds.

    Parameters
    ----------
    repository : Path
        A repository with the commit.
    commit : str
        A commit of the branch of the site.

    Returns
    -------
    dict[str, str]
        The tag of every release and the Git tree of its pages.

    Raises
    ------
    ArchiveError
        When the folders and the list of versions differ, or the newest release is not the
        one that ``latest`` leads to.
    """
    entries = _entries(repository, commit, FOLDER)
    if not entries:
        return {}
    if "versions.json" not in entries:
        raise ArchiveError(f"{FOLDER}/ has no versions.json")
    versions = _versions(_git(repository, "show", f"{commit}:{FOLDER}/versions.json"))
    files = {"versions.json", "index.html"}
    if set(entries) != {*versions, *files, LATEST}:
        raise ArchiveError(f"{FOLDER}/ and its versions.json do not name the same releases")
    newest = max(versions, key=_numbers)
    if {version: aliases for version, aliases in versions.items() if aliases} != {
        newest: (LATEST,)
    }:
        raise ArchiveError(f"{LATEST} does not lead to {newest}, the newest release")
    return {version: entries[version][1] for version in versions}


def verify(repository: Path, before: str, after: str, tag: str) -> None:
    """Refuse commits that do anything but add the documentation of one release.

    Parameters
    ----------
    repository : Path
        A repository with both commits.
    before : str
        The commit of the site so far.
    after : str
        The commit that would follow.
    tag : str
        The tag of the release.

    Raises
    ------
    ArchiveError
        When the second commit does not follow the first one, changes a page outside of
        the folder of the releases, changes or removes an earlier release, holds a symbolic
        link or a submodule, or does not add exactly this release.
    """
    if _git(repository, "merge-base", before, after).strip() != before:
        raise ArchiveError("the new commit does not follow the state of the site")
    outside = _git(
        repository, "diff", "--name-only", before, after, "--", ".", f":(exclude){FOLDER}"
    )
    if outside:
        raise ArchiveError(f"a page outside of {FOLDER}/ changes: {outside.splitlines()[0]}")
    listing = _git(repository, "ls-tree", "-r", "-z", after, f"{FOLDER}/")
    for line in listing.split("\0")[:-1]:
        if line.partition(" ")[0] in _SPECIAL_MODES:
            raise ArchiveError(f"a link in place of a page: {line.partition(chr(9))[2]}")
    earlier, later = archived(repository, before), archived(repository, after)
    if {name: tree for name, tree in later.items() if name != tag} != earlier:
        raise ArchiveError("the pages of another release change")
    if tag not in later or "index.html" not in _entries(repository, after, f"{FOLDER}/{tag}"):
        raise ArchiveError(f"the pages of {tag} are missing")


def _build(source: Path, tag: str, *, newest: bool, first: bool) -> None:
    """Let mike build the pages of a checked-out release and commit them to the branch."""
    configuration = source / "mkdocs-release.yml"
    configuration.write_text(_CONFIGURATION, encoding="utf-8")
    programs = Path(sys.executable).parent
    variables = {**_IDENTITY, "PATH": f"{programs}{os.pathsep}{os.environ['PATH']}"}
    where = ("-F", str(configuration), "-b", BRANCH, "--deploy-prefix", FOLDER)
    names = ("--update-aliases", tag, LATEST) if newest else (tag,)
    mike = str(programs / "mike")
    _run((mike, "deploy", *where, "--alias-type", "redirect", *names), source, **variables)
    if first:
        _run((mike, "set-default", *where, LATEST), source, **variables)


def prepare(repository: Path, tag: str, output: Path) -> bool:
    """Build the documentation of a release and bundle the commits that add it.

    Parameters
    ----------
    repository : Path
        A repository with the tag and a local branch of the site, which moves on.
    tag : str
        The tag of the release.
    output : Path
        A new folder for the bundle and its record.

    Returns
    -------
    bool
        Whether there is something to add; ``False`` when the release is there already.
    """
    number, before = _numbers(tag), _commit(repository, f"refs/heads/{BRANCH}")
    earlier = archived(repository, before)
    if tag in earlier:
        return False
    newest = all(number > _numbers(other) for other in earlier)
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / "source"
        _git(repository, "worktree", "add", "--detach", str(source), f"refs/tags/{tag}")
        try:
            _build(source, tag, newest=newest, first=not earlier)
        finally:
            _git(repository, "worktree", "remove", "--force", str(source))
    after = _commit(repository, f"refs/heads/{BRANCH}")
    verify(repository, before, after, tag)
    output.mkdir()
    bundle = str((output / BUNDLE).resolve())
    _git(repository, "bundle", "create", "--quiet", bundle, f"^{before}", f"refs/heads/{BRANCH}")
    record = {"tag": tag, "before": before, "after": after}
    (output / RECORD).write_text(json.dumps(record, sort_keys=True) + "\n", encoding="utf-8")
    return True


def _record(text: str) -> tuple[str, str, str]:
    """Return the tag and both commits that a record names."""
    document: object = json.loads(text)
    if isinstance(document, dict):
        tag, before, after = (str(document.get(name)) for name in ("tag", "before", "after"))
        if _COMMIT.fullmatch(before) and _COMMIT.fullmatch(after):
            _numbers(tag)
            return tag, before, after
    raise ArchiveError(f"{RECORD} does not name a tag and two commits")


def apply(site: Path, prepared: Path) -> str:
    """Take the prepared commits into a checkout of the site.

    Parameters
    ----------
    site : Path
        A checkout of the branch of the site.
    prepared : Path
        The folder that :func:`prepare` made.

    Returns
    -------
    str
        The new commit of the site.

    Raises
    ------
    ArchiveError
        When the site has moved on, the bundle holds another commit than its record says, or
        :func:`verify` refuses the change. The checkout then stays as it is.
    """
    tag, before, after = _record((prepared / RECORD).read_text(encoding="utf-8"))
    if _commit(site, "HEAD") != before:
        raise ArchiveError("the site has moved on since the pages were built; build them again")
    bundle = str((prepared / BUNDLE).resolve())
    try:
        _git(site, "fetch", "--no-tags", bundle, f"refs/heads/{BRANCH}:{_CANDIDATE}")
        if _commit(site, _CANDIDATE) != after:
            raise ArchiveError("the bundle holds another commit than its record says")
        verify(site, before, after, tag)
        _git(site, "merge", "--ff-only", after)
    finally:
        _git(site, "update-ref", "-d", _CANDIDATE)
    return after


def main(argv: Sequence[str] | None = None) -> int:
    """Prepare the documentation of a release, or take the prepared one in.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        The command-line arguments, or ``None`` for ``sys.argv``.

    Returns
    -------
    int
        0 when the command did its work, 1 when it refused. ``prepare`` leaves no folder when
        the release is there already.
    """
    parser = argparse.ArgumentParser(description="Keep the documentation of every release.")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("prepare", help="build the pages of a release into a bundle")
    build.add_argument("--repository", type=Path, default=Path(), help="with tag and branch")
    build.add_argument("--tag", required=True, help="the tag of the release, vX.Y.Z")
    build.add_argument("--output", type=Path, required=True, help="a new folder")
    take = commands.add_parser("apply", help="take a prepared bundle into the site")
    take.add_argument("--site", type=Path, required=True, help="a checkout of the site")
    take.add_argument("--prepared", type=Path, required=True, help="the folder of prepare")
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "apply":
            print(f"the site is at {apply(arguments.site, arguments.prepared)}")
        elif prepare(arguments.repository, arguments.tag, arguments.output):
            print(f"the documentation of {arguments.tag} is prepared")
        else:
            print(f"the documentation of {arguments.tag} is there already")
    except (OSError, ValueError, subprocess.TimeoutExpired) as fault:
        print(f"documentation refused: {fault}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
