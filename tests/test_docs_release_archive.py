# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the documentation of every release
"""Build the pages of real releases with mike and refuse every other change of the site."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT
from tools.docs_release_archive import (
    BUNDLE,
    FOLDER,
    RECORD,
    SITE,
    ArchiveError,
    apply,
    archived,
    main,
    prepare,
    verify,
)

Change = Callable[[GitRepository], None]


def _tool(*arguments: str | Path) -> subprocess.CompletedProcess[str]:
    """Run the command in the environment of ``requirements/ci.txt``, which has mike."""
    return subprocess.run(
        [os.environ["RIGOR_DOCUMENTATION_PYTHON"], "-m", "tools.docs_release_archive", *arguments],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": f"{ROOT / 'src'}{os.pathsep}{ROOT}"},
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )


def _versions(*tags: str) -> str:
    """Return the list of versions as mike writes it; the first tag is the newest."""
    return json.dumps(
        [
            {"version": tag, "title": tag, "aliases": ["latest"] if tag == tags[0] else []}
            for tag in tags
        ]
    )


def _site(path: Path, *tags: str) -> GitRepository:
    """Return a site of ``main`` that holds the pages of some releases."""
    site = GitRepository.create(path)
    site.git_command("checkout", "-q", "-b", "gh-pages")
    site.write_text("index.html", "main\n")
    if tags:
        _add(site, *tags)
    site.commit()
    return site


def _add(site: GitRepository, *tags: str) -> None:
    """Write the folder of the releases for some tags, the newest one first."""
    for tag in tags:
        site.write_text(f"{FOLDER}/{tag}/index.html", f"pages of {tag}\n")
    site.write_text(f"{FOLDER}/latest/index.html", f"to {tags[0]}\n")
    site.write_text(f"{FOLDER}/index.html", "to latest\n")
    site.write_text(f"{FOLDER}/versions.json", _versions(*tags))


def test_each_release_keeps_its_pages_and_the_newest_one_is_latest(tmp_path: Path) -> None:
    """Three releases out of order, built by mike and taken into the site one by one."""
    source = GitRepository.create(tmp_path / "source")
    source.write_text("mkdocs.yml", "site_name: Demo\nnav:\n  - Home: index.md\n")
    for tag in ("v1.1.0", "v1.1.1", "v1.2.0"):
        source.write_text("docs/index.md", f"# Pages of {tag}\n")
        source.commit()
        source.git_command("tag", tag)
    source.git_command("checkout", "-q", "--orphan", "gh-pages")
    source.git_command("rm", "-r", "-q", "--force", ".")
    # The workflow writes this file with every site of main; mike would add a missing one.
    source.write_text(".nojekyll", "")
    source.write_text("index.html", "main\n")
    source.commit()
    source.git_command("checkout", "-q", "--detach", "v1.2.0")
    site = _clone(source, tmp_path / "site").root
    seen: dict[str, str] = {}
    for tag, latest in (("v1.1.0", "v1.1.0"), ("v1.2.0", "v1.2.0"), ("v1.1.1", "v1.2.0")):
        output = tmp_path / tag
        built = _tool("prepare", "--repository", source.root, "--tag", tag, "--output", output)
        assert (built.returncode, built.stderr) == (0, "")
        commit = apply(site, output)
        assert archived(site, commit).items() >= seen.items()
        seen = archived(site, commit)
        page = (site / FOLDER / tag / "index.html").read_text(encoding="utf-8")
        assert f"Pages of {tag}" in page
        assert f'<link rel="canonical" href="{SITE}{FOLDER}/' in page
        assert latest in (site / FOLDER / "latest" / "index.html").read_text(encoding="utf-8")
    assert set(seen) == {"v1.1.0", "v1.1.1", "v1.2.0"}
    assert (site / "index.html").read_text(encoding="utf-8") == "main\n"
    again = _tool(
        *("prepare", "--repository", source.root, "--tag", "v1.1.0"),
        *("--output", tmp_path / "again"),
    )
    assert (again.returncode, again.stdout) == (
        0,
        "the documentation of v1.1.0 is there already\n",
    )
    assert not (tmp_path / "again").exists()
    assert source.git_command("worktree", "list", "--porcelain").stdout.count("worktree ") == 1


def test_a_page_that_mkdocs_refuses_stops_the_release(tmp_path: Path) -> None:
    """A broken link is an error here as it is for the site of ``main``."""
    source = GitRepository.create(tmp_path / "source")
    source.write_text("mkdocs.yml", "site_name: Demo\n")
    source.write_text("docs/index.md", "[nowhere](missing.md)\n")
    source.commit()
    source.git_command("tag", "v1.1.0")
    source.git_command("branch", "gh-pages")
    output = tmp_path / "out"
    built = _tool("prepare", "--repository", source.root, "--tag", "v1.1.0", "--output", output)
    assert built.returncode == 1
    assert "documentation refused: mike deploy failed:" in built.stderr
    assert "missing.md" in built.stderr
    assert not output.exists()
    assert source.git_command("worktree", "list", "--porcelain").stdout.count("worktree ") == 1


def test_pages_beside_those_of_the_release_stop_it(tmp_path: Path) -> None:
    """The tool that builds the pages adds a missing ``.nojekyll``, which is no page of a release."""
    source = GitRepository.create(tmp_path / "source")
    source.write_text("mkdocs.yml", "site_name: Demo\n")
    source.write_text("docs/index.md", "# Home\n")
    source.commit()
    source.git_command("tag", "v1.1.0")
    source.git_command("branch", "gh-pages")
    output = tmp_path / "out"
    built = _tool("prepare", "--repository", source.root, "--tag", "v1.1.0", "--output", output)
    assert (built.returncode, output.exists()) == (1, False)
    assert "refused: a page outside of releases/ changes: .nojekyll" in built.stderr


def _new_release(site: GitRepository) -> None:
    _add(site, "v1.1.0", "v1.0.0")


@pytest.mark.parametrize(
    ("earlier", "tag"),
    [("v1.0.0", "v1.1.0"), ("v1.9.0", "v1.10.0")],
    ids=["next", "by-number"],
)
def test_the_change_that_adds_one_release_is_accepted(
    tmp_path: Path, earlier: str, tag: str
) -> None:
    """The control for every refusal below; the newest release is found by its numbers."""
    site = _site(tmp_path / "site", earlier)
    before = site.git_command("rev-parse", "HEAD").stdout.strip()
    _add(site, tag, earlier)
    verify(site.root, before, site.commit(), tag)


def _outside(site: GitRepository) -> None:
    _new_release(site)
    site.write_text("index.html", "other\n")


def _changed(site: GitRepository) -> None:
    _new_release(site)
    site.write_text(f"{FOLDER}/v1.0.0/index.html", "other\n")


def _removed(site: GitRepository) -> None:
    _add(site, "v1.1.0")
    site.git_command("rm", "-r", "-q", f"{FOLDER}/v1.0.0")


def _two(site: GitRepository) -> None:
    _add(site, "v1.2.0", "v1.1.0", "v1.0.0")


def _link(site: GitRepository) -> None:
    _new_release(site)
    site.symlink(f"{FOLDER}/v1.1.0/other.html", "index.html")


def _submodule(site: GitRepository) -> None:
    _new_release(site)
    commit = site.git_command("rev-parse", "HEAD").stdout.strip()
    (site.root / FOLDER / "v1.1.0" / "part").mkdir()
    entry = f"160000,{commit},{FOLDER}/v1.1.0/part"
    site.git_command("update-index", "--add", "--cacheinfo", entry)


def _without_page(site: GitRepository) -> None:
    _new_release(site)
    (site.root / FOLDER / "v1.1.0" / "index.html").rename(
        site.root / FOLDER / "v1.1.0" / "home.html"
    )


def _unlisted(site: GitRepository) -> None:
    _new_release(site)
    site.write_text(f"{FOLDER}/versions.json", _versions("v1.0.0"))


def _without_folder(site: GitRepository) -> None:
    _new_release(site)
    site.write_text(f"{FOLDER}/versions.json", _versions("v1.1.0", "v1.0.0", "v0.9.0"))


def _unnamed_folder(site: GitRepository) -> None:
    _new_release(site)
    site.write_text(f"{FOLDER}/next/index.html", "next\n")


def _wrong_latest(site: GitRepository) -> None:
    _new_release(site)
    site.write_text(f"{FOLDER}/versions.json", _versions("v1.0.0", "v1.1.0"))


def _another_release(site: GitRepository) -> None:
    _add(site, "v1.3.0", "v1.0.0")


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (_outside, "a page outside of releases/ changes: index.html"),
        (_changed, "the pages of another release change"),
        (_removed, "the pages of another release change"),
        (_two, "the pages of another release change"),
        (_another_release, "the pages of another release change"),
        (_link, "a link in place of a page: releases/v1.1.0/other.html"),
        (_submodule, "a link in place of a page: releases/v1.1.0/part"),
        (_without_page, "the pages of v1.1.0 are missing"),
        (_unlisted, "do not name the same releases"),
        (_without_folder, "do not name the same releases"),
        (_unnamed_folder, "do not name the same releases"),
        (_wrong_latest, "latest does not lead to v1.1.0, the newest release"),
    ],
)
def test_any_other_change_of_the_site_is_refused(
    tmp_path: Path, change: Change, reason: str
) -> None:
    """The pages come from a job that ran foreign packages, so nothing is taken on trust."""
    site = _site(tmp_path / "site", "v1.0.0")
    before = site.git_command("rev-parse", "HEAD").stdout.strip()
    change(site)
    with pytest.raises(ArchiveError) as refusal:
        verify(site.root, before, site.commit(), "v1.1.0")
    assert reason in str(refusal.value)


def test_a_rewritten_site_and_a_release_without_pages_are_refused(tmp_path: Path) -> None:
    """The history of the site only grows, and the change must hold the release."""
    site = _site(tmp_path / "site", "v1.0.0")
    first = site.git_command("rev-parse", "HEAD").stdout.strip()
    site.write_text("index.html", "newer\n")
    second = site.commit()
    with pytest.raises(ArchiveError, match="does not follow the state of the site"):
        verify(site.root, second, first, "v1.1.0")
    with pytest.raises(ArchiveError, match=r"the pages of v1\.1\.0 are missing"):
        verify(site.root, first, first, "v1.1.0")


@pytest.mark.parametrize(
    "listed",
    [
        "{}",
        "[",
        "[" * 100_000,
        '["v1.0.0"]',
        '[{"version": "v1.0.0"}]',
        '[{"version": "v1.0.0", "aliases": "latest"}]',
        '[{"version": "v1.0.0", "aliases": []}, {"version": "v1.0.0", "aliases": []}]',
        json.dumps([{"version": "v1.0.0", "title": "x" * 262_144, "aliases": ["latest"]}]),
    ],
)
def test_a_list_that_is_none_is_refused(tmp_path: Path, listed: str) -> None:
    """The list is read from the site, so a damaged one ends with a reason."""
    site = _site(tmp_path / "site", "v1.0.0")
    site.write_text(f"{FOLDER}/versions.json", listed)
    with pytest.raises(ArchiveError, match="is not a list of versions"):
        archived(site.root, site.commit())


def test_a_folder_without_its_list_and_a_strange_version_are_refused(tmp_path: Path) -> None:
    """Both would let the theme show a release that nobody made."""
    site = _site(tmp_path / "site", "v1.0.0")
    site.write_text(f"{FOLDER}/versions.json", _versions("newest"))
    with pytest.raises(ArchiveError, match=r"'newest' is not a release tag vX\.Y\.Z"):
        archived(site.root, site.commit())
    site.git_command("rm", "-q", f"{FOLDER}/versions.json")
    with pytest.raises(ArchiveError, match=r"releases/ has no versions\.json"):
        archived(site.root, site.commit())


def _clone(source: GitRepository, path: Path) -> GitRepository:
    """Return a checkout of the site such as the second job has, with its last commit only."""
    source.git_command(
        *("clone", "-q", "--depth", "1", "--branch", "gh-pages"), source.root.as_uri(), str(path)
    )
    return replace(source, root=path)


def _prepared(tmp_path: Path) -> tuple[GitRepository, Path]:
    """Return a clone of a site and a bundle with one more release, made without mike."""
    site = _site(tmp_path / "site", "v1.0.0")
    clone = _clone(site, tmp_path / "clone")
    before = site.git_command("rev-parse", "HEAD").stdout.strip()
    _new_release(site)
    after = site.commit()
    folder = tmp_path / "prepared"
    folder.mkdir()
    site.git_command("bundle", "create", "-q", str(folder / BUNDLE), f"^{before}", "gh-pages")
    record = {"tag": "v1.1.0", "before": before, "after": after}
    (folder / RECORD).write_text(json.dumps(record), encoding="utf-8")
    return clone, folder


def _references(repository: GitRepository) -> str:
    """Return every reference of a repository with its commit."""
    return repository.git_command("for-each-ref").stdout


def test_the_command_takes_a_bundle_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The second time the site has moved on, and the refusal says what to do."""
    clone, folder = _prepared(tmp_path)
    command = ["apply", "--site", str(clone.root), "--prepared", str(folder)]
    # The job with a right to write installs nothing, so the tool needs no other package.
    taken = subprocess.run(
        [sys.executable, "-S", "-m", "tools.docs_release_archive", *command],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    after = json.loads((folder / RECORD).read_text(encoding="utf-8"))["after"]
    assert (taken.returncode, taken.stdout) == (0, f"the site is at {after}\n")
    assert clone.git_command("rev-parse", "gh-pages").stdout.strip() == after
    assert main(command) == 1
    assert "the site has moved on since the pages were built" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        ({"after": "0" * 40}, "the bundle holds another commit than its record says"),
        ({"after": "main"}, "does not name a tag and two commits"),
        ({"before": "HEAD"}, "does not name a tag and two commits"),
        ({"tag": 1}, "'1' is not a release tag vX.Y.Z"),
        ({"tag": "1.1.0"}, "'1.1.0' is not a release tag vX.Y.Z"),
        ({"tag": "v1.1.0rc1"}, "'v1.1.0rc1' is not a release tag vX.Y.Z"),
        ({"tag": "v1.2.0"}, "the pages of another release change"),
    ],
)
def test_a_bundle_that_differs_from_its_record_is_refused(
    tmp_path: Path, record: dict[str, object], reason: str
) -> None:
    """The site stays as it is, and no reference of the bundle is left behind."""
    clone, folder = _prepared(tmp_path)
    before = _references(clone)
    named = json.loads((folder / RECORD).read_text(encoding="utf-8")) | record
    (folder / RECORD).write_text(json.dumps(named), encoding="utf-8")
    with pytest.raises(ArchiveError) as refusal:
        apply(clone.root, folder)
    assert reason in str(refusal.value)
    assert _references(clone) == before


def test_a_record_that_is_no_object_is_refused(tmp_path: Path) -> None:
    """A list has no names, so it cannot say which release the bundle holds."""
    clone, folder = _prepared(tmp_path)
    (folder / RECORD).write_text("[]", encoding="utf-8")
    with pytest.raises(ArchiveError, match="does not name a tag and two commits"):
        apply(clone.root, folder)


def test_a_missing_tag_or_branch_is_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """What Git says about the missing name reaches the reader."""
    site = _site(tmp_path / "site")
    with pytest.raises(ArchiveError, match=r"git worktree failed: .*v1\.1\.0"):
        prepare(site.root, "v1.1.0", tmp_path / "out")
    site.git_command("branch", "-m", "other")
    output = str(tmp_path / "out")
    command = ["prepare", "--repository", str(site.root), "--tag", "v1.1.0", "--output", output]
    assert main(command) == 1
    assert "documentation refused: git rev-parse failed:" in capsys.readouterr().err
