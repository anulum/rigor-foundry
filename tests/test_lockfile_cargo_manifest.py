# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Cargo manifest path witnesses
"""Witness the path crates read from the manifests Cargo 1.83.0 and 1.100.0 locked.

See cargo-1.100.0-paths/GENERATED_BY.txt and its verdicts: Cargo's own member list is ``a``, ``b``
and ``inrepo``. Every other case is one recorded edit of those manifests, written out in the test.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from lockfile_repository_support import fixture_text

from rigor_foundry.lockfile_cargo_manifest import CargoPaths, PathCrate, PathMatch, cargo_paths

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "lockfiles" / "cargo-1.100.0-paths"
FILES = {
    "Cargo.toml": "Cargo.toml",
    "crates/a/Cargo.toml": "crates-a-Cargo.toml",
    "crates/b/Cargo.toml": "crates-b-Cargo.toml",
    "vendor/inrepo/Cargo.toml": "vendor-inrepo-Cargo.toml",
    "vendor/ryu/Cargo.toml": "vendor-ryu-Cargo.toml",
}
UNCERTAIN = "<uncertain>"
# b0f9's TU11-1 shape: FIFO reaches ws/y from the non-member shared/x before the member ws/z.
UPGRADE = {
    "ws/Cargo.toml": '[workspace]\nmembers = ["m1", "m2"]\n',
    "ws/m1/Cargo.toml": '[package]\nname = "m1"\nversion = "0.1.0"\n\n[dependencies]\nx = { path = "../../shared/x" }\n',
    "ws/m2/Cargo.toml": '[package]\nname = "m2"\nversion = "0.1.0"\n\n[dependencies]\nz = { path = "../z" }\n',
    "shared/x/Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\ny = { path = "../../ws/y" }\n',
    "ws/z/Cargo.toml": '[package]\nname = "z"\nversion = "0.1.0"\n\n[dependencies]\ny = { path = "../y" }\n',
    "ws/y/Cargo.toml": '[package]\nname = "y"\nversion = "0.1.0"\n',
}


def _workspace(prefix: str = "") -> dict[str, str]:
    """Return the real workspace's manifests by repository path, under ``prefix``."""
    return {
        f"{prefix}{path}": fixture_text(FIXTURE / f"{name}.gz") for path, name in FILES.items()
    }


def _paths(files: dict[str, str], root: str = "") -> CargoPaths:
    """Read the workspace from a map of tracked texts; ``UNCERTAIN`` marks an unreadable file."""

    def read(path: str) -> tuple[bool, str | None]:
        text = files.get(path)
        return (text != UNCERTAIN, None if text == UNCERTAIN else text)

    return cargo_paths(root, read, frozenset(files))


def _edit(files: dict[str, str], path: str, old: str, new: str) -> dict[str, str]:
    """Return the manifests with exactly one recorded edit of one file."""
    assert files[path].count(old) == 1, (path, old)
    return {**files, path: files[path].replace(old, new)}


def _summary(paths: CargoPaths) -> list[tuple[str, str, str | None, bool]]:
    """Return every crate as directory, name, version and membership."""
    return [(crate.directory, crate.name, crate.version, crate.member) for crate in paths.crates]


def test_the_real_workspace_reaches_every_path_crate_and_cargo_s_member_list() -> None:
    """Members a and b, inrepo joining as a path dependency under the root, and outside not."""
    paths = _paths(_workspace())
    assert paths.certain
    assert _summary(paths) == [
        ("../outside-crate", "outside", None, False),
        ("crates/a", "a", "0.1.0", True),
        ("crates/b", "b", "0.1.0", True),
        ("vendor/inrepo", "inrepo", "0.1.0", True),
        ("vendor/ryu", "ryu", "1.0.99", False),
    ]
    assert paths.members == {"crates/a", "crates/b", "vendor/inrepo"}
    members = (FIXTURE / "verdict-members.txt").read_text(encoding="utf-8").splitlines()
    assert [line.split()[2].removesuffix("/Cargo.toml") for line in members[2:]] == sorted(
        paths.members
    )


@pytest.mark.parametrize(
    ("name", "version", "expected"),
    [
        ("a", "0.1.0", PathMatch("local", ("crates/a",), True)),
        ("ryu", "1.0.99", PathMatch("local", ("vendor/ryu",), False)),
        ("outside", "0.1.0", PathMatch("escape", ("../outside-crate",))),
        ("outside", "9.9.9", PathMatch("escape", ("../outside-crate",))),
        ("itoa", "1.0.11", PathMatch("unmatched")),
        ("a", "0.2.0", PathMatch("unmatched")),
    ],
)
def test_entries_match_by_name_and_version(name: str, version: str, expected: PathMatch) -> None:
    """A crate outside the repository is known only by name, so any version of it escapes.

    Parameters
    ----------
    name : str
        The entry's name.
    version : str
        The entry's version.
    expected : PathMatch
        The match.
    """
    assert _paths(_workspace()).match(name, version) == expected


def test_a_lockfile_in_a_subdirectory_reads_paths_from_there() -> None:
    """Under ws/, the outside crate lands inside the repository: a path crate, but not a member."""
    files = _workspace("ws/")
    files["outside-crate/Cargo.toml"] = '[package]\nname = "outside"\nversion = "0.1.0"\n'
    paths = _paths(files, "ws")
    assert paths.certain
    assert _summary(paths) == [
        ("outside-crate", "outside", "0.1.0", False),
        ("ws/crates/a", "a", "0.1.0", True),
        ("ws/crates/b", "b", "0.1.0", True),
        ("ws/vendor/inrepo", "inrepo", "0.1.0", True),
        ("ws/vendor/ryu", "ryu", "1.0.99", False),
    ]
    assert paths.match("outside", "0.1.0") == PathMatch("local", ("outside-crate",), False)


@pytest.mark.parametrize(
    ("old", "new", "members"),
    [
        # A member glob expands over the tracked directories.
        ('members = ["crates/a", "crates/b"]', 'members = ["crates/*"]', None),
        ('members = ["crates/a", "crates/b"]', 'members = ["**/a", "crates/b"]', None),
        # exclude keeps a path dependency out of the workspace, unless members names it.
        (
            'members = ["crates/a", "crates/b"]',
            'members = ["crates/a", "crates/b"]\nexclude = ["vendor"]',
            {"crates/a", "crates/b"},
        ),
        (
            'members = ["crates/a", "crates/b"]',
            'members = ["crates/a", "crates/b", "vendor/inrepo"]\nexclude = ["vendor"]',
            None,
        ),
        # A glob member is still excluded: the exemption compares the raw members strings.
        (
            'members = ["crates/a", "crates/b"]',
            'members = ["crates/*"]\nexclude = ["crates/b"]',
            {"crates/a", "vendor/inrepo"},
        ),
        # A prefix only matches whole components.
        (
            'members = ["crates/a", "crates/b"]',
            'members = ["crates/a", "crates/b"]\nexclude = ["vend"]',
            None,
        ),
    ],
)
def test_members_follow_globs_and_exclude_as_cargo_applies_them(
    old: str, new: str, members: set[str] | None
) -> None:
    """``is_excluded``: excluded by a whole-component prefix, unless ``members`` names it.

    Parameters
    ----------
    old : str
        The root manifest's text replaced.
    new : str
        The recorded edit.
    members : set[str] | None
        The members, or ``None`` for Cargo's real list.
    """
    paths = _paths(_edit(_workspace(), "Cargo.toml", old, new))
    assert paths.certain
    assert paths.members == (members or {"crates/a", "crates/b", "vendor/inrepo"})


@pytest.mark.parametrize(
    ("glob", "found"),
    [
        ("/".join(["**"] * 12 + ["crate"]), True),
        ("/".join(["**", "deep"] * 12 + ["**", "crate"]), True),
        ("/".join(["**", "deep"] * 24 + ["**", "crate"]), True),
        ("/".join(["**", "deep"] * 25 + ["**", "crate"]), False),
        ("/".join(["**"] * 12 + ["other"]), False),
        ("/".join(["**"] * 12), None),
        ("/".join(["?eep"] * 24 + ["cr*"]), True),
        ("/".join(["?eep"] * 23 + ["cr*"]), False),
        ("/".join(["?eep"] * 24 + ["cr*", "*"]), False),
    ],
)
def test_a_glob_with_many_double_stars_is_answered_at_once(glob: str, found: bool | None) -> None:
    """The time grows with the length of the glob and of the path, not with their combinations.

    Parameters
    ----------
    glob : str
        What the workspace names as its members.
    found : bool | None
        Whether the crate in the deep folder is one of them. ``None`` when the glob also takes
        folders without a manifest, which leaves the result uncertain.
    """
    folder = "/".join(["deep"] * 24 + ["crate"])
    paths = _paths(
        {
            "Cargo.toml": f'[workspace]\nmembers = ["{glob}"]\n',
            f"{folder}/Cargo.toml": '[package]\nname = "crate"\nversion = "0.1.0"\n',
        }
    )
    assert paths.certain == (found is not None)
    assert paths.members == ({folder} if found is not False else set())


def test_a_nested_crate_under_an_explicit_member_stays_a_member_despite_exclude() -> None:
    """``is_excluded`` exempts any path that a ``members`` entry is a prefix of, as Cargo does."""
    files = _edit(
        _workspace(),
        "Cargo.toml",
        'members = ["crates/a", "crates/b"]',
        'members = ["crates/a", "crates/b"]\nexclude = ["crates/a/sub"]',
    )
    files = _edit(
        files,
        "crates/a/Cargo.toml",
        'b = { path = "../b" }',
        'b = { path = "../b" }\nsub = { path = "sub" }',
    )
    files["crates/a/sub/Cargo.toml"] = '[package]\nname = "sub"\nversion = "0.1.0"\n'
    paths = _paths(files)
    assert "crates/a/sub" in paths.members


def test_a_renamed_dependency_outside_the_repository_is_known_by_its_package() -> None:
    """Its manifest cannot be read, so the escape is matched by ``package``, not by the key."""
    files = _edit(
        _workspace(),
        "crates/a/Cargo.toml",
        'itoa = "=1.0.11"',
        'itoa = "=1.0.11"\nalias = { path = "../../../elsewhere", package = "realname" }',
    )
    paths = _paths(files)
    assert paths.match("realname", "3.0.0") == PathMatch("escape", ("../elsewhere",))
    assert paths.match("alias", "3.0.0") == PathMatch("unmatched")


def test_a_crate_reached_first_from_a_non_member_is_upgraded_when_a_member_reaches_it() -> None:
    """find_path_deps makes y a member through z, whatever reached it first."""
    paths = _paths(UPGRADE, "ws")
    assert _summary(paths) == [
        ("shared/x", "x", "0.1.0", False),
        ("ws/m1", "m1", "0.1.0", True),
        ("ws/m2", "m2", "0.1.0", True),
        ("ws/y", "y", "0.1.0", True),
        ("ws/z", "z", "0.1.0", True),
    ]
    assert paths.match("y", "0.1.0") == PathMatch("local", ("ws/y",), True)


def test_every_dependency_form_is_followed() -> None:
    """Inherited, renamed, target-specific, dev and build path dependencies all reach their crate."""
    files = _edit(
        _workspace(),
        "Cargo.toml",
        "[patch.crates-io]",
        '[workspace.dependencies]\nshared = { path = "libs/shared" }\nserde = "1"\n\n'
        '[workspace.package]\nversion = "2.0.0"\n\n[patch.crates-io]',
    )
    files = _edit(
        files,
        "crates/b/Cargo.toml",
        'itoa = "=1.0.11"\n',
        'itoa = "=1.0.11"\nshared = { workspace = true }\nserde = { workspace = true }\nalias = { path = "../../libs/real", package = "real" }\n\n'
        "[target.'cfg(unix)'.dependencies]\nunixonly = { path = \"../../libs/unixonly\" }\n\n"
        '[dev-dependencies]\ndevonly = { path = "../../libs/devonly" }\n\n'
        '[build-dependencies]\nbuildonly = { path = "../../libs/buildonly" }\n',
    )
    for name in ("shared", "real", "unixonly", "devonly", "buildonly"):
        version = "version.workspace = true" if name == "shared" else ""
        files[f"libs/{name}/Cargo.toml"] = f'[package]\nname = "{name}"\n{version}\n'
    paths = _paths(files)
    libs = [crate for crate in _summary(paths) if crate[0].startswith("libs/")]
    assert libs == [
        ("libs/buildonly", "buildonly", "0.0.0", True),
        ("libs/devonly", "devonly", "0.0.0", True),
        ("libs/real", "real", "0.0.0", True),
        ("libs/shared", "shared", "2.0.0", True),
        ("libs/unixonly", "unixonly", "0.0.0", True),
    ]
    assert paths.match("real", "0.0.0").kind == "local"
    assert paths.match("alias", "0.0.0").kind == "unmatched"


def test_replace_and_config_patches_are_path_crates_that_are_not_members() -> None:
    """[replace] in the root, and [patch] in a tracked .cargo/config.toml at or above it."""
    files = _edit(
        _workspace("ws/"),
        "ws/Cargo.toml",
        "[patch.crates-io]",
        '[replace]\n"itoa:1.0.11" = { path = "vendor/itoa" }\n\n[patch.crates-io]',
    )
    files["ws/vendor/itoa/Cargo.toml"] = '[package]\nname = "itoa"\nversion = "1.0.11"\n'
    files[".cargo/config.toml"] = '[patch.crates-io]\nserde = { path = "forks/serde" }\n'
    files["forks/serde/Cargo.toml"] = '[package]\nname = "serde"\nversion = "1.0.0"\n'
    paths = _paths(files, "ws")
    assert ("ws/vendor/itoa", "itoa", "1.0.11", False) in _summary(paths)
    assert ("forks/serde", "serde", "1.0.0", False) in _summary(paths)
    assert paths.match("serde", "1.0.0") == PathMatch("local", ("forks/serde",), False)


def test_two_crates_with_one_name_and_version_are_ambiguous_and_an_escaping_one_decides() -> None:
    """A member and a vendored copy: the lockfile cannot say which; one outside is enough to judge."""
    files = _edit(
        _workspace(),
        "Cargo.toml",
        "[patch.crates-io]",
        '[patch.crates-io]\nb = { path = "vendor/b" }',
    )
    files["vendor/b/Cargo.toml"] = '[package]\nname = "b"\nversion = "0.1.0"\n'
    assert _paths(files).match("b", "0.1.0") == PathMatch("ambiguous", ("crates/b", "vendor/b"))
    outside = _edit(
        _workspace(),
        "Cargo.toml",
        "[patch.crates-io]",
        '[patch.crates-io]\nb = { path = "../elsewhere/b" }',
    )
    assert _paths(outside).match("b", "0.1.0") == PathMatch(
        "escape", ("../elsewhere/b", "crates/b")
    )


@pytest.mark.parametrize(
    "change",
    [
        {"crates/b/Cargo.toml": UNCERTAIN},
        {"crates/b/Cargo.toml": "[package\n"},
        {"vendor/inrepo/Cargo.toml": '[package]\nversion = "0.1.0"\n'},
        {"Cargo.toml": UNCERTAIN},
    ],
)
def test_an_unreadable_manifest_makes_unmatched_entries_uncertain(change: dict[str, str]) -> None:
    """Untracked, unparseable or nameless manifests on a path decide nothing (Q4).

    Parameters
    ----------
    change : dict[str, str]
        The recorded change to the tracked manifests.
    """
    paths = _paths({**_workspace(), **change})
    assert not paths.certain
    assert paths.match("itoa", "1.0.11") == PathMatch("uncertain")


def test_a_missing_manifest_on_a_path_or_a_glob_match_without_one_is_uncertain() -> None:
    """Cargo fails on a member or path dependency without Cargo.toml, so nothing is decided."""
    files = _workspace()
    del files["vendor/inrepo/Cargo.toml"]
    assert not _paths(files).certain
    globbed = _edit(_workspace(), "Cargo.toml", '"crates/a", "crates/b"', '"crates/*", "docs/*"')
    globbed["docs/guide/README.md"] = "guide\n"
    assert not _paths(globbed).certain


@pytest.mark.parametrize(
    ("change", "certain", "intact"),
    [
        # Git patches and replacements, and an inherited dependency without a path, add no crate.
        (
            (
                "Cargo.toml",
                "[patch.crates-io]",
                '[workspace.dependencies]\nserde = "1"\n\n[replace]\n'
                '"itoa:1.0.11" = { git = "https://example.invalid/itoa" }\n\n'
                '[patch.crates-io]\nitoa = { git = "https://example.invalid/itoa" }',
            ),
            True,
            True,
        ),
        # An unparseable or untracked Cargo configuration, which Cargo would read or refuse.
        ((".cargo/config.toml", None, "[patch\n"), False, True),
        ((".cargo/config", None, UNCERTAIN), False, True),
        # A member named only by a path outside the repository, and a malformed members list.
        (
            ("Cargo.toml", '"crates/a", "crates/b"', '"crates/a", "crates/b", "../sibling"'),
            False,
            True,
        ),
        (
            ("Cargo.toml", 'members = ["crates/a", "crates/b"]', 'members = "crates/a"'),
            False,
            False,
        ),
        (
            ("Cargo.toml", 'members = ["crates/a", "crates/b"]', 'members = ["crates/a", 2]'),
            False,
            False,
        ),
    ],
)
def test_what_adds_no_crate_and_what_makes_the_walk_uncertain(
    change: tuple[str, str | None, str], certain: bool, intact: bool
) -> None:
    """The real crates stay; only what Cargo would fail on, or what cannot be read, is uncertain.

    Parameters
    ----------
    change : tuple[str, str | None, str]
        The file, the text replaced (``None`` to add the file) and the new text.
    certain : bool
        Whether every manifest is still read with certainty.
    intact : bool
        Whether the members are still read; a malformed list leaves only the patch crate.
    """
    path, old, new = change
    files = _workspace() if old is None else _edit(_workspace(), path, old, new)
    if old is None:
        files[path] = new
    paths = _paths(files)
    assert paths.certain is certain
    names = ["outside", "a", "b", "inrepo", "ryu"] if intact else ["ryu"]
    assert [crate.name for crate in paths.crates] == names


def test_an_absolute_path_escapes_and_a_crate_reached_twice_is_recorded_once() -> None:
    """A patch to /srv escapes; b also depending on outside leaves one outside crate."""
    files = _edit(
        _workspace(),
        "Cargo.toml",
        "[patch.crates-io]",
        '[patch.crates-io]\nitoa = { path = "/srv/itoa" }',
    )
    files = _edit(
        files,
        "crates/b/Cargo.toml",
        'itoa = "=1.0.11"',
        'itoa = "=1.0.11"\noutside = { path = "../../../outside-crate" }',
    )
    paths = _paths(files)
    assert [crate.directory for crate in paths.crates if crate.escapes] == [
        "../outside-crate",
        "/srv/itoa",
    ]
    assert paths.match("itoa", "1.0.11") == PathMatch("escape", ("/srv/itoa",))


def test_a_single_package_without_a_workspace_is_its_own_member() -> None:
    """A root Cargo.toml with only [package] is a one-member workspace; a virtual one is not a crate."""
    files = {"Cargo.toml": '[package]\nname = "solo"\nversion = "1.2.3"\n'}
    assert _summary(_paths(files)) == [("", "solo", "1.2.3", True)]
    virtual = {"Cargo.toml": "[workspace]\nmembers = []\n"}
    paths = _paths(virtual)
    assert (paths.crates, paths.certain) == ((), True)


@pytest.mark.parametrize(
    ("directory", "escapes"),
    [("crates/a", False), ("..", True), ("../x", True), ("/abs", True), ("..x", False)],
)
def test_a_path_crate_escapes_only_outside_the_repository(directory: str, escapes: bool) -> None:
    """A leading ``..`` component or an absolute path leaves the repository; ``..x`` does not.

    Parameters
    ----------
    directory : str
        A normalised directory.
    escapes : bool
        Whether it lies outside the repository.
    """
    assert PathCrate(directory, "x", None, False).escapes is escapes
