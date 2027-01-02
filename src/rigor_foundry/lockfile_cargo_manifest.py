# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Cargo manifest paths for the lockfile integrity rules
"""Find the path crates a ``Cargo.lock`` can hold, from the tracked manifests, as Cargo finds them.

Cargo writes every path package without ``source`` or ``checksum`` (``encodable_source_id`` at
0.101.0), so a workspace member, a path dependency, a ``[patch]`` or ``[replace]`` path and a
registry entry stripped of what pins it all look the same in the lockfile. This module reads the
tracked root ``Cargo.toml`` beside the lockfile and everything it reaches by path:

- ``workspace.members``, as globs over tracked directories, and ``workspace.exclude`` as
  ``is_excluded`` applies it (an excluded path stays a member when ``members`` names it);
- every member's and path crate's dependency tables, their ``[target.*]`` forms and inherited
  ``{ workspace = true }`` entries, followed transitively; a path dependency under the root joins
  the workspace unless excluded (``find_path_deps``), and one outside it does not;
- ``[patch.*]`` and ``[replace]`` paths of the root, and ``[patch.*]`` of a tracked
  ``.cargo/config.toml`` (or ``.cargo/config``) in the root's directory or above it in the
  repository, relative to the directory holding ``.cargo``.

A crate is identified by its ``[package] name`` and ``version`` (``version.workspace = true``
takes ``[workspace.package] version``, and a missing version is ``0.0.0``). A path outside the
repository cannot be read, so it is known only by the dependency's package name. A user-level
configuration, ``resolver.lockfile-path`` and every environment setting are not tracked content
and are not read.
"""

from __future__ import annotations

import posixpath
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Final, Literal

from .lockfile_model import LockfileRefusal
from .lockfile_toml import load_document

TrackedText = Callable[[str], tuple[bool, str | None]]
MatchKind = Literal["local", "escape", "ambiguous", "unmatched", "uncertain"]

_MANIFEST: Final = "Cargo.toml"
_DEPENDENCY_TABLES: Final = (
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
    "dev_dependencies",
    "build_dependencies",
)
_CONFIGS: Final = (".cargo/config.toml", ".cargo/config")
_GLOB: Final = frozenset("*?[")
_NO_VERSION: Final = "0.0.0"


@dataclass(frozen=True)
class PathCrate:
    """One crate Cargo reaches by a path.

    Parameters
    ----------
    directory : str
        Its repository-relative POSIX directory; one outside the repository begins with ``..``
        or ``/``.
    name : str
        Its package name.
    version : str | None
        Its version, or ``None`` when its manifest is outside the repository and cannot be read.
    member : bool
        Whether it is a member of the workspace.
    """

    directory: str
    name: str
    version: str | None
    member: bool

    @property
    def escapes(self) -> bool:
        """Return whether the crate lies outside the repository."""
        return escapes(self.directory)


@dataclass(frozen=True)
class PathMatch:
    """How one sourceless lockfile entry matches the path crates.

    Parameters
    ----------
    kind : MatchKind
        ``local`` for one crate in the repository, ``escape`` when a candidate lies outside it,
        ``ambiguous`` for several in it, ``unmatched`` for none when every manifest was read, and
        ``uncertain`` for none when one could not be read.
    directories : tuple[str, ...]
        The candidates' directories, in order.
    member : bool
        Whether the one local crate is a workspace member.
    """

    kind: MatchKind
    directories: tuple[str, ...] = ()
    member: bool = False


@dataclass(frozen=True)
class CargoPaths:
    """The path crates of one workspace, and whether every manifest on the way was read.

    Parameters
    ----------
    crates : tuple[PathCrate, ...]
        Every crate reached by a path, in directory order.
    certain : bool
        Whether the root and every manifest on a path were read with certainty.
    """

    crates: tuple[PathCrate, ...]
    certain: bool

    @property
    def members(self) -> frozenset[str]:
        """Return the member directories."""
        return frozenset(crate.directory for crate in self.crates if crate.member)

    def match(self, name: str, version: str) -> PathMatch:
        """Match one sourceless entry by its name and version.

        Parameters
        ----------
        name : str
            The entry's package name.
        version : str
            The entry's version.

        Returns
        -------
        PathMatch
            The match; a candidate outside the repository is enough for ``escape``.
        """
        candidates = [
            crate
            for crate in self.crates
            if crate.name == name and crate.version in (version, None)
        ]
        directories = tuple(crate.directory for crate in candidates)
        if any(crate.escapes for crate in candidates):
            return PathMatch("escape", directories)
        if len(candidates) == 1:
            return PathMatch("local", directories, candidates[0].member)
        if candidates:
            return PathMatch("ambiguous", directories)
        return PathMatch("unmatched" if self.certain else "uncertain")


def escapes(directory: str) -> bool:
    """Return whether a normalised repository-relative directory lies outside the repository.

    Parameters
    ----------
    directory : str
        A POSIX directory, normalised.

    Returns
    -------
    bool
        Whether it is absolute or climbs above the repository root.
    """
    return directory == ".." or directory.startswith(("/", "../"))


def _join(base: str, path: str) -> str:
    """Join a manifest-relative path to its directory, normalised; ``""`` is the repository root."""
    if path.startswith("/"):
        return posixpath.normpath(path)
    joined = posixpath.normpath(posixpath.join(base, path)) if base else posixpath.normpath(path)
    return "" if joined == "." else joined


def _under(directory: str, root: str) -> bool:
    """Return whether a directory is the root or below it, comparing whole components."""
    if root == "":
        return not escapes(directory)
    return directory == root or directory.startswith(root + "/")


def _table(value: object) -> dict[str, object]:
    """Return a TOML table, or an empty one for anything else."""
    return value if isinstance(value, dict) else {}


def _text(value: object) -> str | None:
    """Return a TOML string, or ``None`` for anything else."""
    return value if isinstance(value, str) else None


@dataclass
class _Walk:
    """The state of one walk over the manifests."""

    read: TrackedText
    root: str
    workspace: dict[str, object]
    crates: dict[str, PathCrate] = field(default_factory=dict)
    certain: bool = True
    queue: list[tuple[str, str | None, bool]] = field(default_factory=list)

    def manifest(self, directory: str) -> dict[str, object] | None:
        """Read one tracked manifest, recording uncertainty for an unreadable or missing one."""
        certain, text = self.read(_join(directory, _MANIFEST))
        if not certain or text is None:
            self.certain = False
            return None
        try:
            return load_document(text)
        except LockfileRefusal:
            self.certain = False
            return None

    def excluded(self, directory: str) -> bool:
        """Apply ``is_excluded``: excluded by prefix, unless ``members`` names it by prefix."""

        def named(key: str) -> bool:
            values = self.workspace.get(key, [])
            paths = values if isinstance(values, list) else []
            return any(
                isinstance(path, str) and _under(directory, _join(self.root, path))
                for path in paths
            )

        return named("exclude") and not named("members")

    def visit(self, directory: str, name: str | None, member: bool) -> None:
        """Record one crate reached by a path and queue its own path dependencies."""
        known = self.crates.get(directory)
        if known is not None and (known.member or not member):
            return
        if escapes(directory):
            # Outside the repository the manifest cannot be read, so the crate is known by the
            # dependency's name only; a member named by path alone leaves nothing to match. A path
            # dependency outside the repository never joins the workspace, so it is new here.
            if name is None:
                self.certain = False
            else:
                self.crates[directory] = PathCrate(directory, name, None, False)
            return
        document = self.manifest(directory)
        if document is None:
            return
        package = _table(document.get("package"))
        package_name = _text(package.get("name"))
        if package_name is None:
            self.certain = self.certain and directory == self.root
            return
        self.crates[directory] = PathCrate(directory, package_name, self.version(package), member)
        reached = (
            *_path_dependencies(document, directory),
            *_inherited(document, self.workspace, self.root),
        )
        for dependency_name, path, base in reached:
            target = _join(base, path)
            joins = member and _under(target, self.root) and not self.excluded(target)
            self.queue.append((target, dependency_name, joins))

    def version(self, package: dict[str, object]) -> str:
        """Return a package's version, inheriting the workspace's when it says so."""
        value = package.get("version")
        if isinstance(value, dict) and value.get("workspace") is True:
            inherited = _text(_table(self.workspace.get("package")).get("version"))
            return _NO_VERSION if inherited is None else inherited
        text = _text(value)
        return _NO_VERSION if text is None else text

    def run(self) -> None:
        """Walk the queue to its end."""
        while self.queue:
            directory, name, member = self.queue.pop(0)
            self.visit(directory, name, member)


def _dependency_entries(document: dict[str, object]) -> Iterator[tuple[str, dict[str, object]]]:
    """Yield every dependency table entry of a manifest, ``[target.*]`` forms included."""
    owners = [document, *(_table(value) for value in _table(document.get("target")).values())]
    for owner in owners:
        for table_name in _DEPENDENCY_TABLES:
            for name, spec in _table(owner.get(table_name)).items():
                yield name, _table(spec)


def _path_dependencies(
    document: dict[str, object], directory: str
) -> Iterator[tuple[str, str, str]]:
    """Yield each path dependency as its package name, its path and the directory it is read from.

    An inherited ``{ workspace = true }`` entry is yielded by the walk from
    ``workspace.dependencies`` instead, with its path relative to the root.
    """
    for key, spec in _dependency_entries(document):
        path = _text(spec.get("path"))
        if path is not None:
            yield _text(spec.get("package")) or key, path, directory


def _inherited(
    document: dict[str, object], workspace: dict[str, object], root: str
) -> Iterator[tuple[str, str, str]]:
    """Yield each inherited workspace dependency that has a path, relative to the root."""
    shared = _table(workspace.get("dependencies"))
    for key, spec in _dependency_entries(document):
        if spec.get("workspace") is True:
            source = _table(shared.get(key))
            path = _text(source.get("path"))
            if path is not None:
                yield _text(spec.get("package")) or _text(source.get("package")) or key, path, root


def _expand(root: str, pattern: str, tracked_dirs: frozenset[str]) -> list[str]:
    """Expand one ``members`` entry over the tracked directories, as Cargo's ``glob`` does.

    Cargo keeps every directory a glob matches, and fails on one without a manifest; the walk reads
    each, so such a directory makes the result uncertain rather than silently dropped.
    """
    target = _join(root, pattern)
    if not _GLOB.intersection(pattern):
        return [target]
    parts = target.split("/")
    return sorted(
        directory
        for directory in tracked_dirs
        if _segments_match(parts, directory.split("/") if directory else [])
    )


def _ancestors(directory: str) -> Iterator[str]:
    """Yield a directory and every directory above it, up to the repository root ``""``."""
    while directory:
        yield directory
        directory = posixpath.dirname(directory)
    yield ""


def _segments_match(pattern: list[str], path: list[str]) -> bool:
    """Match path components against glob components, ``**`` spanning any number of them."""
    used = {0}  # how many components of the path the pattern can have taken up to here
    for part in pattern:
        if part == "**":
            used = set(range(min(used, default=len(path) + 1), len(path) + 1))
        else:
            used = {
                index + 1 for index in used if index < len(path) and fnmatchcase(path[index], part)
            }
    return len(path) in used


def _config_patches(walk: _Walk) -> Iterator[tuple[str, str, str]]:
    """Yield ``[patch.*]`` paths of tracked Cargo configurations at or above the root.

    Cargo reads ``.cargo/config.toml`` and ``.cargo/config`` in the root's directory and every one
    above it, and fails on one it cannot parse, so an unreadable one makes the walk uncertain.
    """
    directory = walk.root
    while True:
        for name in _CONFIGS:
            certain, text = walk.read(_join(directory, name))
            if not certain:
                walk.certain = False
            elif text is not None:
                try:
                    document = load_document(text)
                except LockfileRefusal:
                    walk.certain = False
                    continue
                yield from _patch_paths(document, directory)
        if not directory:
            return
        directory = posixpath.dirname(directory)


def _patch_paths(document: dict[str, object], base: str) -> Iterator[tuple[str, str, str]]:
    """Yield the paths of ``[patch.*]`` and ``[replace]`` entries, read from ``base``."""
    for registry in _table(document.get("patch")).values():
        for key, spec in _table(registry).items():
            path = _text(_table(spec).get("path"))
            if path is not None:
                yield _text(_table(spec).get("package")) or key, path, base
    for key, spec in _table(document.get("replace")).items():
        path = _text(_table(spec).get("path"))
        if path is not None:
            yield key.partition(":")[0], path, base


def cargo_paths(root: str, read: TrackedText, tracked_files: frozenset[str]) -> CargoPaths:
    """Read the workspace rooted beside a ``Cargo.lock`` and every crate it reaches by path.

    Parameters
    ----------
    root : str
        The repository-relative POSIX directory holding the lockfile and its ``Cargo.toml``;
        ``""`` for the repository root.
    read : TrackedText
        Returns whether a repository path reads with certainty, and its tracked text;
        ``(True, None)`` when there is no such file.
    tracked_files : frozenset[str]
        Every tracked repository path, whose directories ``members`` globs expand over.

    Returns
    -------
    CargoPaths
        The path crates, and whether every manifest on the way was read with certainty.
    """
    tracked_dirs = frozenset(
        directory for path in tracked_files for directory in _ancestors(posixpath.dirname(path))
    )
    walk = _Walk(read, root, {})
    document = walk.manifest(root)
    if document is None:
        return CargoPaths((), False)
    walk.workspace = _table(document.get("workspace"))
    patterns = walk.workspace.get("members", [])
    members = [root] if "package" in document or not walk.workspace else []
    if not isinstance(patterns, list) or not all(isinstance(item, str) for item in patterns):
        walk.certain = False
        patterns = []
    for pattern in patterns:
        members.extend(_expand(root, pattern, tracked_dirs))
    # find_members passes every member through find_path_deps, so is_excluded applies to them too;
    # its exemption compares the raw members strings, so a glob member can still be excluded.
    walk.queue.extend((member, None, True) for member in members if not walk.excluded(member))
    walk.run()
    for name, path, base in (*_patch_paths(document, root), *_config_patches(walk)):
        walk.queue.append((_join(base, path), name, False))
    walk.run()
    crates = tuple(sorted(walk.crates.values(), key=lambda crate: crate.directory))
    return CargoPaths(crates, walk.certain)
