# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — lockfile integrity rules over a repository
"""Classify every tracked lockfile of a repository, and raise its findings as candidates.

Each tracked file with a lockfile name yields one result: classified entry by entry, or
refused with a named reason and no entries. Every kind the detector recognises is classified:
npm, Yarn 1, Yarn 2+, pnpm, Cargo, Go, Poetry and Pipenv lockfiles, so an unread file never
looks clean. Each finding of an entry the lockfile itself
records becomes one supply-chain candidate at the entry's line; a bundled entry repeats its
ancestor's findings in the report, but not as candidates. A refused file becomes one candidate.
"""

from __future__ import annotations

import os
import posixpath
from collections.abc import Callable, Mapping
from typing import Final, Literal

from .candidate_anchor import RelatedAnchor
from .git_inventory import GitInventory, TrackedFile
from .lockfile_archive import LocalArchiveDigests
from .lockfile_cargo import classify_cargo_lockfile
from .lockfile_cargo_manifest import cargo_paths, escapes
from .lockfile_go import MemberSums, classify_go_lockfile, classify_go_work_sum
from .lockfile_gomod import parse_go_mod
from .lockfile_gowork import parse_go_work
from .lockfile_kinds import (
    PNPM_LOCK,
    is_lockfile_path,
    is_npm_lockfile_path,
    is_python_archive_lockfile_path,
    lockfile_kind,
)
from .lockfile_manifest import (
    TrackedManifest,
    pipenv_manifest_check,
    poetry_manifest_check,
)
from .lockfile_model import LockfileKind, LockfileRefusal, LockfileResult
from .lockfile_npm import classify_npm_lockfile
from .lockfile_npmrc import (
    DEFAULT_NPM_REGISTRY,
    UNKNOWN_NPM_REGISTRY,
    NpmRegistryDeclaration,
    npmrc_registry_hosts,
    read_npmrc,
)
from .lockfile_pipenv import PIPFILE_SPEC, classify_pipenv_lockfile
from .lockfile_pnpm import classify_pnpm_lockfile
from .lockfile_pnpm_config import PnpmWorkspace, read_pnpm_workspace
from .lockfile_poetry import classify_poetry_lockfile
from .lockfile_poetry_sources import read_poetry_declaration
from .lockfile_projection import (
    DRIFT_RULE_ID as DRIFT_RULE_ID,
)
from .lockfile_projection import (
    FINDING_RULE_IDS as FINDING_RULE_IDS,
)
from .lockfile_projection import (
    REFUSED_RULE_ID as REFUSED_RULE_ID,
)
from .lockfile_projection import (
    RULE_GUIDANCE as RULE_GUIDANCE,
)
from .lockfile_projection import (
    lockfile_candidates as lockfile_candidates,
)
from .lockfile_projection import (
    lockfile_findings as lockfile_findings,
)
from .lockfile_pylock import LOCK_VERSION as PYLOCK_VERSION
from .lockfile_pylock import classify_pylock_lockfile
from .lockfile_yarn1 import classify_yarn1_lockfile
from .lockfile_yarn_berry import classify_yarn_berry_lockfile
from .lockfile_yarnrc import (
    YarnRegistryDeclaration,
    yarn_registry_declaration,
    yarnrc_registry_hosts,
)
from .lockfile_yarnrc_yml import (
    UNKNOWN_BERRY_REGISTRY,
    WEAKENING_CHECKSUM_BEHAVIORS,
    BerryRegistryDeclaration,
    YarnrcYml,
    read_yarnrc_yml,
)
from .models import Candidate
from .toml_documents import parse_toml

_NPMRC: Final = ".npmrc"
_YARNRC: Final = ".yarnrc"
_YARNRC_YML: Final = ".yarnrc.yml"
_PNPM_WORKSPACE: Final = "pnpm-workspace.yaml"
_GO_MOD: Final = "go.mod"
_GO_WORK: Final = "go.work"
_GO_WORK_SUM: Final = "go.work.sum"
_PYPROJECT: Final = "pyproject.toml"
_PIPFILE: Final = "Pipfile"
# The last kind the dispatch reaches; adding a kind to ``LockfileKind`` breaks its type check.
_LastKind = Literal["pylock"]


def _config_text(inventory: GitInventory, lock_path: str, name: str) -> tuple[bool, str | None]:
    """Find one configuration file beside the lockfile, then at the root.

    Returns whether it was read with certainty, and its text; ``(True, None)`` when there is
    none at either place. A file that is present but untracked, or tracked but not text, is
    uncertain.
    """
    tracked = {item.path: item for item in inventory.files}
    for place in dict.fromkeys((posixpath.dirname(lock_path), "")):
        path = posixpath.join(place, name)
        item = tracked.get(path)
        if item is not None:
            return item.text is not None, item.text
        if os.path.lexists(inventory.root / path):
            return False, None
    return True, None


def npm_registry_declaration(inventory: GitInventory, lock_path: str) -> NpmRegistryDeclaration:
    """Return the registry the repository declares for one npm lockfile.

    The ``.npmrc`` beside the lockfile is read first, then the one at the repository root.
    An ``.npmrc`` that is present but untracked, or tracked but unreadable, makes the
    declaration unknown. With no ``.npmrc`` at either place, npm's default registry applies.

    Parameters
    ----------
    inventory : GitInventory
        The tracked repository content.
    lock_path : str
        The lockfile's repository-relative POSIX path.

    Returns
    -------
    NpmRegistryDeclaration
        The declaration.
    """
    certain, text = _config_text(inventory, lock_path, _NPMRC)
    if not certain:
        return UNKNOWN_NPM_REGISTRY
    return DEFAULT_NPM_REGISTRY if text is None else read_npmrc(text)


def _merged_hosts(
    inventory: GitInventory,
    lock_path: str,
    name: str,
    reader: Callable[[str], dict[str, str] | None],
) -> dict[str, str] | None:
    """Merge one configuration file's registry hosts from the root down to the lockfile.

    Every tracked file of that name on the path from the repository root to the lockfile's
    directory is read, and the nearer file wins per key, as Yarn 1 merges them. An untracked or
    unreadable file at any level, or an uncertain line in any of them, gives ``None``.
    """
    tracked = {item.path: item for item in inventory.files}
    directory = posixpath.dirname(lock_path)
    parts = directory.split("/") if directory else []
    merged: dict[str, str] = {}
    for depth in range(len(parts) + 1):
        path = posixpath.join(*parts[:depth], name) if depth else name
        item = tracked.get(path)
        if item is None:
            if os.path.lexists(inventory.root / path):
                return None
            continue
        hosts = None if item.text is None else reader(item.text)
        if hosts is None:
            return None
        merged.update(hosts)
    return merged


def yarn1_registry_declaration(inventory: GitInventory, lock_path: str) -> YarnRegistryDeclaration:
    """Return the registry the repository declares for one Yarn 1 lockfile.

    Yarn 1 merges every ``.npmrc``, and every ``.yarnrc``, from the root down to the directory it
    runs in, the nearer file winning per key. So both names are read at every level from the
    repository root to the lockfile's directory and merged that way, with the same certainty
    rules as for npm at each level. ``.yarnrc.yml`` is Yarn 2+ and is not read.

    Parameters
    ----------
    inventory : GitInventory
        The tracked repository content.
    lock_path : str
        The lockfile's repository-relative POSIX path.

    Returns
    -------
    YarnRegistryDeclaration
        The declaration.
    """
    return yarn_registry_declaration(
        _merged_hosts(inventory, lock_path, _NPMRC, npmrc_registry_hosts),
        _merged_hosts(inventory, lock_path, _YARNRC, yarnrc_registry_hosts),
    )


def _levels(lock_path: str) -> list[str]:
    """Return the configuration paths from the repository root down to the lockfile's directory."""
    directory = posixpath.dirname(lock_path)
    parts = directory.split("/") if directory else []
    return [posixpath.join(*parts[:depth]) if depth else "" for depth in range(len(parts) + 1)]


def berry_registry_declaration(
    inventory: GitInventory, lock_path: str
) -> BerryRegistryDeclaration:
    """Return the registry the repository declares for one Yarn 2+ lockfile.

    Every tracked ``.yarnrc.yml`` from the root down to the lockfile's directory is merged, the
    nearer winning per key and ``npmScopes`` per scope. An untracked or unreadable file at any
    level, or an uncertain value in any file, makes the declaration unknown.

    Parameters
    ----------
    inventory : GitInventory
        The tracked repository content.
    lock_path : str
        The lockfile's repository-relative POSIX path.

    Returns
    -------
    BerryRegistryDeclaration
        The declaration.
    """
    tracked = {item.path: item for item in inventory.files}
    merged = YarnrcYml()
    for place in _levels(lock_path):
        path = posixpath.join(place, _YARNRC_YML)
        item = tracked.get(path)
        if item is None:
            if os.path.lexists(inventory.root / path):
                return UNKNOWN_BERRY_REGISTRY
            continue
        config = None if item.text is None else read_yarnrc_yml(item.text)
        if config is None:
            return UNKNOWN_BERRY_REGISTRY
        merged = merged.merged_under(config)
    return BerryRegistryDeclaration(known=True, config=merged)


def _beside(inventory: GitInventory, lock_path: str, name: str) -> tuple[bool, str | None]:
    """Find one configuration file beside the lockfile only, as pnpm reads its workspace root.

    Returns whether it was read with certainty, and its text; ``(True, None)`` when there is
    none. A file that is present but untracked, or tracked but not text, is uncertain.
    """
    return _tracked_at(inventory, posixpath.join(posixpath.dirname(lock_path), name))


def _tracked_at(inventory: GitInventory, path: str) -> tuple[bool, str | None]:
    """Return whether one repository path reads with certainty, and its tracked text."""
    for item in inventory.files:
        if item.path == path:
            return item.text is not None, item.text
    return not os.path.lexists(inventory.root / path), None


def _cargo(inventory: GitInventory, item: TrackedFile, text: str) -> LockfileResult:
    """Classify a ``Cargo.lock`` with the path crates of the workspace rooted beside it."""
    tracked = frozenset(file.path for file in inventory.files)

    def read(path: str) -> tuple[bool, str | None]:
        return _tracked_at(inventory, path)

    lock_dir = posixpath.dirname(item.path)
    cargo = classify_cargo_lockfile(text, cargo_paths(lock_dir, read, tracked))
    return LockfileResult(
        item.path,
        item.content_digest,
        "cargo",
        cargo.version,
        None,
        cargo.entries,
        unused_patches=cargo.unused_patches,
        ignored_lockfile_of=_ignored_lockfile_of(lock_dir, read, tracked),
    )


def _manifest_document(
    read: Callable[[str], tuple[bool, str | None]], directory: str
) -> tuple[bool, dict[str, object] | None]:
    """Return whether a directory's ``Cargo.toml`` decides with certainty, and its parsed text."""
    certain, text = read(posixpath.join(directory, "Cargo.toml"))
    if not certain:
        return False, None
    if text is None:
        return True, None
    try:
        return True, parse_toml(text)
    except ValueError:
        return False, None


def _ignored_lockfile_of(
    lock_dir: str, read: Callable[[str], tuple[bool, str | None]], tracked: frozenset[str]
) -> str | None:
    """Return the root ``Cargo.lock`` Cargo uses instead of a member's own, if there is one.

    As Cargo's ``find_root`` does: a package whose own manifest has ``[workspace]`` is its own
    root; ``package.workspace`` names the root explicitly; otherwise the first directory above with
    a ``Cargo.toml`` holding ``[workspace]`` is the root. The member's own lockfile is then not read
    when that root includes it. Only tracked text is read, and an unreadable manifest on the way
    decides nothing.
    """
    certain, own = _manifest_document(read, lock_dir)
    if not certain or own is None or "workspace" in own:
        return None
    package = own.get("package")
    explicit = package.get("workspace") if isinstance(package, dict) else None
    if isinstance(explicit, str):
        root = posixpath.normpath(posixpath.join(lock_dir, explicit))
        if escapes(root):
            return None
        candidates = ["" if root == "." else root]
    else:
        candidates = []
        directory = lock_dir
        while directory:
            directory = posixpath.dirname(directory)
            candidates.append(directory)
    for directory in candidates:
        certain, document = _manifest_document(read, directory)
        if not certain:
            return None
        if document is None or "workspace" not in document:
            continue
        root_lock = posixpath.join(directory, "Cargo.lock")
        if root_lock in tracked and lock_dir in cargo_paths(directory, read, tracked).members:
            return root_lock
        return None
    return None


def _go_workspace(inventory: GitInventory, item: TrackedFile, text: str) -> LockfileResult:
    """Classify a ``go.work.sum`` with the ``go.work`` beside it and every member's ``go.sum``."""
    lock_dir = posixpath.dirname(item.path)
    certain, go_work = _beside(inventory, item.path, _GO_WORK)
    if not certain:
        raise LockfileRefusal("unreadable")
    if go_work is None:
        raise LockfileRefusal("unparseable")
    work = parse_go_work(go_work, lock_dir)
    members: list[MemberSums] = []
    for directory in work.member_directories(lock_dir):
        # A member outside the repository is not tracked content, so the union cannot be read.
        if posixpath.isabs(directory) or directory == ".." or directory.startswith("../"):
            raise LockfileRefusal("unreadable")
        path = posixpath.normpath(posixpath.join(directory, "go.sum"))
        certain, sums = _tracked_at(inventory, path)
        if not certain:
            raise LockfileRefusal("unreadable")
        members.append(MemberSums(path, sums or ""))
    go = classify_go_work_sum(text, work, tuple(members), lock_dir)
    return LockfileResult(
        item.path,
        item.content_digest,
        "go",
        _GO_WORK_SUM,
        None,
        go.entries,
        dropped_lines=go.dropped_lines,
    )


def _tracked_manifest(inventory: GitInventory, lock_path: str, name: str) -> TrackedManifest:
    """Find the manifest beside a lockfile, with its tracked text and digest when certain."""
    path = posixpath.join(posixpath.dirname(lock_path), name)
    for item in inventory.files:
        if item.path == path:
            if item.text is None:
                return TrackedManifest(path, False, None, None)
            return TrackedManifest(path, True, item.text, item.content_digest)
    return TrackedManifest(path, not os.path.lexists(inventory.root / path), None, None)


def pnpm_configuration(
    inventory: GitInventory, lock_path: str
) -> tuple[Mapping[str, str] | None, PnpmWorkspace | None]:
    """Return what the ``.npmrc`` and ``pnpm-workspace.yaml`` beside a pnpm lockfile declare.

    Parameters
    ----------
    inventory : GitInventory
        The tracked repository content.
    lock_path : str
        The lockfile's repository-relative POSIX path.

    Returns
    -------
    tuple[Mapping[str, str] | None, PnpmWorkspace | None]
        The ``.npmrc`` registry hosts and the workspace declaration; each ``None`` when its file
        cannot be read with certainty, and empty when there is no file.
    """
    certain, npmrc = _beside(inventory, lock_path, _NPMRC)
    hosts = None if not certain else {} if npmrc is None else npmrc_registry_hosts(npmrc)
    certain, workspace_text = _beside(inventory, lock_path, _PNPM_WORKSPACE)
    workspace = (
        None
        if not certain
        else PnpmWorkspace()
        if workspace_text is None
        else read_pnpm_workspace(workspace_text)
    )
    return hosts, workspace


def _refused(
    item: TrackedFile, kind: LockfileKind | None, reason: LockfileRefusal
) -> LockfileResult:
    """Return the result of a whole file refused for one named reason."""
    return LockfileResult(
        item.path, item.content_digest, kind, None, reason.reason, (), refusal_detail=reason.detail
    )


def _assess(
    inventory: GitInventory, item: TrackedFile, archives: LocalArchiveDigests | None
) -> LockfileResult:
    """Classify one tracked lockfile, or refuse it by name."""
    text = item.text
    if text is None:
        named = (
            None if posixpath.basename(item.path) == "yarn.lock" else lockfile_kind(item.path, "")
        )
        return _refused(item, named, LockfileRefusal("unreadable"))
    try:
        kind = lockfile_kind(item.path, text)
    except LockfileRefusal as refusal:
        return _refused(item, None, refusal)
    lock_dir = posixpath.dirname(item.path)
    try:
        if kind == "npm":
            npm = npm_registry_declaration(inventory, item.path)
            version, entries = classify_npm_lockfile(text, lock_dir, npm, archives=archives)
        elif kind == "yarn-v1":
            yarn = yarn1_registry_declaration(inventory, item.path)
            version, entries = classify_yarn1_lockfile(text, lock_dir, yarn)
        elif kind == "pnpm":
            if posixpath.basename(item.path) != PNPM_LOCK:
                raise LockfileRefusal("unsupported-version")
            hosts, workspace = pnpm_configuration(inventory, item.path)
            version, entries = classify_pnpm_lockfile(text, lock_dir, hosts, workspace)
        elif kind == "cargo":
            return _cargo(inventory, item, text)
        elif kind == "go" and posixpath.basename(item.path) == _GO_WORK_SUM:
            return _go_workspace(inventory, item, text)
        elif kind == "go":
            certain, go_mod = _beside(inventory, item.path, _GO_MOD)
            if not certain:
                raise LockfileRefusal("unreadable")
            if go_mod is None:
                raise LockfileRefusal("unparseable")
            go = classify_go_lockfile(text, parse_go_mod(go_mod), lock_dir)
            return LockfileResult(
                item.path,
                item.content_digest,
                kind,
                "go.sum",
                None,
                go.entries,
                dropped_lines=go.dropped_lines,
            )
        elif kind == "poetry":
            # An uncertain pyproject.toml has no text, so it reads as no declaration.
            pyproject = _tracked_manifest(inventory, item.path, _PYPROJECT)
            declaration = read_poetry_declaration(pyproject.text)
            poetry = classify_poetry_lockfile(text, lock_dir, declaration)
            return LockfileResult(
                item.path,
                item.content_digest,
                kind,
                poetry.version,
                None,
                poetry.entries,
                manifest_hash=poetry.content_hash,
                manifest_check=poetry_manifest_check(text, poetry.content_hash, pyproject),
            )
        elif kind == "yarn-berry":
            berry = berry_registry_declaration(inventory, item.path)
            version, entries = classify_yarn_berry_lockfile(text, lock_dir, berry)
            behavior = berry.config.checksum_behavior
            if behavior in WEAKENING_CHECKSUM_BEHAVIORS:
                return LockfileResult(
                    item.path, item.content_digest, kind, version, None, entries, behavior
                )
        elif kind == "pipenv":
            pipenv = classify_pipenv_lockfile(text, lock_dir, archives=archives)
            pipfile = _tracked_manifest(inventory, item.path, _PIPFILE)
            return LockfileResult(
                item.path,
                item.content_digest,
                kind,
                str(PIPFILE_SPEC),
                None,
                pipenv.entries,
                manifest_hash=pipenv.meta_hash,
                manifest_check=pipenv_manifest_check(text, pipenv.meta_hash, pipfile),
            )
        else:
            last: _LastKind = kind
            pylock = classify_pylock_lockfile(text, lock_dir, archives=archives)
            return LockfileResult(
                item.path, item.content_digest, last, PYLOCK_VERSION, None, pylock.entries
            )
    except LockfileRefusal as refusal:
        return _refused(item, kind, refusal)
    return LockfileResult(item.path, item.content_digest, kind, version, None, entries)


def assess_lockfiles(inventory: GitInventory) -> tuple[LockfileResult, ...]:
    """Return one result for every tracked lockfile, ordered by path.

    Parameters
    ----------
    inventory : GitInventory
        The tracked repository content.

    Returns
    -------
    tuple[LockfileResult, ...]
        Classified or refused results.
    """
    items = sorted(
        (item for item in inventory.files if is_lockfile_path(item.path)),
        key=lambda item: item.path,
    )
    archives = (
        LocalArchiveDigests(inventory)
        if any(
            is_python_archive_lockfile_path(item.path) or is_npm_lockfile_path(item.path)
            for item in items
        )
        else None
    )
    return tuple(_assess(inventory, item, archives) for item in items)


def scan_lockfile_integrity(inventory: GitInventory) -> tuple[Candidate, ...]:
    """Return the lockfile integrity candidates of one repository scan.

    Parameters
    ----------
    inventory : GitInventory
        The tracked repository content.

    Returns
    -------
    tuple[Candidate, ...]
        Deterministic, anchored, needs-evidence candidates.
    """
    return lockfile_candidates(inventory, assess_lockfiles(inventory))


def scan_lockfile_findings(
    inventory: GitInventory,
) -> tuple[tuple[Candidate, ...], tuple[RelatedAnchor, ...]]:
    """Return the lockfile integrity candidates of one repository scan, with related anchors.

    Parameters
    ----------
    inventory : GitInventory
        The tracked repository content.

    Returns
    -------
    tuple[tuple[Candidate, ...], tuple[RelatedAnchor, ...]]
        The candidates of ``scan_lockfile_integrity`` and the anchors their evidence names.
    """
    return lockfile_findings(inventory, assess_lockfiles(inventory))
