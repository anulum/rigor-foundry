# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — read-only committed-tree view and evidence snapshot for Tier 0 v2 audits
"""Read one repository's committed tree at a pinned revision, read-only.

Tier 0 v2 rules read only committed content: the tracked paths, the bytes of a
path at the revision, and whether a pattern occurs in the tree. A repository
whose ``HEAD`` names a branch that has no commit yet is an *unborn* head, an
explicit state with no files rather than an error. Evidence from outside the
tree (the GitHub mirror, PyPI, release tags and records under the coordination
root) enters only through :class:`Tier0Snapshot`, so a rule never reaches the
network or the filesystem itself and every cell is reproducible from its inputs.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from functools import cached_property
from pathlib import Path
from types import MappingProxyType

from rigor_foundry.git_blobs import MAX_GROUP_BYTES, git_blob_identity, read_git_blobs
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.path_presence import entry_exists
from rigor_foundry.tier0_commit_record import (
    # It was defined here, and callers of the package may import it from here.
    AUTHORSHIP_TRAILERS as AUTHORSHIP_TRAILERS,
)
from rigor_foundry.tier0_commit_record import (
    CommitRecord,
    commit_signatures,
    message_identities,
)
from rigor_foundry.tier0_row_exceptions import RowException
from rigor_foundry.trusted_executable import CommandOutputLimit

_HEX40 = frozenset("0123456789abcdef")
# Committed bytes as text, whatever attributes say, without entering submodules.
_LINE_GREP = (
    "grep",
    "-z",
    "-n",
    "-a",
    "-E",
    "--no-recurse-submodules",
    "--no-color",
    "--no-column",
)


class RepositoryError(RuntimeError):
    """Raised when a repository's committed tree cannot be read as stated."""


class OversizedReadError(RepositoryError):
    """Raised when Git would return more than one read may hold, such as a very large file."""


class RepoKind(StrEnum):
    """How a repository is held in the audit roster."""

    FLAGSHIP = "flagship"
    MEMBER = "member"
    PROFILE = "profile"


@dataclass(frozen=True)
class RemoteFacts:
    """Settings of the repository's GitHub mirror; ``None`` where nobody read the setting."""

    present: bool = False  # also when nobody looked for a mirror
    visibility: str = ""  # empty when nobody read it
    has_pages: bool | None = None
    homepage: str | None = None
    discussions: bool | None = None
    secret_scanning: bool | None = None
    push_protection: bool | None = None
    branches: frozenset[str] | None = None
    checks: tuple[str, ...] | None = None
    linear: bool | None = None
    signatures: bool | None = None
    pypi_reviewer: bool | None = None
    pvr: bool | None = None
    codeql_default: bool | None = None
    tag_verified: str | None = None
    topics: tuple[str, ...] | None = None
    release_files: tuple[str, ...] | None = None  # empty also without a release


@dataclass(frozen=True)
class Tier0Snapshot:
    """Evidence from outside the committed tree, captured once and passed to every rule."""

    remote: RemoteFacts = field(default_factory=RemoteFacts)
    pypi_published: bool | None = None  # None when nobody looked
    release_tags: tuple[str, ...] = ()
    approved_decision_digests: frozenset[str] = frozenset()
    row_exceptions: tuple[RowException, ...] = ()
    slsa_verification_packets: tuple[object, ...] = ()
    allowed_signers: Path | None = None
    deployable_and_sellable: bool | None = None  # None when no repository profile states it


def _is_commit_id(value: str) -> bool:
    """Return whether ``value`` is a full lower-case SHA-1 commit id."""
    return len(value) == 40 and set(value) <= _HEX40


def _run(runner: GitRunner, root: Path, *arguments: str, check: bool = True) -> tuple[int, bytes]:
    """Run one read-only Git command in ``root``, turning any Git failure into a refusal."""
    try:
        completed = runner.run(root, "-c", f"safe.directory={root}", *arguments, check=check)
    except (RuntimeError, ValueError) as error:
        kind = OversizedReadError if isinstance(error, CommandOutputLimit) else RepositoryError
        raise kind(f"git {arguments[0]} failed in {root}: {error}") from error
    return completed.returncode, completed.stdout


def _repository_root(runner: GitRunner, path: Path) -> Path:
    """Return the canonical root of the repository at ``path``.

    The path must be the top level of its own repository. A directory inside an
    enclosing repository is refused, so a read can never fall through to the
    enclosing repository's history.
    """
    try:
        canonical = path.resolve(strict=True)
    except OSError as error:
        raise RepositoryError(f"repository path {path} cannot be resolved") from error
    if not (canonical / ".git").exists():
        raise RepositoryError(f"{canonical} is not the root of a repository")
    _code, output = _run(runner, canonical, "rev-parse", "--show-toplevel")
    top = Path(output.decode("utf-8", errors="replace").strip()).resolve()
    if top != canonical:
        raise RepositoryError(f"{canonical} is not its own repository root ({top} is)")
    return canonical


@dataclass(frozen=True)
class CommittedTree:
    """The tracked paths of one repository at one revision, with read-only access."""

    name: str
    path: Path
    kind: RepoKind
    revision: str
    files: tuple[str, ...]
    runner: GitRunner = field(compare=False, repr=False)
    gitlinks: frozenset[str] = frozenset()
    symlinks: frozenset[str] = frozenset()
    listing: tuple[str, Mapping[str, tuple[bytes, str]]] = field(
        default=("", MappingProxyType({})), compare=False, repr=False
    )
    """A revision, and the Git file mode and the object of each path that it tracks."""

    @property
    def unborn_head(self) -> bool:
        """Return whether the head names a branch without a commit."""
        return not self.revision

    @cached_property
    def _objects(self) -> Mapping[str, tuple[bytes, str]]:
        """Return the Git file mode and the object of each tracked path."""
        revision, held = self.listing
        # A copy of this view for another revision has to ask Git itself.
        if revision == self.revision:
            return held
        return _list_tree(self.runner, self.path, self.revision) if self.revision else {}

    @cached_property
    def _contents(self) -> dict[str, bytes]:
        """Hold the bytes of each object that was read; an object never changes."""
        return {}

    def read_ahead(self, paths: Iterable[str]) -> None:
        """Read several tracked files at once, for the calls that ask for them afterwards.

        A path that is not tracked, a submodule and a file that is too large for one read
        are left to those calls, which answer or refuse as they do without this one.

        Parameters
        ----------
        paths : Iterable[str]
            Paths of the repository.

        Raises
        ------
        RepositoryError
            When Git fails, does not hold one of the files, or gives other bytes than the
            tree names.
        """
        wanted = {
            self._objects[path][1]
            for path in paths
            if path in self._objects and path not in self.gitlinks
        } - self._contents.keys()
        if len(wanted) < 2 or not self.runner.takes_input:
            return
        try:
            self._contents.update(
                read_git_blobs(
                    self.runner,
                    self.path,
                    self.path,
                    sorted(wanted),
                    object_format="sha1",
                    maximum_blob=MAX_GROUP_BYTES,
                    charge=lambda _size: None,
                    leave_larger=True,
                )
            )
        except (RuntimeError, ValueError) as error:
            raise RepositoryError(f"git cat-file failed in {self.path}: {error}") from error

    def _tracked_bytes(self, relative: str) -> bytes:
        """Return the bytes of a tracked file or link, which Git is asked for once."""
        name = self._objects[relative][1]
        if name not in self._contents:
            _code, data = _run(self.runner, self.path, "show", f"{self.revision}:{relative}")
            if git_blob_identity(data, "sha1") != name:
                raise RepositoryError(
                    f"git show gave other bytes of {relative} than the tree names"
                )
            self._contents[name] = data
        return self._contents[name]

    def show(self, relative: str) -> str:
        """Return the text of a tracked file at the revision.

        An untracked path, a submodule gitlink and any path of an unborn head read as ``""``.
        """
        if relative not in self._objects or relative in self.gitlinks:
            return ""
        return self._tracked_bytes(relative).decode("utf-8", errors="replace")

    def blob(self, relative: str) -> bytes | None:
        """Return the exact bytes of a regular file at the revision, or ``None`` when absent.

        The entry is looked up by its exact name at the commit and read as a raw blob,
        so binary content keeps its bytes and an empty file is told apart from a
        missing one. An unborn head has no files.

        Raises
        ------
        RepositoryError
            When the path is not a plain repository path (empty, absolute, with a
            backslash, a NUL, or an empty, ``.`` or ``..`` segment) or names a
            symbolic link, a submodule or a directory.
        """
        segments = relative.split("/")
        if (
            not relative
            or "\\" in relative
            or "\0" in relative
            or any(segment in {"", ".", ".."} for segment in segments)
        ):
            raise RepositoryError(f"{relative!r} is not a plain repository path")
        if relative not in self._objects:
            if any(path.startswith(f"{relative}/") for path in self._objects):
                raise RepositoryError(f"{relative} is not a regular file (mode 040000)")
            return None
        mode = self._objects[relative][0]
        if mode not in {b"100644", b"100755"}:
            raise RepositoryError(f"{relative} is not a regular file (mode {mode.decode()})")
        return self._tracked_bytes(relative)

    def commit_record(self) -> CommitRecord:
        """Return the revision's committer time, the identities that made it and its signatures.

        The identities are the author's and the committer's names and email
        addresses and every identity the message names as a maker (see
        :func:`message_identities`), each as the commit records it.

        Returns
        -------
        CommitRecord
            The committer time with its offset, the identities and the signatures.

        Raises
        ------
        RepositoryError
            For an unborn head, which has no commit, or when Git fails.
        """
        if self.unborn_head:
            raise RepositoryError(f"{self.name} has an unborn head and no commit")
        _code, data = _run(
            self.runner,
            self.path,
            "show",
            "-s",
            "--no-show-signature",
            "--format=%cI%x00%an%x00%ae%x00%cn%x00%ce%x00%B",
            self.revision,
        )
        committed_at, *identities, message = data.decode("utf-8", errors="replace").split("\0", 5)
        identities.extend(message_identities(message))
        _code, commit_object = _run(self.runner, self.path, "cat-file", "commit", self.revision)
        return CommitRecord(
            committed_at=datetime.fromisoformat(committed_at),
            identities=frozenset(item.strip() for item in identities if item.strip()),
            signatures=commit_signatures(commit_object),
        )

    def release_tags(self) -> dict[str, str]:
        """Return the repository's ``v*`` tags, sorted by name.

        Returns
        -------
        dict[str, str]
            Each tag's name with the id of the object that it tags.
        """
        form = "--format=%(refname:strip=2) %(objectname) %(*objectname)"
        _code, data = _run(self.runner, self.path, "for-each-ref", form, "refs/tags/v*")
        rows = [line.split(" ") for line in data.decode("utf-8", errors="replace").split("\n")]
        return {
            name: tagged or own for name, own, tagged in sorted(row for row in rows if row[1:])
        }

    def contains_commit(self, commit: str) -> bool:
        """Return whether the repository holds ``commit`` as a commit object.

        Parameters
        ----------
        commit : str
            A full commit id.

        Returns
        -------
        bool
            ``True`` when Git finds the commit; a malformed id is never found.
        """
        if not _is_commit_id(commit):
            return False
        code, _data = _run(
            self.runner, self.path, "cat-file", "-e", f"{commit}^{{commit}}", check=False
        )
        return code == 0

    def object_type(self, object_id: str) -> str:
        """Return the type of the object a full id names, without peeling it.

        Parameters
        ----------
        object_id : str
            A full object id.

        Returns
        -------
        str
            ``commit``, ``tag``, ``tree`` or ``blob`` exactly as stored, so an
            annotated tag is never taken for the commit it points to; ``""`` when
            the id is malformed or the repository does not hold the object.
        """
        if not _is_commit_id(object_id):
            return ""
        code, data = _run(self.runner, self.path, "cat-file", "-t", object_id, check=False)
        return data.decode("utf-8", errors="replace").strip() if code == 0 else ""

    def is_ancestor(self, ancestor: str, descendant: str) -> bool:
        """Return whether commit ``ancestor`` is reachable from commit ``descendant``.

        A commit is its own ancestor here; a caller that needs a strict ancestor
        also compares the ids. Parents are read from the commit objects
        themselves, whose ids bind them: replacement objects are off for every
        read, the commit-graph cache is not used, and a repository with local
        grafts, which rewrite parents, is refused rather than read. A shallow
        clone can show an ancestor but cannot rule one out, so its "no" is
        refused too.

        Parameters
        ----------
        ancestor, descendant : str
            Full commit ids the repository holds.

        Returns
        -------
        bool
            ``True`` when ``ancestor`` is in the history of ``descendant``.

        Raises
        ------
        RepositoryError
            When either id is malformed, the repository has local grafts, a
            shallow clone does not find the ancestor, or Git cannot answer.
        """
        if not (_is_commit_id(ancestor) and _is_commit_id(descendant)):
            raise RepositoryError("ancestry is read only between full commit ids")
        _code, location = _run(self.runner, self.path, "rev-parse", "--git-path", "info/grafts")
        grafts = self.path / location.decode("utf-8", errors="replace").strip()
        if entry_exists(grafts):
            raise RepositoryError(f"{self.name} has local grafts, so its ancestry is not read")
        code, _data = _run(
            self.runner,
            self.path,
            "-c",
            "core.commitGraph=false",
            "merge-base",
            "--is-ancestor",
            ancestor,
            descendant,
            check=False,
        )
        if code not in {0, 1}:
            raise RepositoryError(f"git merge-base failed in {self.name} with exit status {code}")
        if code == 1:
            _code, shallow = _run(self.runner, self.path, "rev-parse", "--is-shallow-repository")
            if shallow.strip() == b"true":
                raise RepositoryError(
                    f"{self.name} is a shallow clone, so an ancestor past its boundary "
                    "cannot be ruled out"
                )
        return code == 0

    def changed_files(self, base: str) -> tuple[str, ...]:
        """Return the regular files the revision added, modified or changed in type since ``base``.

        Renames are not detected, so a moved or copied file is an added one.
        Deleted paths, symbolic links and submodules are left out: none of them
        is a regular file at the revision.

        Parameters
        ----------
        base : str
            A full commit id the repository holds.

        Returns
        -------
        tuple[str, ...]
            The paths, sorted.

        Raises
        ------
        RepositoryError
            For an unborn head, a malformed id, or when Git fails.
        """
        if self.unborn_head or not _is_commit_id(base):
            raise RepositoryError("changed files are read only between two commits")
        _code, data = _run(
            self.runner, self.path, "diff-tree", "-r", "-z", "--no-renames", base, self.revision
        )
        fields = data.split(b"\0")
        changed: list[str] = []
        for meta, path in zip(fields[0::2], fields[1::2], strict=False):
            _old_mode, new_mode, _old, _new, status = meta.removeprefix(b":").split(b" ")
            if status in {b"A", b"M", b"T"} and new_mode in {b"100644", b"100755"}:
                changed.append(os.fsdecode(path))
        return tuple(sorted(changed))

    def matching_lines(
        self, pattern: str, *, ignore_case: bool = False
    ) -> tuple[tuple[str, int, str], ...]:
        """Return every line of a tracked file at the revision that matches ``pattern``.

        Every regular file's committed bytes are searched as text, whatever the
        repository's or the worktree's attributes say: no file is skipped as
        binary, and submodules are not entered.

        Parameters
        ----------
        pattern : str
            A POSIX extended regular expression.
        ignore_case : bool
            Match without regard to case.

        Returns
        -------
        tuple[tuple[str, int, str], ...]
            The path, named losslessly as ``files`` names it, the line number from
            one, and the line's text, in Git's order; an unborn head has none.

        Raises
        ------
        RepositoryError
            When Git fails for a reason other than finding no match.
        """
        if self.unborn_head:
            return ()
        case = ("-i",) if ignore_case else ()
        arguments = (*_LINE_GREP, *case, "--full-name", "-e", pattern, self.revision, "--", ".")
        code, data = _run(self.runner, self.path, *arguments, check=False)
        if code == 1:
            return ()
        if code != 0:
            raise RepositoryError(f"git grep failed in {self.name} with exit status {code}")
        prefix = f"{self.revision}:".encode()
        lines: list[tuple[str, int, str]] = []
        position = 0
        while position < len(data):
            path_end = data.index(b"\0", position)
            number_end = data.index(b"\0", path_end + 1)
            text_end = data.index(b"\n", number_end + 1)
            lines.append(
                (
                    os.fsdecode(data[position:path_end].removeprefix(prefix)),
                    int(data[path_end + 1 : number_end]),
                    data[number_end + 1 : text_end].decode("utf-8", errors="replace"),
                )
            )
            position = text_end + 1
        return tuple(lines)

    def blob_at(self, commit: str, relative: str) -> bytes | None:
        """Return the exact committed bytes of a file at another commit of the same repository.

        Parameters
        ----------
        commit : str
            A full commit id the repository holds.
        relative : str
            The file's path in that commit.

        Returns
        -------
        bytes | None
            The blob's bytes, undecoded, or ``None`` when the commit is not held or
            the path names no blob in it.
        """
        if commit == self.revision and relative in self._objects:
            return None if relative in self.gitlinks else self._tracked_bytes(relative)
        if not self.contains_commit(commit):
            return None
        code, data = _run(
            self.runner, self.path, "cat-file", "blob", f"{commit}:{relative}", check=False
        )
        return data if code == 0 else None

    def signature_status(self, allowed_signers: Path | None = None) -> str:
        """Return Git's ``%G?`` signature status of the revision.

        Parameters
        ----------
        allowed_signers : Path | None
            An SSH allowed-signers file to verify against instead of whatever the
            repository's or the host's Git configuration names, so the status does not
            depend on the auditing host.

        Returns
        -------
        str
            The one-letter status Git reports, or ``""`` for an unborn head, when no
            trusted ``ssh-keygen`` is found, or when Git cannot report it. SSH
            signatures are checked only by the trusted ``ssh-keygen``; a program the
            repository's configuration names never runs.
        """
        program = self.runner.trusted_program("ssh-keygen")
        if self.unborn_head or program is None:
            return ""
        pinned: tuple[str, ...] = ("-c", f"gpg.ssh.program={program}")
        if allowed_signers is not None:
            pinned += ("-c", f"gpg.ssh.allowedSignersFile={allowed_signers}")
        code, data = _run(
            self.runner,
            self.path,
            *pinned,
            "log",
            "-1",
            "--no-show-signature",
            "--format=%G?",
            self.revision,
            check=False,
        )
        return data.decode("utf-8", errors="replace").strip() if code == 0 else ""

    def grep(
        self,
        pattern: str,
        paths: tuple[str, ...] = (),
        *,
        exclude: tuple[str, ...] = (),
        ignore_case: bool = False,
    ) -> tuple[str, ...]:
        """Return the tracked text files that an extended regular expression matches.

        Parameters
        ----------
        pattern : str
            POSIX extended regular expression.
        paths : tuple[str, ...]
            Pathspecs to search; the whole tree when empty.
        exclude : tuple[str, ...]
            Pathspecs to leave out, without the ``:!`` prefix.
        ignore_case : bool
            Match without regard to case.

        Raises
        ------
        RepositoryError
            When Git fails for a reason other than finding no match.
        """
        if self.unborn_head:
            return ()
        arguments = ["grep", "-l", "-z", "-I", "-E"]
        if ignore_case:
            arguments.append("-i")
        arguments.extend(["-e", pattern, self.revision, "--", *(paths or (".",))])
        arguments.extend(f":!{item}" for item in exclude)
        code, data = _run(self.runner, self.path, *arguments, check=False)
        if code in (0, 1):
            names = data.decode("utf-8", errors="surrogateescape").split("\0")
            return tuple(name.removeprefix(f"{self.revision}:") for name in names if name)
        raise RepositoryError(f"git grep failed in {self.name} with exit status {code}")


def _resolve_head(runner: GitRunner, root: Path) -> str:
    """Return the ``HEAD`` commit id of ``root``, or ``""`` for an unborn head."""
    code, output = _run(runner, root, "rev-parse", "--verify", "-q", "HEAD^{commit}", check=False)
    resolved = output.decode("ascii", errors="replace").strip()
    if code == 0 and _is_commit_id(resolved):
        return resolved
    code, output = _run(runner, root, "symbolic-ref", "-q", "HEAD", check=False)
    ref = output.decode("utf-8", errors="replace").strip()
    if code == 0 and ref.startswith("refs/heads/"):
        code, output = _run(runner, root, "for-each-ref", "--format=%(refname)", ref, check=False)
        if code == 0 and not output.strip():
            return ""
    raise RepositoryError(f"HEAD of {root} is neither a commit nor an unborn branch")


def resolve_committed_revision(runner: GitRunner, path: Path) -> str:
    """Return the ``HEAD`` commit id of the repository rooted at ``path``, or ``""`` when unborn.

    Raises
    ------
    RepositoryError
        When ``path`` is not the root of its own repository, or ``HEAD`` is neither
        a commit nor an unborn branch.
    """
    return _resolve_head(runner, _repository_root(runner, path))


def _list_tree(runner: GitRunner, root: Path, revision: str) -> dict[str, tuple[bytes, str]]:
    """Return the tracked paths at ``revision`` in tree order, with their mode and object."""
    _code, listing = _run(runner, root, "ls-tree", "-rz", revision)
    entries = (entry.partition(b"\t") for entry in listing.split(b"\0") if entry)
    found = {os.fsdecode(name): meta.split(b" ") for meta, _tab, name in entries}
    return {name: (mode, item.decode("ascii")) for name, (mode, _kind, item) in found.items()}


def read_committed_tree(
    runner: GitRunner,
    name: str,
    path: Path,
    kind: RepoKind,
    *,
    revision: str | None = None,
) -> CommittedTree:
    """Return the committed tree of ``path`` at ``revision``, or at ``HEAD`` when omitted.

    Parameters
    ----------
    runner : GitRunner
        The attested Git executable.
    name : str
        Roster name of the repository.
    path : Path
        Root of the repository.
    kind : RepoKind
        Roster kind of the repository.
    revision : str | None
        A full commit id to pin, as recorded in a parity roster.

    Raises
    ------
    RepositoryError
        When ``path`` is not the root of its own repository, the pinned revision is
        not a full commit id present in the repository, ``HEAD`` cannot be resolved,
        or Git fails.
    """
    root = _repository_root(runner, path)
    if revision is None:
        resolved = _resolve_head(runner, root)
    else:
        if not _is_commit_id(revision):
            raise RepositoryError(f"pinned revision {revision!r} is not a full commit id")
        code, _output = _run(runner, root, "cat-file", "-e", f"{revision}^{{commit}}", check=False)
        if code != 0:
            raise RepositoryError(f"pinned revision {revision} is not a commit of {name}")
        resolved = revision
    listed = _list_tree(runner, root, resolved) if resolved else {}
    return CommittedTree(
        name=name,
        path=root,
        kind=kind,
        revision=resolved,
        files=tuple(listed),
        runner=runner,
        gitlinks=frozenset(name for name, (mode, _item) in listed.items() if mode == b"160000"),
        symlinks=frozenset(name for name, (mode, _item) in listed.items() if mode == b"120000"),
        listing=(resolved, MappingProxyType(listed)),
    )
