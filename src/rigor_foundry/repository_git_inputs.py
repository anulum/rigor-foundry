# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — actual repository Git input observations
"""Read complete Git index stages and baseline entries through bounded plumbing."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field, replace
from pathlib import Path

from .git_provenance import GitExecutableProvenance, GitRunner
from .model_primitives import require_git_object
from .observation_scope import ObservationScope, observation_scope
from .policy_read_budget import PolicyReadBudget1
from .repository_inventory_rows import (
    RepositoryIndexState,
    parse_git_index_state,
    require_inventory_path,
)
from .stable_reads import open_directory_no_follow, require_named_directory


@dataclass(frozen=True)
class RepositoryGitInputs:
    """Observed Git preimages without file-byte completeness or admission authority.

    Baseline entries retain their exact Git modes and object identities. Current
    index entries retain unresolved stages. Untracked paths cover nonignored Git
    paths; configured ignored/generated roots require their own inventory owner.
    Equality across repeated observations does not prove an atomic filesystem
    snapshot or replace the enclosing host's retained source lifetimes.
    """

    root: Path
    baseline_head: str
    baseline_tree: str
    head: str
    head_tree: str
    object_format: str
    baseline_entries: RepositoryIndexState
    index: RepositoryIndexState
    untracked_paths: tuple[str, ...]
    status_bytes: bytes
    git_provenance: GitExecutableProvenance
    source_bytes_read: int = field(default=0, compare=False)


def parse_git_baseline_entries(
    payload: bytes, *, budget: PolicyReadBudget1
) -> RepositoryIndexState:
    """Parse bounded ``git ls-tree -r -z --full-tree`` bytes without discarding modes.

    The returned stage-zero entries describe the baseline tree, independently of
    the current index. No Git process, source selection or file traversal occurs.
    """
    if type(budget) is not PolicyReadBudget1:
        raise ValueError("policy read budget is required")
    budget = PolicyReadBudget1.from_dict(budget.to_dict())
    if not isinstance(payload, bytes) or len(payload) > budget.max_document_bytes:
        raise ValueError("Git baseline bytes exceed the document budget or have invalid type")
    if payload and not payload.endswith(b"\0"):
        raise ValueError("Git baseline tree output lacks its final NUL")
    if payload.count(b"\0") > budget.max_references:
        raise ValueError("Git baseline tree exceeds the reference budget")
    converted = bytearray()
    for row in payload.split(b"\0")[:-1]:
        metadata, separator, path = row.partition(b"\t")
        fields = metadata.split(b" ")
        if not separator or len(fields) != 3:
            raise ValueError("Git baseline tree has a malformed entry")
        mode, kind, identity = fields
        if kind != (b"commit" if mode == b"160000" else b"blob"):
            raise ValueError("Git baseline tree has an inconsistent object kind")
        converted.extend(mode + b" " + identity + b" 0\t" + path + b"\0")
    return parse_git_index_state(bytes(converted), budget=budget)


def parse_git_untracked_paths(payload: bytes, *, budget: PolicyReadBudget1) -> tuple[str, ...]:
    """Parse bounded ``git ls-files --others --exclude-standard -z`` output.

    Every returned portable path is retained. Ambiguous encodings, duplicates
    and incomplete or over-budget input refuse; no filesystem access occurs.
    """
    if type(budget) is not PolicyReadBudget1:
        raise ValueError("policy read budget is required")
    budget = PolicyReadBudget1.from_dict(budget.to_dict())
    if not isinstance(payload, bytes) or len(payload) > budget.max_document_bytes:
        raise ValueError("Git untracked bytes exceed the document budget or have invalid type")
    if payload and not payload.endswith(b"\0"):
        raise ValueError("Git untracked output lacks its final NUL")
    if payload.count(b"\0") > budget.max_references:
        raise ValueError("Git untracked paths exceed the reference budget")
    paths = tuple(require_inventory_path(raw.decode("utf-8")) for raw in payload.split(b"\0")[:-1])
    if len(paths) != len(set(paths)):
        raise ValueError("Git untracked paths contain duplicate entries")
    return tuple(sorted(paths))


@dataclass(frozen=True)
class _GitRead:
    """One complete read, with the directory and the files of Git in which the answers stood."""

    inputs: RepositoryGitInputs
    root: tuple[int, int]
    places: tuple[tuple[str, tuple[int, ...] | None], ...]


def _places(answer: str, root: Path) -> tuple[Path, ...]:
    """Name the files behind HEAD, its branch, the index and the settings of a repository.

    Git answers a question by name from these files. Each of them is replaced when it
    changes, so its identity shows a change that was taken back as well.
    """
    folders, _, reference = answer.rpartition("\n")
    breaks = [at for at, sign in enumerate(folders) if sign == "\n"]
    pairs = [(folders[:at], folders[at + 1 :]) for at in breaks]
    if len(pairs) > 1:
        # The path itself has a line break. The own folder of a worktree lies in the common one.
        pairs = [pair for pair in pairs if f"{pair[0]}/".startswith(f"{pair[1]}/")]
    if len(pairs) != 1:
        raise ValueError(f"the Git folders of {root} cannot be told apart")
    own, common = (Path(folder) for folder in pairs[0])
    names = [root / ".git", own / "HEAD", own / "index", own / "config.worktree"]
    names += [common / "config", common / "info/exclude", common / "packed-refs"]
    for folder in {own: None, common: None}:
        names += [folder / "reftable/tables.list", folder / reference]
    return tuple(names)


def _place_identity(path: Path) -> tuple[int, ...] | None:
    """Identify one file of Git. A folder changes with every lock file, so only its place counts."""
    try:
        found = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None
    place = (found.st_dev, found.st_ino, found.st_mode)
    if stat.S_ISDIR(found.st_mode):
        return place
    return (*place, found.st_size, found.st_mtime_ns, found.st_ctime_ns)


@dataclass
class _GitReader:
    """Read the Git inputs of one root, at the opening and again at the closing."""

    root: Path
    baseline: str
    runner: GitRunner
    budget: PolicyReadBudget1
    spent: int = 0

    def _ask(self, cwd: Path, *arguments: str) -> bytes:
        """Run one command and count its output towards the limit of both reads."""
        result = self.runner.run(
            cwd,
            "-c",
            f"safe.directory={self.root}",
            *arguments,
            output_limit=self.budget.max_document_bytes,
        )
        self.spent += len(result.stdout) + len(result.stderr)
        if self.spent > self.budget.max_total_source_bytes:
            raise ValueError("Git input transaction exceeds the total byte budget")
        return result.stdout

    def read(self) -> _GitRead:
        """Read everything from one directory object that the path names before and after."""
        before = self.spent
        descriptor = open_directory_no_follow(self.root)
        try:
            # Each start of Git costs more than its answer, so one command tells where the
            # repository lies and its format, and one reads both commits with their trees.
            cwd = Path(f"/proc/self/fd/{descriptor}")
            lines = self._ask(
                cwd,
                "rev-parse",
                "--show-toplevel",
                "--show-object-format",
                "--path-format=absolute",
                "--git-dir",
                "--git-common-dir",
                "--symbolic-full-name",
                "HEAD",
            ).decode("utf-8")
            top, answer = f"{self.root}\n", lines.removesuffix("\n")
            if not answer.startswith(top):
                raise ValueError("selected path differs from the actual Git worktree root")
            object_format, _, answer = answer.removeprefix(top).partition("\n")
            files = _places(answer, self.root)
            opening = tuple((str(file), _place_identity(file)) for file in files)
            inputs = self._inputs(cwd, object_format)
            closing = tuple((str(file), _place_identity(file)) for file in files)
            found = require_named_directory(
                descriptor, self.root, refusal="selected repository directory object changed"
            )
            if opening != closing:
                raise ValueError("Git input observations changed during capture")
            size = self.spent - before
            return _GitRead(replace(inputs, source_bytes_read=size), found, opening)
        finally:
            os.close(descriptor)

    def _inputs(self, cwd: Path, object_format: str) -> RepositoryGitInputs:
        """Read both commits, the baseline, the index and what is untracked or differs."""
        budget = self.budget
        commits = [
            tuple(require_git_object(name, "observed Git object") for name in row.split(" "))
            for row in self._ask(
                cwd,
                "rev-list",
                "--no-walk=unsorted",
                "--no-commit-header",
                "--format=%H %T",
                "--end-of-options",
                self.baseline + "^{commit}",
                "HEAD^{commit}",
                "--",
            )
            .decode("ascii")
            .splitlines()
        ]
        # Git names a commit once when both are the same.
        (observed, baseline_tree), (head, head_tree) = commits[0], commits[-1]
        if observed != self.baseline:
            raise ValueError("baseline must identify the exact commit object")
        if object_format not in {"sha1", "sha256"} or any(
            len(value) != (40 if object_format == "sha1" else 64)
            for value in (self.baseline, baseline_tree, head, head_tree)
        ):
            raise ValueError("repository Git object identities have inconsistent formats")
        return RepositoryGitInputs(
            self.root,
            self.baseline,
            baseline_tree,
            head,
            head_tree,
            object_format,
            parse_git_baseline_entries(
                self._ask(cwd, "ls-tree", "-r", "-z", "--full-tree", baseline_tree), budget=budget
            ),
            parse_git_index_state(self._ask(cwd, "ls-files", "--stage", "-z"), budget=budget),
            parse_git_untracked_paths(
                self._ask(cwd, "ls-files", "--others", "--exclude-standard", "-z"), budget=budget
            ),
            self._ask(cwd, "status", "--porcelain=v1", "-z", "--untracked-files=all"),
            self.runner.provenance,
        )


def observe_repository_git_inputs(
    root: Path,
    *,
    baseline_head: str,
    runner: GitRunner,
    budget: PolicyReadBudget1,
    scope: ObservationScope | None = None,
) -> RepositoryGitInputs:
    """Observe an exact already-authorised root without stage-zero or path filters.

    Parameters
    ----------
    root : Path
        Canonical absolute Git worktree root selected by the owning host. The
        caller must already hold source-access permission and snapshot guards.
    baseline_head : str
        Full explicit commit identity; an unborn or missing baseline refuses.
    runner : GitRunner
        Actual installed Git runner selected under the host's trust policy.
    budget : PolicyReadBudget1
        Explicit per-command output and row ceilings. These grant no authority.
    scope : ObservationScope | None, default=None
        Scope of a caller that closes it and hands nothing on before. Without one the
        function opens and closes its own.

    Returns
    -------
    RepositoryGitInputs
        Baseline/current Git preimages that were equal at the opening and at the
        closing, and so were the files of Git that stand for HEAD, its branch and the
        index. The result does not contain current file bytes or an inventory
        completeness proof.

    Raises
    ------
    ValueError
        If the explicit root, identity, budget or observations disagree.
    RuntimeError
        If bounded Git execution or component-safe traversal is unavailable.
    """
    if type(runner) is not GitRunner or type(budget) is not PolicyReadBudget1:
        raise ValueError("actual Git runner and policy read budget are required")
    budget = PolicyReadBudget1.from_dict(budget.to_dict())
    baseline = require_git_object(baseline_head, "baseline commit")
    if not root.is_absolute() or ".." in root.parts:
        raise ValueError("repository root must be an exact absolute path")
    reader = _GitReader(root, baseline, runner, budget)
    with observation_scope(scope) as reads:
        reads.around(("Git program", runner), runner.series)
        held = reads.read(
            ("repository Git inputs", root, baseline, runner, budget),
            reader.read,
            refusal="Git input observations changed during capture",
        )
        both_ends = 2 * held.inputs.source_bytes_read
        if both_ends > budget.max_total_source_bytes:
            raise ValueError("Git input transaction exceeds the total byte budget")
        return replace(held.inputs, source_bytes_read=both_ends)
