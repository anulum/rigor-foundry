# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 repository view and row staging
"""The texts and facts that Tier 0 v2 row markers read from one repository.

Ported from the ecosystem's reviewed Tier 0 v2 checker (its repository view, its
loader, ``stage``, ``at`` and ``remote_row``; sha256 ``78c962c9…``). The checker read Git and GitHub itself; here the committed
tree comes from :func:`rigor_foundry.tier0_repository.read_committed_tree` and the
remote facts from a captured :class:`rigor_foundry.tier0_repository.Tier0Snapshot`,
so every marker is a pure function of those two inputs. The module stays
AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid modules, by the rights holder's
decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import TypeVar

from rigor_foundry.language_capabilities import LanguageName
from rigor_foundry.tier0_commit_hooks import TOOL_SCRIPT_RE
from rigor_foundry.tier0_make_recipes import recipes_run_by, with_included_files
from rigor_foundry.tier0_repository import CommittedTree, RemoteFacts, Tier0Snapshot
from rigor_foundry.tier0_row_exceptions import cited_row_exceptions
from rigor_foundry.tier0_source import (
    CoreStage,
    CoreStart,
    source_exclusion,
    source_language,
    source_languages,
)

Status = str
"""One cell status of the profile's vocabulary (``y``, ``gap``, ``pending``, ``n/a``, ...)."""

CONFIG_FILE = re.compile(
    r"(\.github/.+|pyproject\.toml|\.pre-commit-config\.yaml|Makefile|noxfile\.py|tox\.ini|justfile|mkdocs\.ya?ml|zensical\.toml"
    r"|deny\.toml|([^/]+/)*Cargo\.toml|([^/]+/)?package\.json|clients/[^/]+/package\.json|tools/[^/]+\.(sh|py)"
    r"|scripts/[^/]+\.(sh|py)|docs/(.+/)?conf\.py|docs/(.+/)?Makefile|\.cargo/config\.toml|clippy\.toml|rust-toolchain\.toml"
    r"|requirements[^/]*\.in|typos\.toml|_typos\.toml|\.vale\.ini|\.yamllint(\.ya?ml)?|\.markdownlint[^/]*"
    r"|taplo\.toml|\.taplo\.toml|towncrier\.toml|\.importlinter|setup\.cfg|mypy\.ini"
    r"|\.?pytest\.(ini|toml))"
)
"""Committed configuration files whose concatenated text most markers search."""

CLE_FILE_RE = re.compile(r"(^|/)(cle|[^/]*\.cle|ecma[-_]?428[^/]*)\.json$", re.IGNORECASE)
"""Common Lifecycle Enumeration documents."""

_REMARK = re.compile(r"(?:^|(?<=\s))#[^\n]*", re.MULTILINE)
"""A ``#`` at the start of a line or after a space, with the rest of its line."""

_INI_REMARK = re.compile(r"^[ \t]*;[^\n]*", re.MULTILINE)
"""A line of an INI file that starts with ``;``, its second sign for a remark."""

_TOML_REMARK = re.compile(
    r"(\"{3}(?:\\.|[^\\])*?\"{3,5}|'{3}.*?'{3,5}"
    r"|(?!\"{3}|'{3})(?:\"(?:\\[^\n]|[^\"\\\n])*\"|'[^'\n]*'))"
    r"|\"{3}.*|'{3}.*|[\"'#][^\n]*",
    re.DOTALL,
)
"""A closed TOML string, kept as the group, or what shows nothing.

That is a remark, which every ``#`` outside a string opens, or a string that nothing
closes: one on a single line ends with it, a longer one with the file. No part of the text
is read more than twice, so a hostile file cannot stop the audit.
"""

TREE_EXCLUDES = ("*.lock", "*lock*.txt", "*lock.json", "CHANGELOG.md", "changelog.d")
"""Pathspecs a whole-tree search leaves out: what the checker did, and change fragments."""


@dataclass(frozen=True, eq=False)
class Tier0View:
    """Everything one repository's markers read: committed texts and captured remote facts.

    Two views are never compared, so each is a key of its own for what was found in it.

    Attributes
    ----------
    committed : CommittedTree
        The repository's tracked paths at the audited revision.
    snapshot : Tier0Snapshot
        Evidence captured outside the committed tree.
    cfg, pre_commit, wf, readme, pyproject, license_text, reuse, citation, paper, cle_docs : str
        Committed texts the markers search, built by :func:`build_view`.
    workflows, tool_scripts : Mapping[str, str]
        Committed workflow and repository-script texts, keyed by path.
    recipes : str
        The recipe lines of the Makefile that the workflows run; ``wf`` ends with them.
    """

    committed: CommittedTree
    snapshot: Tier0Snapshot
    cfg: str
    pre_commit: str
    wf: str
    workflows: Mapping[str, str]
    readme: str
    pyproject: str
    license_text: str
    reuse: str
    citation: str
    tool_scripts: Mapping[str, str]
    paper: str
    cle_docs: str
    recipes: str = ""

    @property
    def remote(self) -> RemoteFacts:
        """Return the captured GitHub mirror facts."""
        return self.snapshot.remote

    @property
    def revision(self) -> str:
        """Return the audited commit id, or ``""`` for an unborn head."""
        return self.committed.revision

    def has(self, pattern: str, text: str | None = None) -> bool:
        """Return whether ``pattern`` matches ``text``, or the configuration text when omitted.

        Parameters
        ----------
        pattern : str
            Python regular expression, matched case-insensitively per line.
        text : str | None
            The text to search; :attr:`cfg` when ``None``.
        """
        return bool(
            re.search(pattern, self.cfg if text is None else text, re.IGNORECASE | re.MULTILINE)
        )

    def file(self, pattern: str) -> bool:
        """Return whether ``pattern`` matches any tracked path, each path on its own."""
        search = re.compile(pattern).search
        return any(search(path) for path in self.committed.files)

    def tree(self, pattern: str, *paths: str, icase: bool = False) -> bool:
        """Return whether an extended regular expression matches a tracked text file.

        Lock files, ``CHANGELOG.md`` and the fragments in ``changelog.d`` are left out: a
        sentence about a change is no evidence of a practice.

        Parameters
        ----------
        pattern : str
            POSIX extended regular expression.
        *paths : str
            Pathspecs to search; the whole tree when none are given.
        icase : bool
            Match without regard to case.
        """
        found = self.committed.grep(pattern, paths, exclude=TREE_EXCLUDES, ignore_case=icase)
        return bool(found)

    def in_source(self, pattern: str) -> bool:
        """Return whether first-party source matches, in any letter case.

        A page, a test, a list of standards and a report of an audit name many things that
        the code does not use, so none of them counts here.

        Parameters
        ----------
        pattern : str
            POSIX extended regular expression.

        Returns
        -------
        bool
            Whether a file of a registered language that the repository wrote itself, and
            that is neither a test nor generated, holds a match.
        """
        return any(
            source_language(path) and source_exclusion(self.committed, path) is None
            for path in self.committed.grep(pattern, ignore_case=True)
        )

    def tracked_files(self) -> list[str]:
        """Return the tracked paths in tree order."""
        return list(self.committed.files)

    @property
    def cargo(self) -> bool:
        """Return whether a Cargo manifest is tracked."""
        return self.file(r"(^|/)Cargo\.toml$")

    @property
    def native(self) -> bool:
        """Return whether the repository builds native code."""
        return self.cargo or self.has(
            r"maturin|scikit-build|pybind11|cython|setuptools-rust", self.pyproject
        )

    @property
    def project(self) -> bool:
        """Return whether ``pyproject.toml`` declares a ``[project]`` table."""
        return self.has(r"^\[project\]", self.pyproject)

    @cached_property
    def languages(self) -> frozenset[LanguageName]:
        """Return the languages of the repository's first-party source."""
        return source_languages(self.committed)

    @cached_property
    def core_stage(self) -> CoreStage:
        """Return what started the core stage, a ``[project]`` table before source."""
        start = CoreStart.SOURCE if self.languages else None
        if self.project:
            start = CoreStart.PROJECT_TABLE
        return CoreStage(start, tuple(sorted(self.languages)))

    @property
    def implemented(self) -> bool:
        """Return whether the core stage has started."""
        return self.core_stage.started_by is not None

    @property
    def released(self) -> bool | None:
        """Return whether the package is published or the repository has a release.

        That is a ``v*`` tag of its own history, or files of a release on the mirror.
        ``None`` without either when nobody looked at PyPI.
        """
        has_release = self.snapshot.release_tags or self.remote.release_files
        return True if has_release else self.snapshot.pypi_published

    @property
    def public(self) -> bool:
        """Return whether the GitHub mirror is public."""
        return self.remote.visibility == "public"

    @cached_property
    def rows_taken_out(self) -> dict[str, str]:
        """Return the rows that cited owner decisions take out, with the records' digests."""
        return cited_row_exceptions(
            self.snapshot.row_exceptions,
            self.committed.name,
            self.committed.show("GOVERNANCE.md"),
        )

    @property
    def site(self) -> bool:
        """Return whether a documentation site is configured."""
        return self.file(r"(^|/)(mkdocs\.ya?ml|zensical\.toml)$|^docs/(.+/)?conf\.py$")


_SAME_LINE = r"[^\n]"

LINE_START = r"^[^\S\n]*"
"""The start of a line and its indentation; ``^\\s*`` reads empty lines again from each one."""


def words_in_order(start: str, end: str, between: str = _SAME_LINE) -> str:
    """Return a pattern for ``end`` anywhere after ``start`` that reads a line once.

    The plain form ``start.*end`` reads the rest of the line again from every ``start``, so
    a long line that repeats it takes minutes. Here each search ends where the next begins.

    Parameters
    ----------
    start : str
        Pattern of the first word.
    end : str
        Pattern of the last word.
    between : str, default=_SAME_LINE
        Pattern of one character that may stand between them.

    Returns
    -------
    str
        The joined pattern.
    """
    return rf"{start}(?:(?!{start}){between})*{end}"


def evidence_text(path: str, text: str) -> str:
    """Return the part of a configuration file that can show a practice in use.

    A remark runs nothing, so a licence header, a note beside a setting or a step that
    is commented out is no evidence. Neither is a Markdown page such as the pull request
    form, which only describes. This deliberately diverges from the reference checker,
    which searched both.

    Parameters
    ----------
    path : str
        The file's path.
    text : str
        Its committed text.

    Returns
    -------
    str
        The text without its remarks; empty for a Markdown page.
    """
    if path.lower().endswith(".md"):
        return ""
    if path.endswith(".toml"):
        return _TOML_REMARK.sub(r"\1", text)
    if path.endswith((".ini", ".cfg", ".importlinter")):
        text = _INI_REMARK.sub("", text)
    return _REMARK.sub("", text)


_READ_FOR_THE_VIEW = re.compile(
    "|".join(
        (
            r"^\.github/(?:workflows|actions)/",
            r"^(?:Makefile|\.pre-commit-config\.yaml|README\.md|pyproject\.toml|REUSE\.toml)$",
            r"^(?:LICENSE(?:\.md|\.txt)?|CITATION\.cff|GOVERNANCE\.md)$",
            r"(?:^|/)paper\.md$",
            rf"^(?:{CONFIG_FILE.pattern})$",
            rf"^(?:{TOOL_SCRIPT_RE.pattern})$",
            rf"(?i:{CLE_FILE_RE.pattern})",
        )
    )
)
"""Files that a view asks for. One that is missing here is read by its own command."""


def build_view(committed: CommittedTree, snapshot: Tier0Snapshot) -> Tier0View:
    """Read the texts the markers search from ``committed`` and bind them to ``snapshot``.

    Parameters
    ----------
    committed : CommittedTree
        The repository's tracked paths at the audited revision.
    snapshot : Tier0Snapshot
        Evidence captured outside the committed tree.

    Returns
    -------
    Tier0View
        The view, with workflows, the local composite actions they call and the recipes
        they run through Make, the configuration files of :data:`CONFIG_FILE` and
        ``pyproject.toml``, all reduced by :func:`evidence_text`, and the named documents.
    """
    files = committed.files
    show = committed.show
    committed.read_ahead(path for path in files if _READ_FOR_THE_VIEW.search(path))
    workflows = "\n".join(
        evidence_text(path, show(path))
        for path in files
        if path.startswith((".github/workflows/", ".github/actions/"))
    )
    makefile = with_included_files(
        evidence_text("Makefile", show("Makefile")),
        lambda path: evidence_text(path, show(path)),
    )
    recipes = recipes_run_by(workflows, makefile)
    return Tier0View(
        committed=committed,
        snapshot=snapshot,
        cfg="\n".join(
            evidence_text(path, show(path)) for path in files if CONFIG_FILE.fullmatch(path)
        ),
        pre_commit=show(".pre-commit-config.yaml"),
        wf=f"{workflows}\n{recipes}" if recipes else workflows,
        recipes=recipes,
        workflows={
            path: show(path)
            for path in files
            if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml"))
        },
        readme=show("README.md"),
        pyproject=evidence_text("pyproject.toml", show("pyproject.toml")),
        license_text=show("LICENSE") or show("LICENSE.md") or show("LICENSE.txt"),
        reuse=show("REUSE.toml"),
        citation=show("CITATION.cff"),
        tool_scripts={path: show(path) for path in files if TOOL_SCRIPT_RE.fullmatch(path)},
        paper="\n".join(
            show(path) for path in files if path == "paper.md" or path.endswith("/paper.md")
        ),
        cle_docs="\n".join(show(path) for path in files if CLE_FILE_RE.search(path)),
    )


Rule = Callable[[Tier0View], Status]
"""A profile row's evaluation over one repository view."""


_Fact = TypeVar("_Fact")


def when_read(fact: _Fact | None, holds: Callable[[_Fact], bool]) -> bool | None:
    """Ask a question about a captured fact that may not have been read.

    Parameters
    ----------
    fact : _Fact | None
        The fact, ``None`` when nobody read it.
    holds : Callable[[_Fact], bool]
        The question.

    Returns
    -------
    bool | None
        The answer, ``None`` without the fact.
    """
    return None if fact is None else holds(fact)


def all_hold(*facts: bool | None) -> bool | None:
    """Join facts of which some may not have been read.

    Parameters
    ----------
    *facts : bool | None
        The facts, ``None`` for one that nobody read.

    Returns
    -------
    bool | None
        ``False`` when one fact is known not to hold, whatever the others are. Otherwise
        ``None`` when one was not read, and ``True`` when all of them hold.
    """
    if any(fact is False for fact in facts):
        return False
    return None if None in facts else True


def flag(ok: bool | None, absent: Status = "gap") -> Status:
    """Return ``y`` when ``ok`` holds, ``check`` when nobody read it, otherwise ``absent``."""
    if ok is None:
        return "check"
    return "y" if ok else absent


def stage(
    view: Tier0View,
    letter: str,
    ok: Callable[[], bool | None],
    applies: bool | None = True,
    absent: Status = "gap",
) -> Status:
    """Combine a row's stage, applicability and marker into one status.

    Parameters
    ----------
    view : Tier0View
        The repository.
    letter : str
        The row's stage: ``F``, ``C``, ``P``, ``R`` or ``T``.
    ok : Callable[[], bool | None]
        The marker, evaluated only when the row applies at its stage. ``None`` when it
        depends on a fact that nobody read.
    applies : bool | None
        The row's applicability condition, ``None`` in the same case.
    absent : Status
        The status when the marker is absent.

    Returns
    -------
    Status
        ``pending`` before the stage is known to be reached, ``n/a`` when the row does
        not apply, ``check`` when the answer depends on a fact that nobody read, ``y``
        when the marker is present, otherwise ``absent``.
    """
    if letter == "P" and not view.public:
        return "pending"
    if letter == "C" and not view.implemented:
        return "pending"
    if letter == "R" and not view.released:
        return "pending"
    if applies is None:
        return "check"
    return flag(ok(), absent) if applies else "n/a"


def always(_view: Tier0View) -> bool:
    """Return ``True``: the row applies to every repository."""
    return True


def at(
    letter: str,
    ok: Callable[[Tier0View], bool | None],
    applies: Callable[[Tier0View], bool | None] = always,
    absent: Status = "gap",
) -> Rule:
    """Return the rule of a row of stage ``letter`` with its marker and applicability.

    Parameters
    ----------
    letter : str
        The row's stage.
    ok : Callable[[Tier0View], bool | None]
        The marker.
    applies : Callable[[Tier0View], bool | None]
        The applicability condition.
    absent : Status
        The status when the marker is absent.
    """

    def check(view: Tier0View) -> Status:
        return stage(view, letter, lambda: ok(view), applies(view), absent)

    return check


def remote_row(ok: Callable[[RemoteFacts], bool | None]) -> Rule:
    """Return the rule of a row read from the GitHub mirror: ``pending`` without one.

    Parameters
    ----------
    ok : Callable[[RemoteFacts], bool | None]
        The marker over the captured mirror facts.
    """

    def check(view: Tier0View) -> Status:
        return "pending" if not view.remote.present else flag(ok(view.remote))

    return check
