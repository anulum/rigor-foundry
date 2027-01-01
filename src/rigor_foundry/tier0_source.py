# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — first-party source files of a committed tree
"""Tell which languages a repository's own source code is written in.

The core stage of the audit starts with implemented capability, not with a packaging
table, so the audit asks whether a committed tree holds first-party source in a language
of :mod:`rigor_foundry.language_capabilities`. CI files, documentation code, tests,
vendored and generated files, symbolic links and bare package markers are not
first-party source. Every other file counts, repository tools and scripts included. When
a file cannot be read as one of these kinds, it counts as source, so a doubt starts the
stage and never hides it.

YAML is configuration, but a composite action keeps its program in the steps of its
``action.yml``. Its shell and Python steps count. An action beyond the limits of the
reader ends the audit, because nobody can say then in which language it is written.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final

from rigor_foundry.language_capabilities import (
    LANGUAGE_CAPABILITIES,
    LanguageName,
    is_test_path,
    repository_path_has_root,
    repository_path_under_roots,
)
from rigor_foundry.python_syntax import parse_python
from rigor_foundry.tier0_repository import CommittedTree, OversizedReadError, RepositoryError
from rigor_foundry.workflow_yaml import WorkflowFormatError, WorkflowValue, parse_workflow_yaml

_TEST_ROOTS: Final = ("tests", "test", "__tests__")
_VENDORED_ROOTS: Final = (
    "vendor",
    "vendored",
    "third_party",
    "third-party",
    "node_modules",
)
# Deeper in the tree the word is an ordinary package name, such as ``src/external``.
_VENDORED_AT_THE_TOP: Final = ("external",)
_GENERATED_NAME: Final = re.compile(r"(?:_pb2(?:_grpc)?\.pyi?|\.pb\.go|\.min\.js)\Z")
_GENERATED_CLAIM: Final = re.compile(r"@generated\b|\bDO NOT EDIT\b")

# An unterminated block comment runs to the end, which keeps matching linear.
_SLASH_COMMENT: Final = r"//[^\n]*|/\*.*?(?:\*/|\Z)"
_HASH_COMMENT: Final = r"#[^\n]*"
_COMMENT: Final[Mapping[LanguageName, str]] = MappingProxyType(
    {
        "c": _SLASH_COMMENT,
        "go": _SLASH_COMMENT,
        "javascript": _SLASH_COMMENT,
        "julia": r"#=.*?(?:=#|\Z)|#[^\n]*",
        "lean": r"--[^\n]*|/-.*?(?:-/|\Z)",
        "mojo": _HASH_COMMENT,
        "python": _HASH_COMMENT,
        "rust": _SLASH_COMMENT,
        "shell": _HASH_COMMENT,
        "systemverilog": _SLASH_COMMENT,
        "typescript": _SLASH_COMMENT,
        "verilog": _SLASH_COMMENT,
    }
)
"""The comments of each source language. Its keys are the languages that count."""

_EMPTY_MODULE: Final = r"(?:export\s*\{\s*\}\s*;?)?"
_BARE_REMAINDER: Final[Mapping[LanguageName, str]] = MappingProxyType(
    {
        "go": r"(?:package\s+\w+\s*;?)?",
        "javascript": _EMPTY_MODULE,
        "rust": r"(?:#!\[[^\]]*\]\s*)*",
        "typescript": _EMPTY_MODULE,
    }
)
"""What a file without content still has to say in some languages, comments removed."""


class CoreStart(StrEnum):
    """What started the core stage of a repository."""

    PROJECT_TABLE = "project-table"
    SOURCE = "first-party-source"


@dataclass(frozen=True)
class CoreStage:
    """What started a repository's core stage and which languages its source has.

    Attributes
    ----------
    started_by : CoreStart | None
        The ``[project]`` table of ``pyproject.toml`` when there is one, else the
        first-party source; none before the stage starts.
    languages : tuple[LanguageName, ...]
        The languages of the first-party source, sorted.
    """

    started_by: CoreStart | None
    languages: tuple[LanguageName, ...]


class SourceExclusion(StrEnum):
    """Why a file in a source language is not first-party source."""

    LINK = "symbolic link"
    CI = "CI file"
    DOCUMENTATION = "documentation code"
    VENDORED = "vendored"
    TEST = "test"
    GENERATED = "generated"
    MARKER = "package marker"


def source_language(path: str) -> LanguageName | None:
    """Return the source language of a path's suffix.

    Parameters
    ----------
    path : str
        A repository-relative path.

    Returns
    -------
    LanguageName | None
        The registered language, or ``None`` for another suffix and for YAML.
    """
    capability = LANGUAGE_CAPABILITIES.get(PurePosixPath(path).suffix.lower())
    return capability.language if capability and capability.language in _COMMENT else None


def path_exclusion(path: str) -> SourceExclusion | None:
    """Return why a path alone shows that a file is not first-party source.

    Parameters
    ----------
    path : str
        A tracked path, of any kind of file.

    Returns
    -------
    SourceExclusion | None
        The first reason that applies, or ``None``.
    """
    lowered = path.lower()
    if repository_path_under_roots(lowered, (".github",)):
        return SourceExclusion.CI
    if repository_path_under_roots(lowered, ("docs", "doc")):
        return SourceExclusion.DOCUMENTATION
    if repository_path_has_root(lowered, _VENDORED_ROOTS) or repository_path_under_roots(
        lowered, _VENDORED_AT_THE_TOP
    ):
        return SourceExclusion.VENDORED
    if PurePosixPath(lowered).name == "conftest.py" or is_test_path(
        lowered, _TEST_ROOTS, profile="polyglot"
    ):
        return SourceExclusion.TEST
    return SourceExclusion.GENERATED if _GENERATED_NAME.search(lowered) else None


def _is_bare_python(text: str) -> bool:
    """Return whether Python text holds only a docstring, future imports and dunder names."""
    try:
        body = parse_python(text).body
    except SyntaxError:
        return False
    for node in body:
        match node:
            case ast.Expr(value=ast.Constant(value=str())) | ast.ImportFrom(module="__future__"):
                continue
            case (
                ast.Assign(targets=[ast.Name(id="__all__" | "__version__")])
                | ast.AnnAssign(target=ast.Name(id="__all__" | "__version__"))
            ):
                continue
        return False
    return True


def _generated(language: LanguageName, text: str) -> bool:
    """Return whether the comments before the first statement say that a tool wrote the text."""
    header = re.match(rf"(?:\s|{_COMMENT[language]})*", text, re.DOTALL)
    return bool(header and _GENERATED_CLAIM.search(header.group()))


def _text_exclusion(language: LanguageName, text: str) -> SourceExclusion | None:
    """Return why a file's text shows that it is not first-party source.

    A file's own claim to be generated counts only in the comments before its first
    statement, so a string, a docstring or a later comment cannot make it.
    """
    if _generated(language, text):
        return SourceExclusion.GENERATED
    if language == "python":
        return SourceExclusion.MARKER if _is_bare_python(text) else None
    remainder = re.sub(_COMMENT[language], " ", text, flags=re.DOTALL).strip()
    bare = re.fullmatch(_BARE_REMAINDER.get(language, ""), remainder)
    return SourceExclusion.MARKER if bare else None


def source_exclusion(committed: CommittedTree, path: str) -> SourceExclusion | None:
    """Return why a tracked file in a source language is not first-party source.

    Parameters
    ----------
    committed : CommittedTree
        The repository's tracked paths at the audited revision.
    path : str
        A tracked path for which :func:`source_language` names a language.

    Returns
    -------
    SourceExclusion | None
        The first reason that applies, or ``None`` for first-party source. A file too
        large to read gives none by its text, so it is source unless its path excludes it.

    Raises
    ------
    ValueError
        When the path is in no source language.
    """
    language = source_language(path)
    if language is None:
        raise ValueError(f"{path!r} is in no source language")
    if path in committed.symlinks:
        return SourceExclusion.LINK
    by_path = path_exclusion(path)
    if by_path is not None:
        return by_path
    try:
        text = committed.show(path)
    except OversizedReadError:
        return None
    return _text_exclusion(language, text)


_ACTION_FILES: Final = frozenset({"action.yml", "action.yaml"})
_BUILT_IN_SHELLS: Final[Mapping[str, LanguageName]] = MappingProxyType(
    {"bash": "shell", "sh": "shell", "python": "python"}
)
"""The shells that the runner of GitHub knows by name and that have a source language here."""

_SCRIPT_PLACE: Final = "{0}"
_PYTHON_PROGRAM: Final = re.compile(r"python[\d.]*")


def _shell_language(shell: str) -> LanguageName | None:
    """Return the language of a step's shell, read as the runner of GitHub reads it.

    A name alone has to be one that the runner knows. Any other shell is a command with a
    place for the script, and the last interpreter before that place runs it.
    """
    command, place, _rest = shell.partition(_SCRIPT_PLACE)
    if not place:
        return _BUILT_IN_SHELLS.get(shell.strip().lower())
    for word in reversed(re.split(r"[\s'\"]+", command)):
        name = PurePosixPath(word).name
        if _PYTHON_PROGRAM.fullmatch(name):
            return "python"
        if name in _BUILT_IN_SHELLS:
            return _BUILT_IN_SHELLS[name]
    return None


def _step_language(step: WorkflowValue) -> LanguageName | None:
    """Return the language of a composite action's step, or ``None`` when it runs no script."""
    try:
        fields = step.mapping()
        language = _shell_language(fields["shell"].scalar())
        script = fields["run"].scalar()
    except (KeyError, WorkflowFormatError):
        return None
    if "uses" in fields or language is None or _text_exclusion(language, script) is not None:
        return None
    return language


def _action_languages(committed: CommittedTree, path: str) -> set[LanguageName]:
    """Return the languages of the scripts that a first-party composite action holds."""
    if path in committed.symlinks or path_exclusion(path) is not None:
        return set()
    text = committed.show(path)
    try:
        runs = parse_workflow_yaml(text).mapping()["runs"].mapping()
        if runs["using"].scalar().lower() != "composite" or _generated("shell", text):
            return set()
        steps = runs["steps"].sequence()
    except KeyError:
        return set()
    except WorkflowFormatError as error:
        if error.reason.endswith("-limit"):
            raise RepositoryError(f"cannot assess {path!r}: {error.reason}") from error
        return set()
    return {name for step in steps if (name := _step_language(step)) is not None}


def source_languages(committed: CommittedTree) -> frozenset[LanguageName]:
    """Return the languages of a committed tree's first-party source.

    Parameters
    ----------
    committed : CommittedTree
        The repository's tracked paths at the audited revision.

    Returns
    -------
    frozenset[LanguageName]
        Every language with at least one first-party file or one step of a composite
        action. Each language is read only up to its first such file. A composite action
        that is larger or deeper than the reader accepts ends the audit with a
        RepositoryError.
    """
    found: set[LanguageName] = set()
    for path in committed.files:
        language = source_language(path)
        if language is None:
            if PurePosixPath(path).name in _ACTION_FILES:
                found.update(_action_languages(committed, path))
        elif language not in found and source_exclusion(committed, path) is None:
            found.add(language)
    return frozenset(found)
