# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — typed language and path capability registry
"""Centralise language support and component-aware path classification."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final, Literal, NamedTuple

LanguageName = Literal[
    "c",
    "go",
    "julia",
    "javascript",
    "lean",
    "mojo",
    "python",
    "rust",
    "shell",
    "systemverilog",
    "typescript",
    "verilog",
    "yaml",
]
_TITLES: Mapping[str, str] = MappingProxyType(
    {
        "c": "C",
        "go": "Go",
        "javascript": "JavaScript",
        "julia": "Julia",
        "lean": "Lean",
        "mojo": "Mojo",
        "python": "Python",
        "rust": "Rust",
        "shell": "Shell",
        "systemverilog": "SystemVerilog",
        "typescript": "TypeScript",
        "verilog": "Verilog",
        "yaml": "YAML",
    }
)
DependencyFamily = Literal["c", "javascript", "julia", "rust"]
TestNamingProfile = Literal["generic", "polyglot"]


@dataclass(frozen=True)
class LanguageCapability:
    """Describe scanner support for one lower-case file suffix.

    Parameters
    ----------
    suffix:
        Lower-case suffix including its leading dot.
    language:
        Stable language-family name used by scanner projections.
    scope_scannable:
        Whether unreadable tracked content opens the portable scope rule.
    responsibility_metrics:
        Whether the responsibility-size scanner owns the suffix.
    polyglot_ownership:
        Whether the non-Python ownership scanner owns the suffix.
    dependency_family:
        Relative-dependency parser family, when one exists.
    extensionless_priority:
        Resolution order for imports that omit an extension.
    index_priority:
        Resolution order for imports that target a directory index.
    """

    suffix: str
    language: LanguageName
    scope_scannable: bool
    responsibility_metrics: bool
    polyglot_ownership: bool
    dependency_family: DependencyFamily | None = None
    extensionless_priority: int | None = None
    index_priority: int | None = None

    def __post_init__(self) -> None:
        """Require a lower-case dotted suffix in every capability record."""
        if not self.suffix.startswith(".") or self.suffix != self.suffix.lower():
            raise ValueError("language capability suffixes must be lower-case dotted values")


class _CapabilityTraits(NamedTuple):
    """Describe the behavior associated with a catalogue suffix."""

    language: LanguageName
    scope_scannable: bool
    responsibility_metrics: bool
    polyglot_ownership: bool
    dependency_family: DependencyFamily | None = None
    extensionless_priority: int | None = None
    index_priority: int | None = None


# Each authored suffix appears once as a literal key. Ruff F601 rejects
# duplicate keys before the catalogue can be built.
_CAPABILITY_TRAITS = {
    ".c": _CapabilityTraits("c", True, True, True, "c", 6),
    ".cc": _CapabilityTraits("c", True, True, True, "c"),
    ".cpp": _CapabilityTraits("c", True, True, True, "c", 7),
    ".h": _CapabilityTraits("c", True, True, True, "c", 8),
    ".hpp": _CapabilityTraits("c", True, True, True, "c", 9),
    ".go": _CapabilityTraits("go", True, True, True),
    ".jl": _CapabilityTraits("julia", True, True, True, "julia", 5),
    ".js": _CapabilityTraits("javascript", True, True, True, "javascript", 2, 2),
    ".jsx": _CapabilityTraits("javascript", True, True, True, "javascript", 3, 3),
    ".lean": _CapabilityTraits("lean", True, True, True),
    ".mojo": _CapabilityTraits("mojo", True, True, True),
    ".py": _CapabilityTraits("python", True, True, False),
    ".pyi": _CapabilityTraits("python", True, True, False),
    ".rs": _CapabilityTraits("rust", True, True, True, "rust", 4),
    ".sh": _CapabilityTraits("shell", True, True, False),
    ".sv": _CapabilityTraits("systemverilog", True, True, True),
    ".ts": _CapabilityTraits("typescript", True, True, True, "javascript", 0, 0),
    ".tsx": _CapabilityTraits("typescript", True, True, True, "javascript", 1, 1),
    ".v": _CapabilityTraits("verilog", True, True, True),
    ".yaml": _CapabilityTraits("yaml", True, False, False),
    ".yml": _CapabilityTraits("yaml", True, False, False),
}
LANGUAGE_CAPABILITIES: Mapping[str, LanguageCapability] = MappingProxyType(
    {suffix: LanguageCapability(suffix, *traits) for suffix, traits in _CAPABILITY_TRAITS.items()}
)
"""Read-only mapping from a unique lower-case suffix to scanner capabilities."""

# A notebook is no source of one language; its code cells are read by the rules for Python.
NOTEBOOK_SUFFIXES: Final = frozenset({".ipynb"})


def suffixes_with(capability: Literal["scope", "responsibility", "polyglot"]) -> frozenset[str]:
    """Return suffixes enabled for one scanner capability projection.

    Parameters
    ----------
    capability : Literal['scope', 'responsibility', 'polyglot']
        Supported projection name.

    Returns
    -------
    frozenset[str]
        Exact suffix set owned by the selected scanner surface.
    """
    if capability == "scope":
        return frozenset(
            suffix for suffix, item in LANGUAGE_CAPABILITIES.items() if item.scope_scannable
        )
    if capability == "responsibility":
        return frozenset(
            suffix for suffix, item in LANGUAGE_CAPABILITIES.items() if item.responsibility_metrics
        )
    return frozenset(
        suffix for suffix, item in LANGUAGE_CAPABILITIES.items() if item.polyglot_ownership
    )


def dependency_family_for(path: str) -> DependencyFamily | None:
    """Return the relative-dependency parser family for ``path`` when supported."""
    capability = LANGUAGE_CAPABILITIES.get(PurePosixPath(path).suffix.lower())
    return capability.dependency_family if capability is not None else None


def extensionless_dependency_suffixes() -> tuple[str, ...]:
    """Return deterministic suffixes used to resolve extensionless dependencies."""
    return tuple(
        suffix
        for _priority, suffix in sorted(
            (item.extensionless_priority, suffix)
            for suffix, item in LANGUAGE_CAPABILITIES.items()
            if item.extensionless_priority is not None
        )
    )


def index_dependency_suffixes() -> tuple[str, ...]:
    """Return deterministic suffixes used to resolve directory index dependencies."""
    return tuple(
        suffix
        for _priority, suffix in sorted(
            (item.index_priority, suffix)
            for suffix, item in LANGUAGE_CAPABILITIES.items()
            if item.index_priority is not None
        )
    )


def _parts(value: str) -> tuple[str, ...]:
    """Return normalised non-empty repository-relative components."""
    if value.startswith("/"):
        return ()
    parts = tuple(component for component in value.split("/") if component not in {"", "."})
    return () if ".." in parts else parts


def repository_path_under_roots(path: str, roots: tuple[str, ...]) -> bool:
    """Return whether a repository-relative path has one configured root prefix."""
    path_parts = _parts(path)
    return any(
        path_parts[: len(root_parts)] == root_parts
        for root in roots
        if (root_parts := _parts(root))
    )


def repository_path_has_root(path: str, roots: tuple[str, ...]) -> bool:
    """Return whether a path contains one configured root as whole components."""
    path_parts = _parts(path)
    for root in roots:
        root_parts = _parts(root)
        if not root_parts:
            continue
        width = len(root_parts)
        if any(
            path_parts[index : index + width] == root_parts
            for index in range(len(path_parts) - width + 1)
        ):
            return True
    return False


def owning_repository_root(path: str, roots: tuple[str, ...]) -> str | None:
    """Return the most specific configured root prefix that owns ``path``."""
    path_parts = _parts(path)
    matches = tuple(
        (len(root_parts), "/".join(root_parts))
        for root in roots
        if (root_parts := _parts(root)) and path_parts[: len(root_parts)] == root_parts
    )
    if not matches:
        return None
    return max(matches)[1]


def filesystem_path_within(path: Path, root: Path) -> bool:
    """Return whether an existing resolved ``path`` is within an existing ``root``.

    This lexical helper does not replace descriptor-bound no-follow filesystem
    operations used by security-sensitive inventory collection.
    """
    try:
        path.resolve(strict=True).relative_to(root.resolve(strict=True))
    except (OSError, RuntimeError, ValueError):
        return False
    return True


def is_test_path(
    path: str,
    test_roots: tuple[str, ...],
    *,
    profile: TestNamingProfile = "generic",
) -> bool:
    """Return whether ``path`` matches configured roots or test naming rules.

    ``polyglot`` additionally recognises singular and plural native suffixes,
    while ``generic`` preserves GodFile and authenticity scanner behaviour.
    """
    pure = PurePosixPath(path)
    name = pure.name.lower()
    if repository_path_has_root(path, test_roots):
        return True
    if name.startswith("test_") or name.endswith("_test.py"):
        return True
    if ".test." in name or ".spec." in name:
        return True
    suffix = pure.suffix.lower()
    return profile == "polyglot" and name.endswith((f"_test{suffix}", f"_tests{suffix}"))


def language_titles(names: object) -> str:
    """Return languages as a sentence writes them, such as ``Python and Rust``.

    Parameters
    ----------
    names : object
        A list of language names from a document, not yet checked.

    Returns
    -------
    str
        The written names in the order of the list.

    Raises
    ------
    ValueError
        When the value is not a list, is empty, repeats a name or holds an unknown one.
    """
    if (
        not isinstance(names, list)
        or not names
        or not all(isinstance(name, str) and name in _TITLES for name in names)
        or len(set(names)) != len(names)
    ):
        raise ValueError("languages must be a list of distinct known names")
    *others, last = (_TITLES[name] for name in names)
    return f"{', '.join(others)} and {last}" if others else last
