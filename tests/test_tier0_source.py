# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — first-party source detection tests
"""Detect first-party source in real repositories committed with Git."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.language_capabilities import LANGUAGE_CAPABILITIES
from rigor_foundry.tier0_repository import (
    CommittedTree,
    OversizedReadError,
    RepoKind,
    RepositoryError,
    read_committed_tree,
)
from rigor_foundry.tier0_source import (
    SourceExclusion,
    source_exclusion,
    source_language,
    source_languages,
)

SOURCES = {
    "c": ("native/kernel.h", "/* Kernel. */\nint rank(void);\n"),
    "go": ("cmd/main.go", "// Command demo.\npackage main\n\nfunc main() {}\n"),
    "javascript": ("web/app.js", "// App.\nexport const rank = 1;\n"),
    "julia": ("src/Demo.jl", "#= Demo. =#\nmodule Demo\nend\n"),
    "lean": ("proofs/Rank.lean", "/- Rank. -/\ntheorem rank : 1 = 1 := rfl\n"),
    "mojo": ("src/rank.mojo", "# Rank.\nfn rank() -> Int:\n    return 1\n"),
    "python": ("tools/rank.py", '"""Rank."""\n\nRANK = 1\n'),
    "rust": ("src/lib.rs", "//! Rank.\n#![forbid(unsafe_code)]\npub const RANK: u8 = 1;\n"),
    "shell": ("scripts/rank.sh", "#!/bin/sh\n# Rank.\necho 1\n"),
    "systemverilog": ("rtl/rank.sv", "// Rank.\nmodule rank; endmodule\n"),
    "typescript": ("web/rank.ts", "/** Rank. */\nexport const rank: number = 1;\n"),
    "verilog": ("rtl/rank.v", "// Rank.\nmodule rank; endmodule\n"),
}
"""One first-party file for each source language of the registry."""

BARE = {
    "c": ("include/demo.h", "/* Demo. */\n// Nothing yet.\n"),
    "go": ("doc.go", "// Package demo does nothing yet.\npackage demo\n"),
    "javascript": ("web/index.js", "/* Nothing yet. */\nexport {};\n"),
    "julia": ("src/Demo.jl", "#= Nothing\nyet. =#\n# Demo.\n"),
    "lean": ("Demo.lean", "/- Nothing yet. -/\n-- Demo.\n"),
    "mojo": ("src/__init__.mojo", "# Nothing yet.\n"),
    "python": (
        "src/demo/__init__.py",
        '# Demo.\n"""Demo."""\n\nfrom __future__ import annotations\n\n'
        '__all__: list[str] = []\n__version__ = "0.0.0"\n',
    ),
    "rust": ("src/lib.rs", "//! Demo.\n#![forbid(unsafe_code)]\n#![deny(missing_docs)]\n"),
    "shell": ("scripts/demo.sh", "#!/bin/sh\n# Nothing yet.\n"),
    "systemverilog": ("rtl/demo.sv", "// Nothing yet.\n"),
    "typescript": ("web/index.ts", "// Nothing yet.\nexport { }\n"),
    "verilog": ("rtl/demo.v", "/* Nothing yet. */\n"),
}
"""One bare marker for each source language: a file that states nothing."""


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _commit(root: Path, files: dict[str, str]) -> CommittedTree:
    """Commit the files into a new repository and return its tree.

    Parameters
    ----------
    root : Path
        The new repository's directory.
    files : dict[str, str]
        Relative paths with their text.

    Returns
    -------
    CommittedTree
        The tree at the new commit.
    """
    repository = GitRepository.create(root)
    for relative, text in files.items():
        repository.write_text(relative, text)
    repository.commit()
    return read_committed_tree(_runner(), root.name, repository.root, RepoKind.MEMBER)


def test_every_registered_language_but_yaml_is_a_source_language() -> None:
    """The cases of this module, and the detection, follow the registry."""
    registered = {capability.language for capability in LANGUAGE_CAPABILITIES.values()}
    assert set(SOURCES) == set(BARE) == registered - {"yaml"}
    for suffix, capability in LANGUAGE_CAPABILITIES.items():
        expected = None if capability.language == "yaml" else capability.language
        assert source_language(f"src/file{suffix.upper()}") == expected
    assert source_language("README.md") is None
    assert source_language("Makefile") is None


@pytest.mark.parametrize("language", sorted(SOURCES))
def test_one_first_party_file_is_enough(tmp_path: Path, language: str) -> None:
    """A single file with a statement makes its language a source language.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    language : str
        The language.
    """
    path, text = SOURCES[language]
    committed = _commit(tmp_path / "repository", {"README.md": "# Demo\n", path: text})
    assert source_exclusion(committed, path) is None
    assert source_languages(committed) == {language}


@pytest.mark.parametrize("language", sorted(BARE))
def test_a_bare_marker_is_not_source(tmp_path: Path, language: str) -> None:
    """A file without a statement, and an empty one, leave the repository without source.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    language : str
        The language.
    """
    path, text = BARE[language]
    committed = _commit(tmp_path / "repository", {path: text, f"empty/{path}": "\n"})
    assert source_exclusion(committed, path) == SourceExclusion.MARKER
    assert source_languages(committed) == frozenset()


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("src/demo/__init__.py", "from .rank import rank\n"),
        ("src/demo/__init__.py", '__author__ = "x"\n'),
        ("src/demo/__init__.py", "__all__ += []\n"),
        ("src/demo/__init__.py", "1\n"),
        ("doc.go", "package demo\n\nvar rank = 1\n"),
        ("web/index.ts", "export { rank } from './rank';\n"),
        ("src/lib.rs", "#![no_std]\nmod rank;\n"),
        ("src/lib.rs", 'const URL: &str = "// not a comment";\n'),
        ("native/kernel.c", '"/*" int rank; "*/"\n'),
    ],
)
def test_a_file_that_states_something_is_source(tmp_path: Path, path: str, text: str) -> None:
    """Whatever goes beyond a bare marker counts.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    path : str
        The file.
    text : str
        Its text.
    """
    committed = _commit(tmp_path / "repository", {path: text})
    assert source_exclusion(committed, path) is None
    assert len(source_languages(committed)) == 1


@pytest.mark.parametrize(
    "text",
    ["def broken(:\n", "RANK = 1\0\n", "-" * 100_000 + "1\n", "1" + "+1" * 100_000 + "\n"],
    ids=["syntax", "null", "parser-stack", "recursion"],
)
def test_python_that_cannot_be_parsed_is_source(tmp_path: Path, text: str) -> None:
    """Each way in which the parser gives up leaves the file counted, never a crash.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    text : str
        Text that the parser refuses.
    """
    committed = _commit(tmp_path / "repository", {"src/demo/__init__.py": text})
    assert source_languages(committed) == {"python"}


EXCLUDED = {
    ".github/scripts/release.py": SourceExclusion.CI,
    "docs/conf.py": SourceExclusion.DOCUMENTATION,
    "Doc/example.jl": SourceExclusion.DOCUMENTATION,
    "vendor/library/rank.go": SourceExclusion.VENDORED,
    "src/vendored/rank.py": SourceExclusion.VENDORED,
    "third_party/rank.c": SourceExclusion.VENDORED,
    "Third-Party/rank.c": SourceExclusion.VENDORED,
    "External/rank.hpp": SourceExclusion.VENDORED,
    "native/third_party/rank.hpp": SourceExclusion.VENDORED,
    "web/node_modules/rank/index.js": SourceExclusion.VENDORED,
    "tests/rank.py": SourceExclusion.TEST,
    "crate/Tests/rank.rs": SourceExclusion.TEST,
    "test/rank.jl": SourceExclusion.TEST,
    "web/__tests__/rank.ts": SourceExclusion.TEST,
    "web/rank.spec.ts": SourceExclusion.TEST,
    "cmd/rank_test.go": SourceExclusion.TEST,
    "conftest.py": SourceExclusion.TEST,
    "src/demo/rank_pb2.py": SourceExclusion.GENERATED,
    "src/demo/rank_pb2.pyi": SourceExclusion.GENERATED,
    "src/demo/rank_pb2_grpc.py": SourceExclusion.GENERATED,
    "api/rank.pb.go": SourceExclusion.GENERATED,
    "web/rank.min.js": SourceExclusion.GENERATED,
}
"""One path for each rule that a path alone decides."""


def test_a_repository_whose_source_files_are_all_excluded_has_no_source(tmp_path: Path) -> None:
    """Each excluded path has its own reason, although its text states something.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    text = "int rank = 1;\n"
    committed = _commit(tmp_path / "repository", dict.fromkeys(EXCLUDED, text))
    assert {path: source_exclusion(committed, path) for path in EXCLUDED} == EXCLUDED
    assert source_languages(committed) == frozenset()


@pytest.mark.parametrize(
    "path",
    [
        "src/docs/rank.py",
        "github/rank.py",
        "src/testing/rank.py",
        "src/latest.py",
        "src/myconftest.py",
        "src/vendors.py",
        "src/external/rank.py",
        "externals/rank.py",
        "src/rank_pb2_client.py",
        "web/rank.min.jsx",
    ],
)
def test_a_name_close_to_an_excluded_one_is_source(tmp_path: Path, path: str) -> None:
    """The path rules match whole components and whole endings only.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    path : str
        The file.
    """
    committed = _commit(tmp_path / "repository", {path: "rank = 1\n"})
    assert source_exclusion(committed, path) is None


@pytest.mark.parametrize(
    ("path", "text", "generated"),
    [
        ("api.go", "// Licence.\n\n// Code generated by x. DO NOT EDIT.\npackage api\n", True),
        ("api.ts", "/**\n * @generated\n */\nexport const a = 1;\n", True),
        ("api.py", "# coding: utf-8\n# Generated by x.  DO NOT EDIT!\nA = 1\n", True),
        ("api.sh", "#!/bin/sh\n# @generated\necho 1\n", True),
        ("api.lean", "-- DO NOT EDIT\ndef a := 1\n", True),
        ("api.py", '"""DO NOT EDIT"""\nA = 1\n', False),
        ("api.py", 'A = "@generated"\n', False),
        ("api.py", "A = 1\n# @generated\n", False),
        ("api.go", "package api\n// Code generated by x. DO NOT EDIT.\nvar a = 1\n", False),
        ("api.ts", "// Regenerated by hand; do not edit lightly.\nexport const a = 1;\n", False),
    ],
)
def test_only_a_comment_before_the_first_statement_claims_generation(
    tmp_path: Path, path: str, text: str, generated: bool
) -> None:
    """A string, a docstring or a later comment cannot hide first-party code.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    path : str
        The file.
    text : str
        Its text.
    generated : bool
        Whether the file counts as generated.
    """
    committed = _commit(tmp_path / "repository", {path: text})
    expected = SourceExclusion.GENERATED if generated else None
    assert source_exclusion(committed, path) == expected


def test_a_symbolic_link_is_not_a_source_file(tmp_path: Path) -> None:
    """A committed link names another file, so only its target can count.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("README.md", "# Demo\n")
    repository.symlink("rank.py", "../elsewhere/rank.py")
    repository.commit()
    committed = read_committed_tree(_runner(), "demo", repository.root, RepoKind.MEMBER)
    assert committed.symlinks == {"rank.py"}
    assert committed.gitlinks == frozenset()
    assert source_exclusion(committed, "rank.py") == SourceExclusion.LINK
    assert source_languages(committed) == frozenset()


def test_a_file_too_large_to_read_counts_as_source(tmp_path: Path) -> None:
    """Its text cannot take it out, not even a claim to be generated; its path still can.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    large = "// @generated\nexport const rank = 1;\n" + "/" * (8 * 1024 * 1024)
    committed = _commit(
        tmp_path / "repository", {"vendor/data.js": large, "web/data.js": large, "a.go": ""}
    )
    with pytest.raises(OversizedReadError, match=r"git show failed in .*output limit"):
        committed.show("web/data.js")
    assert source_exclusion(committed, "vendor/data.js") == SourceExclusion.VENDORED
    assert source_exclusion(committed, "web/data.js") is None
    assert source_languages(committed) == {"javascript"}


def test_a_file_that_git_cannot_read_stops_the_audit(tmp_path: Path) -> None:
    """Only the size of a file is a reason to count it unread; a damaged repository is not.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    committed = _commit(tmp_path / "repository", {"web/app.js": "export const rank = 1;\n"})
    blob = GitRepository(root=committed.path, git="git").git_command(
        "rev-parse", "HEAD:web/app.js"
    )
    name = blob.stdout.strip()
    (committed.path / ".git" / "objects" / name[:2] / name[2:]).unlink()
    with pytest.raises(RepositoryError, match="git show failed") as refused:
        source_languages(committed)
    assert not isinstance(refused.value, OversizedReadError)


def test_a_language_is_read_past_its_excluded_files(tmp_path: Path) -> None:
    """An excluded file neither ends the search for its language nor hides another.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    committed = _commit(
        tmp_path / "repository",
        {
            "a/__init__.py": "",
            "b/rank.py": "RANK = 1\n",
            "c/doc.go": "package c\n",
            "d/rank.rs": "mod a;\n",
            "ci.yml": "on: push\n",
        },
    )
    assert source_languages(committed) == {"python", "rust"}


def test_a_path_outside_the_source_languages_is_refused(tmp_path: Path) -> None:
    """Asking why a document is not source is a caller's error.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    committed = _commit(tmp_path / "repository", {"README.md": "# Demo\n"})
    with pytest.raises(ValueError, match=r"'README\.md' is in no source language"):
        source_exclusion(committed, "README.md")
