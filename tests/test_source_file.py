# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of one tracked file and what its readers share
"""Read tracked files of a real repository once for all readers."""

from __future__ import annotations

import hashlib
import warnings
from pathlib import Path

from repository_audit_git_repository import GitRepository

from rigor_foundry.git_inventory import TrackedFile, load_git_inventory
from rigor_foundry.source_file import SourceFile

_ESCAPE = "VALUE = '" + "\\" + "q'\n"


def _tracked(root: Path, name: str, content: str | bytes) -> TrackedFile:
    """Commit one file and return it as the inventory holds it."""
    repository = GitRepository.create(root / "repository")
    path = repository.root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    repository.commit()
    (item,) = (item for item in load_git_inventory(repository.root).files if item.path == name)
    return item


def test_a_python_file_is_parsed_once_for_all_readers(tmp_path: Path) -> None:
    """The parser warns once, however often tree, syntax and error are asked for."""
    source = SourceFile(_tracked(tmp_path, "src/module.py", _ESCAPE))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        for _ in range(3):
            assert source.syntax_error is None
            assert source.tree is not None
            assert source.syntax is not None
            assert source.syntax.tree is source.tree
    assert len(caught) == 1
    assert caught[0].filename == "src/module.py"


def test_a_warning_turned_into_an_error_is_the_reason_why_the_file_has_no_tree(
    tmp_path: Path,
) -> None:
    """The filters of the caller hold at the first question and are not asked again."""
    source = SourceFile(_tracked(tmp_path, "src/module.py", _ESCAPE))
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        error = source.syntax_error
    assert error is not None
    assert error.filename == "src/module.py"
    assert source.syntax_error is error
    assert source.tree is None
    assert source.syntax is None


def test_what_is_no_python_has_neither_tree_nor_error(tmp_path: Path) -> None:
    """Another language, a stub file and a file without text are not given to the parser."""
    files: dict[str, str | bytes] = {
        "notes.txt": "def (",
        "stub.pyi": "def (",
        "data.py": b"\xff\xfe\x00",
    }
    for number, (name, content) in enumerate(files.items()):
        source = SourceFile(_tracked(tmp_path / str(number), name, content))
        assert source.tree is None, name
        assert source.syntax is None, name
        assert source.syntax_error is None, name


def test_a_reader_of_stub_files_names_their_suffix(tmp_path: Path) -> None:
    """The size rule reads stub files too, while every other rule leaves them alone."""
    item = _tracked(tmp_path, "stub.pyi", "def f() -> int: ...\n")
    syntax = SourceFile(item, ".pyi").syntax
    assert syntax is not None
    assert len(syntax.tree.body) == 1


def test_evidence_names_the_file_and_the_line_without_its_text(tmp_path: Path) -> None:
    """The digests are those of the bytes of the file and of the line without its end."""
    text = "FIRST = 1\nSECOND = 'ž'\n"
    source = SourceFile(_tracked(tmp_path, "src/module.py", text))
    whole = hashlib.sha256(text.encode("utf-8")).hexdigest()
    for line, content in ((1, "FIRST = 1"), (2, "SECOND = 'ž'"), (0, ""), (-1, ""), (9999, "")):
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        assert source.line_evidence(line) == f"file_sha256={whole}; line_sha256={digest}"


def test_a_file_without_text_has_no_lines(tmp_path: Path) -> None:
    """A binary file still has its digest, and every line of it is an empty one."""
    source = SourceFile(_tracked(tmp_path, "image.bin", b"\x00\xff\n\x00"))
    assert source.lines == []
    empty = hashlib.sha256(b"").hexdigest()
    whole = hashlib.sha256(b"\x00\xff\n\x00").hexdigest()
    assert source.line_evidence(1) == f"file_sha256={whole}; line_sha256={empty}"
