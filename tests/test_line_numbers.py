# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the line numbers that every reader of a file shares
"""A line has the number that an editor shows, whatever characters stand above it."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.candidate_anchor import TrackedBlobAnchor
from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.line_numbers import LineNumbers, text_lines
from rigor_foundry.scanner import scan_repository
from rigor_foundry.workflow_yaml import WorkflowFormatError, parse_workflow_yaml

# What str.splitlines takes for the end of a line and no reader of a source file does.
_NO_LINE_ENDS = ("\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")
_LINES = ["first", *(f"a{character}b" for character in _NO_LINE_ENDS), "", "last"]


@pytest.mark.parametrize("end", ["\n", "\r\n", "\r"])
def test_a_text_has_the_lines_that_python_counts(end: str) -> None:
    """Three line ends count, every other character belongs to its line."""
    assert text_lines(end.join(_LINES)) == _LINES
    assert text_lines(end.join(_LINES) + end) == _LINES
    assert text_lines(end) == [""]
    assert text_lines("") == []
    assert text_lines("one\r\ntwo\rthree\n\nfour") == ["one", "two", "three", "", "four"]


@pytest.mark.parametrize("last", ["", "\n"])
@pytest.mark.parametrize("end", ["\n", "\r\n", "\r"])
def test_every_place_and_every_span_belong_to_these_lines(end: str, last: str) -> None:
    """Each character has the number of its line, and the spans give the text back."""
    text = end.join(_LINES) + last
    numbers = LineNumbers(text)
    position = 0
    for number, line in enumerate(_LINES, start=1):
        whole = numbers.span(number, number)
        assert whole.rstrip("\r\n") == line
        assert {numbers.at(position + step) for step in range(len(whole))} == {number}
        position += len(whole)
    assert position == len(text)
    assert numbers.at(-1) == 1
    assert numbers.at(len(text)) == numbers.at(len(text) + 9) == len(_LINES)
    assert numbers.span(1, len(_LINES)) == numbers.span(1, 999) == text
    assert numbers.span(2, 3) == _LINES[1] + end + _LINES[2] + end


def test_an_empty_text_has_one_place_and_no_text() -> None:
    """A finding on an empty file is on its first line."""
    numbers = LineNumbers("")
    assert numbers.at(0) == 1
    assert numbers.span(1, 1) == ""


@pytest.mark.parametrize("character", _NO_LINE_ENDS)
def test_such_a_character_moves_no_finding_to_another_line(character: str, tmp_path: Path) -> None:
    """Number and digest of a finding are those of the line that an editor shows."""
    repository = GitRepository.create(tmp_path / "repository")
    skip = "@pytest.mark.sk" + "ip"
    lines = {
        "src/pkg/evaluated.py": ("AS001-dynamic-code-execution", "eval('1')"),
        "src/pkg/names.py": ("AA001-unbound-api-manifest", "__all__ = ['one']"),
        "docs/guide.md": ("DC002-doc-version-drift", "Install pkg-name==0.9.0 now."),
        "Dockerfile": ("DK001-unpinned-base-image", "FROM python:3.12"),
        "requirements/app.txt": ("SC002-vcs-url-requirement", "git+https://example.org/a.git"),
        "tests/test_left_out.py": ("TA003-skip-or-xfail", f"{skip}()"),
    }
    for name, (_, line) in lines.items():
        repository.write_text(name, f"# above{character}\n{line}\n")
    repository.write_text("pyproject.toml", '[project]\nname = "pkg-name"\nversion = "1.0.0"\n')
    repository.commit()
    report = scan_repository(repository.root)
    for name, (rule, line) in lines.items():
        (found,) = (x for x in report.candidates if x.path == name and x.rule_id == rule)
        assert found.anchor.line_start == 2, name
        digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
        # The rules on tests name the line and state no digest of it.
        assert digest in found.evidence or rule.startswith("TA"), name


@pytest.mark.parametrize("character", ["\x85", "\u2028", "\u2029"])
def test_what_ends_a_line_for_yaml_moves_no_finding_in_a_workflow(
    character: str, tmp_path: Path
) -> None:
    """YAML 1.1 ends a line at three more characters. The finding still names the file's line."""
    repository = GitRepository.create(tmp_path / "repository")
    step = "    - uses: actions/checkout@v4\n"
    text = f"on: push\nname: 'a{character}b'\njobs:\n  one:\n    runs-on: x\n    steps:\n{step}"
    repository.write_text(".github/workflows/one.yml", text)
    repository.write_text(".github/workflows/two.yml", f"name: 'a{character}b'\non: [push\n")
    repository.commit()
    found = {item.path[-7:]: item for item in scan_repository(repository.root).candidates}
    first = found["one.yml"]
    assert first.rule_id == "GA001-unpinned-action-reference"
    assert (first.anchor.line_start, first.anchor.line_end) == (7, 7)
    assert hashlib.sha256(step.encode("utf-8")).hexdigest() in first.evidence
    assert found["two.yml"].rule_id == "GV006-unscanned-github-actions"
    assert found["two.yml"].anchor.line_start == 2


def test_a_value_at_the_end_of_a_workflow_is_on_its_last_line() -> None:
    """The place behind the last character counts as the last line, not as one behind it."""
    (pair,) = parse_workflow_yaml("name:\n").pairs
    assert (pair[1].line, pair[1].end_line) == (1, 1)
    with pytest.raises(WorkflowFormatError) as refused:
        parse_workflow_yaml("on: [push\n")
    assert refused.value.line == 1


@pytest.mark.parametrize("character", ["\x85", "\u2028", "\u2029"])
def test_a_separator_in_a_notebook_moves_no_finding(character: str, tmp_path: Path) -> None:
    """JSON allows these characters in a string, and the span is that of the named lines."""
    repository = GitRepository.create(tmp_path / "repository")
    cells = [
        {"cell_type": "markdown", "metadata": {}, "source": f"a{character}b"},
        {
            "cell_type": "code",
            "execution_count": None,
            "metadata": {},
            "outputs": [],
            "source": "eval('1')",
        },
    ]
    document = {
        "cells": cells,
        "metadata": {"language_info": {"name": "python"}},
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    text = json.dumps(document, indent=1, ensure_ascii=False) + "\n"
    repository.write_text("notebooks/one.ipynb", text)
    repository.commit()
    (found,) = (
        item
        for item in scan_repository(repository.root).candidates
        if item.rule_id == "AS001-dynamic-code-execution"
    )
    line = next(n for n, each in enumerate(text.split("\n"), start=1) if "eval" in each)
    assert found.anchor.line_start == line
    written = text.split("\n")[line - 1] + "\n"
    assert hashlib.sha256(written.encode("utf-8")).hexdigest() in found.evidence


def test_an_anchor_refuses_a_line_that_no_editor_shows(tmp_path: Path) -> None:
    """A form feed does not give a file a second line to point at."""
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("notes.txt", "a\fb\n")
    repository.commit()
    (item,) = (x for x in load_git_inventory(repository.root).files if x.path == "notes.txt")
    assert TrackedBlobAnchor.build(item, line_start=1).line_end == 1
    with pytest.raises(ValueError, match="line"):
        TrackedBlobAnchor.build(item, line_start=2)
