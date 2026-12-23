# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the line readers of YAML for tier0-audit
"""Read single lines and block scalars as the readers of workflows and hooks do."""

from __future__ import annotations

import pytest

from rigor_foundry.tier0_yaml_lines import (
    BLOCK_SCALAR_RE,
    read_block_scalar,
    split_key_value,
    strip_comment,
    unquote,
)


@pytest.mark.parametrize(
    ("line", "kept"),
    [
        ("# only a comment", ""),
        ("  key: value  # why", "  key: value"),
        ("  key: value\t# why", "  key: value"),
        ("  key: value  ", "  key: value"),
        ("run: echo e#f", "run: echo e#f"),
        ("run: echo 'c # d' # why", "run: echo 'c # d'"),
        ('run: echo "a # b" # why', 'run: echo "a # b"'),
        ('run: "it\'s # text" # why', 'run: "it\'s # text"'),
        ("run: 'say \" # text' # why", "run: 'say \" # text'"),
        ('run: "say \\"hi\\" # text"', 'run: "say \\"hi\\" # text"'),
        ('run: "one \\" # text"', 'run: "one \\" # text"'),
        ('run: "a\\\\" # why', 'run: "a\\\\"'),
        ("run: a\\ # why", "run: a\\"),
        ("run: 'a\\' # why", "run: 'a\\'"),
        ("", ""),
    ],
)
def test_a_comment_starts_at_a_hash_outside_quotes(line: str, kept: str) -> None:
    """A ``#`` in quotes or inside a word is text; a backslash escapes only in double quotes.

    Parameters
    ----------
    line : str
        The line as it stands in the file.
    kept : str
        The line without its comment.
    """
    assert strip_comment(line) == kept


@pytest.mark.parametrize(
    ("value", "scalar"),
    [
        ("plain", "plain"),
        ("  spaced  ", "spaced"),
        ("'single'", "single"),
        ('"double"', "double"),
        ("' inner '", "inner"),
        ("''", ""),
        ("'", "'"),
        ("'mixed\"", "'mixed\""),
        ("a'b'", "a'b'"),
        ("|x|", "|x|"),
        ("", ""),
    ],
)
def test_one_pair_of_equal_quotes_is_taken_away(value: str, scalar: str) -> None:
    """A single quote character or two different ones are part of the value.

    Parameters
    ----------
    value : str
        The value behind a key.
    scalar : str
        The value that a rule reads.
    """
    assert unquote(value) == scalar


@pytest.mark.parametrize(
    ("content", "pair"),
    [
        ("key: value", ("key", "value")),
        ("key:", ("key", "")),
        ("key:   ", ("key", "")),
        ("key : value ", ("key", "value")),
        ('"id-token": write', ("id-token", "write")),
        ("'on': push", ("on", "push")),
        ("a.b_c-1: [x, y]", ("a.b_c-1", "[x, y]")),
        ("url: https://example.org/a:b", ("url", "https://example.org/a:b")),
        ("https://example.org", None),
        ("two words: value", None),
        ("- key: value", None),
        ("", None),
    ],
)
def test_a_line_is_split_at_the_colon_behind_its_key(
    content: str, pair: tuple[str, str] | None
) -> None:
    """A colon with no space behind it does not end a key.

    Parameters
    ----------
    content : str
        The line without indentation and comment.
    pair : tuple[str, str] | None
        The key and the value, or ``None`` for another form.
    """
    assert split_key_value(content) == pair


@pytest.mark.parametrize("header", ["|", ">", "|-", ">-", "|+", ">+", "|2", ">-2"])
def test_a_block_header_is_the_whole_value(header: str) -> None:
    """Style, chomping sign and indentation digit form a header; more text does not.

    Parameters
    ----------
    header : str
        A header that YAML allows.
    """
    assert BLOCK_SCALAR_RE.fullmatch(header)
    assert not BLOCK_SCALAR_RE.fullmatch(f"{header} text")
    assert not BLOCK_SCALAR_RE.fullmatch(f"x{header}")


@pytest.mark.parametrize(
    ("header", "body", "text"),
    [
        ("|", ["    a", "", "    b"], "a\n\nb"),
        ("|", ["", "    a"], "\na"),
        ("|", ["    a", "      deeper", "    b"], "a\ndeeper\nb"),
        (">", ["    a", "    b"], "a b"),
        (">-", ["    a", "", "    b", "    c"], "a\nb c"),
        (">", ["    a", "", "", "    b"], "a\n\nb"),
        (">", ["    a", "      deeper", "    b"], "a\ndeeper\nb"),
        (">", ["", "    a", "    b"], "\na b"),
        ("|", [], ""),
        (">", ["", ""], ""),
    ],
)
def test_a_block_keeps_or_folds_its_lines(header: str, body: list[str], text: str) -> None:
    """The block ends before the next text that is not deeper than its key, or with the file.

    Parameters
    ----------
    header : str
        The block's header.
    body : list[str]
        Its lines.
    text : str
        What the block says.
    """
    lines = [f"  key: {header}", *body]
    assert read_block_scalar(lines, 1, 2, header) == (text, len(lines))
    for follower in ("  next: value", "- item"):
        assert read_block_scalar([*lines, follower, "    late"], 1, 2, header) == (
            text,
            len(lines),
        )


def test_a_block_keeps_its_lines_where_no_header_is_given() -> None:
    """A reader that only passes over a block need not name its style."""
    assert read_block_scalar(["key: |", "  a", "  b"], 1, 0) == ("a\nb", 3)
