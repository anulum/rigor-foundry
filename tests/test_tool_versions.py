# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests for the versions of gate tools
"""A tool is locked at one release, in the one spelling that names it."""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from packaging.version import VERSION_PATTERN, Version

from rigor_foundry.model_primitives import require_semantic_version
from rigor_foundry.tool_versions import require_tool_version

PYTHON_VERSIONS = (
    *("0.2.0.dev1", "26.0", "2026.12", "7", "1!2.0", "1.0a0", "1.0b2.post3.dev4", "1.0rc1"),
    *("1.0+local", "1.0+0", "1.0+12.0a.b7", "1.0.post0+7"),
)
OTHER_SPELLINGS = (
    *("v1.0", "1.0.DEV1", "1.0-1", "1.0alpha1", "1.0.a1", "1.0a", "01.0", "1.00", "0!1.0"),
    *(
        "1.0c1",
        "1.0post1",
        "1.0-dev1",
        "1.0+Local",
        "1.0+01",
        "1.0+a_b",
        "1.0.dev01",
        "1.0.post",
        " 1.0",
        "1.0\n",
    ),
)


@pytest.mark.parametrize("value", (*PYTHON_VERSIONS, *OTHER_SPELLINGS))
def test_a_python_version_is_taken_in_its_normal_form_only(value: str) -> None:
    """The packaging library decides which of the spellings of a version is the normal one."""
    normal = str(Version(value)) == value
    assert normal is (value in PYTHON_VERSIONS)
    if normal:
        assert require_tool_version(value, "version") == value
        return
    with pytest.raises(ValueError, match="version must be a semantic version or a Python version"):
        require_tool_version(value, "version")


@pytest.mark.parametrize(
    "value", ["latest", "1.x", "1..0", ">=1.0", "1.0+", "1.0.0-01", "\u0661.0"]
)
def test_a_text_that_names_no_release_is_no_tool_version(value: str) -> None:
    """A tool is locked at one release, not at a range or a moving name."""
    with pytest.raises(ValueError, match="version must be a semantic version or a Python version"):
        require_tool_version(value, "version")


def test_a_tool_version_may_be_semantic_and_must_be_text() -> None:
    """Tools of other languages count their versions as semantic versioning does."""
    assert require_tool_version("1.0.0-alpha.1+build.01", "version") == "1.0.0-alpha.1+build.01"
    with pytest.raises(ValueError, match="version must be"):
        require_tool_version(1.0, "version")


def test_a_refusal_tells_one_reason() -> None:
    """The reason of the semantic form alone would mislead whoever locks a Python tool."""
    with pytest.raises(ValueError, match="or a Python version") as refused:
        require_tool_version("latest", "version")
    assert refused.value.__cause__ is None and refused.value.__suppress_context__


def _accepted(validator: Callable[[object, str], object], value: str) -> bool:
    """Say whether the validator takes the value."""
    try:
        validator(value, "version")
    except ValueError:
        return False
    return True


@settings(max_examples=100, deadline=None)
@given(st.from_regex(re.compile(VERSION_PATTERN, re.VERBOSE | re.ASCII), fullmatch=True))
def test_every_spelling_of_a_python_version_agrees_with_the_packaging_library(value: str) -> None:
    """Of all spellings one is taken, unless the spelling is a semantic version too."""
    normal = str(Version(value))
    assert _accepted(require_tool_version, normal)
    assert _accepted(require_tool_version, value) is (
        value == normal or _accepted(require_semantic_version, value)
    )


def test_a_very_long_text_is_refused_at_once() -> None:
    """A pattern that tries the parts in every way would not end within the test's time."""
    for text in ("0" * 1_000_000, "1" + ".0" * 1_000_000 + "_", "1+0" + ".0a" * 500_000 + "_"):
        assert not _accepted(require_tool_version, text)
