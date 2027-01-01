# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the published examples of an audit result
"""Hold the example of each result version against the program.

Other repositories test their readers against these files. Each was written by the program of
its version, so a changed form of the present version has to show here first.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from rigor_foundry.tier0_baseline import parse_tier0_baseline
from rigor_foundry.tier0_profile import Tier0Profile, Tier0Row
from rigor_foundry.tier0_repository import RepoKind
from rigor_foundry.tier0_result import TIER0_RESULT_SCHEMA, build_result
from rigor_foundry.tier0_source import CoreStage, CoreStart

EXAMPLES = Path(__file__).parent / "fixtures" / "tier0-result"

IDENTITY = {
    *("schema_version", "repository", "kind", "commit_sha", "unborn_head"),
    *("profile_revision", "profile_sha256"),
}
NEW_MEMBERS: tuple[set[str], ...] = (
    IDENTITY | {"cells", "summary_counts", "evidence_digests"},
    {"rules_sha256", "core_stage", "not_applicable_by_decision"},
    {"unjudged_languages", "met_with_unjudged_language", "row_notes", "kind_stated"},
    {"out_of_scope_languages", "unrelated_release_tags"},
)
"""The members that each version added, from the first."""

VERSIONS = range(1, len(NEW_MEMBERS) + 1)


def _example(version: int) -> tuple[str, dict[str, Any]]:
    """Return the text and the document of one example."""
    text = (EXAMPLES / f"v{version}.json").read_text(encoding="utf-8")
    return text, json.loads(text)


def test_every_version_up_to_the_present_one_has_an_example() -> None:
    """A new version needs an example before anybody can publish it."""
    assert sorted(path.name for path in EXAMPLES.glob("*.json")) == [
        f"v{version}.json" for version in VERSIONS
    ]
    assert f"rigor.tier0.v{VERSIONS[-1]}" == TIER0_RESULT_SCHEMA


@pytest.mark.parametrize("version", VERSIONS)
def test_a_version_adds_members_and_removes_none(version: int) -> None:
    """Each example has the members of its version, and a later program still reads it.

    Parameters
    ----------
    version : int
        The version of the result.
    """
    _text, document = _example(version)
    assert document["schema_version"] == f"rigor.tier0.v{version}"
    assert document.keys() == set().union(*NEW_MEMBERS[:version])
    assert dict(parse_tier0_baseline(document).cells) == document["cells"]


def test_the_examples_show_what_a_reader_can_meet() -> None:
    """No member is empty but the decisions, and every audit is one of the same commit."""
    documents = [_example(version)[1] for version in VERSIONS]
    assert len({document["commit_sha"] for document in documents}) == 1
    latest = documents[-1]
    empty = {name for name, value in latest.items() if value in ("", [], {}, 0)}
    assert empty == {"unborn_head", "not_applicable_by_decision"}
    for row, reasons in latest["out_of_scope_languages"].items():
        assert not reasons.keys() & set(latest["unjudged_languages"].get(row, ()))


def test_the_program_writes_the_present_example_byte_for_byte() -> None:
    """The same answers give the same file, so its form cannot change without a new example."""
    text, document = _example(VERSIONS[-1])
    rows = tuple(
        Tier0Row(row, "practice", row[0], "phase", "all", "marker", "decided")
        for row in document["cells"]
    )
    result = build_result(
        Tier0Profile(document["profile_revision"], document["profile_sha256"], rows),
        document["repository"],
        RepoKind(document["kind"]),
        document["commit_sha"],
        document["cells"],
        document["evidence_digests"],
        core_stage=CoreStage(
            CoreStart(document["core_stage"]["started_by"]),
            tuple(document["core_stage"]["languages"]),
        ),
        rules_sha256=document["rules_sha256"],
        unjudged_languages={
            row: tuple(languages) for row, languages in document["unjudged_languages"].items()
        },
        decided_rows=document["not_applicable_by_decision"],
        row_notes=document["row_notes"],
        kind_stated=document["kind_stated"],
        out_of_scope_languages=document["out_of_scope_languages"],
        unrelated_release_tags=tuple(document["unrelated_release_tags"]),
    )
    assert result.to_json() == text
