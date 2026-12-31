# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 result and rendering tests
"""Verify the versioned result and the exact tabular renderings of the parity contract."""

from __future__ import annotations

import json

import pytest

from rigor_foundry.language_capabilities import LanguageName
from rigor_foundry.tier0_profile import STATUSES, Tier0Profile, Tier0Row
from rigor_foundry.tier0_repository import RepoKind
from rigor_foundry.tier0_result import (
    TIER0_RESULT_SCHEMA,
    ResultError,
    Tier0Result,
    build_result,
    render_gaps,
    render_profile_check,
    render_summary,
)
from rigor_foundry.tier0_source import CoreStage, CoreStart

COMMIT = "a" * 40
DIGEST = "b" * 64
RULES = "d" * 64
STAGE = CoreStage(CoreStart.PROJECT_TABLE, ("python", "rust"))


def _profile(*row_ids: str) -> Tier0Profile:
    """Return a profile with ``row_ids`` in order."""
    rows = tuple(
        Tier0Row(row_id, "practice", row_id[0], "phase", "all", "marker", "decided")
        for row_id in row_ids
    )
    return Tier0Profile(revision="test-v1", sha256="c" * 64, rows=rows)


PROFILE = _profile("F01", "F02", "C01")


def _result(
    name: str, kind: RepoKind, statuses: tuple[str, str, str], commit: str = COMMIT
) -> Tier0Result:
    """Return a result for ``name`` with the three statuses in profile order."""
    return build_result(
        PROFILE,
        name,
        kind,
        commit,
        dict(zip(PROFILE.row_ids, statuses, strict=True)),
        core_stage=STAGE,
        rules_sha256=RULES,
    )


def test_a_result_covers_the_profile_in_order_and_serialises() -> None:
    """The JSON form carries the schema, the profile, the revision and the counts."""
    result = build_result(
        PROFILE,
        "ALPHA",
        RepoKind.FLAGSHIP,
        COMMIT,
        {"C01": "n/a", "F02": "gap", "F01": "y"},
        {"profile": DIGEST},
        core_stage=STAGE,
        rules_sha256=RULES,
        unjudged_languages={"F02": ("rust",), "F01": ("python", "rust")},
        decided_rows={"C01": DIGEST},
        row_notes={"C01": "One line.", "F02": "Another line."},
        out_of_scope_languages={"F02": {"python": "A reason."}},
        unrelated_release_tags=("v0.1.0",),
    )
    assert result.out_of_scope_languages == (("F02", (("python", "A reason."),)),)
    assert result.row_notes == (("F02", "Another line."), ("C01", "One line."))
    assert result.unjudged_languages == (("F01", ("python", "rust")), ("F02", ("rust",)))
    assert result.cells == (("F01", "y"), ("F02", "gap"), ("C01", "n/a"))
    assert result.status("F02") == "gap"
    assert not result.unborn_head
    assert result.summary_counts() == {
        status: (1 if status in {"y", "gap", "n/a"} else 0) for status in STATUSES
    }
    document = json.loads(result.to_json())
    assert document == {
        "schema_version": TIER0_RESULT_SCHEMA,
        "profile_revision": "test-v1",
        "profile_sha256": "c" * 64,
        "rules_sha256": RULES,
        "repository": "ALPHA",
        "kind": "flagship",
        "kind_stated": True,
        "commit_sha": COMMIT,
        "unborn_head": False,
        "core_stage": {"started_by": "project-table", "languages": ["python", "rust"]},
        "cells": {"F01": "y", "F02": "gap", "C01": "n/a"},
        "unjudged_languages": {"F01": ["python", "rust"], "F02": ["rust"]},
        "out_of_scope_languages": {"F02": {"python": "A reason."}},
        "unrelated_release_tags": ["v0.1.0"],
        "not_applicable_by_decision": {"C01": DIGEST},
        "row_notes": {"F02": "Another line.", "C01": "One line."},
        "summary_counts": result.summary_counts(),
        "met_with_unjudged_language": 1,
        "evidence_digests": {"profile": DIGEST},
    }
    assert result.to_json().endswith("}\n")


@pytest.mark.parametrize(
    ("row", "note"), [("X01", "One line."), ("F01", ""), ("F01", "  "), ("F01", "Two\nlines.")]
)
def test_a_note_is_one_line_about_a_row(row: str, note: str) -> None:
    """A note on an unknown row, an empty one and one of two lines are refused."""
    with pytest.raises(ResultError, match=f"the note on row {row} is not a line of text"):
        build_result(
            PROFILE,
            "ALPHA",
            RepoKind.FLAGSHIP,
            COMMIT,
            {"F01": "y", "F02": "gap", "C01": "y"},
            core_stage=STAGE,
            rules_sha256=RULES,
            row_notes={row: note},
        )


@pytest.mark.parametrize(
    ("row", "reasons", "message"),
    [
        ("F01", {"rust": ""}, "is not asked of a language and does not say why"),
        ("F01", {"rust": "Two\nlines."}, "is not asked of a language and does not say why"),
        ("F02", {"rust": "A reason."}, "leaves out a language that it is not asked of"),
        ("F01", {"go": "A reason."}, "that the source lacks"),
        ("F01", {}, "that the source lacks"),
        ("C01", {"rust": "A reason."}, "gives no answer"),
    ],
)
def test_a_language_out_of_scope_has_a_reason(
    row: str, reasons: dict[LanguageName, str], message: str
) -> None:
    """A row cannot leave a language out silently, twice, or without having the source."""
    with pytest.raises(ResultError, match=message):
        build_result(
            PROFILE,
            "ALPHA",
            RepoKind.FLAGSHIP,
            COMMIT,
            {"F01": "y", "F02": "gap", "C01": "n/a"},
            core_stage=STAGE,
            rules_sha256=RULES,
            unjudged_languages={"F02": ("rust",)},
            out_of_scope_languages={row: reasons},
        )


def _unjudged(rows: dict[str, tuple[LanguageName, ...]]) -> Tier0Result:
    """Return a result with two met rows and an open one that leave these languages out."""
    return build_result(
        PROFILE,
        "ALPHA",
        RepoKind.FLAGSHIP,
        COMMIT,
        {"F01": "y", "F02": "gap", "C01": "y"},
        core_stage=STAGE,
        rules_sha256=RULES,
        unjudged_languages=rows,
    )


def test_the_number_of_met_rows_says_how_many_leave_a_language_out() -> None:
    """Only met rows count, and nothing is added when none leaves a language out."""
    assert _unjudged({}).met_line() == "2 met"
    assert _unjudged({"F02": ("rust",)}).met_line() == "2 met"
    both = _unjudged({"F01": ("rust",), "F02": ("rust",)})
    assert both.met_with_unjudged_language == 1
    assert both.met_line() == "2 met, 1 of them with an unjudged language"


@pytest.mark.parametrize(
    ("rows", "message"),
    [
        ({"X01": ("rust",)}, "row X01 gives no answer"),
        ({"F01": ()}, "row F01 names unjudged languages that the source lacks"),
        ({"F01": ("go",)}, "row F01 names unjudged languages that the source lacks"),
        ({"F01": ("rust", "go")}, "row F01 names unjudged languages that the source lacks"),
    ],
)
def test_a_row_leaves_out_only_languages_of_the_source(
    rows: dict[str, tuple[LanguageName, ...]], message: str
) -> None:
    """An unknown row, an empty list and a language the source lacks are refused."""
    with pytest.raises(ResultError, match=message):
        _unjudged(rows)


@pytest.mark.parametrize("status", ["n/a", "pending"])
def test_a_row_without_an_answer_names_no_language(status: str) -> None:
    """A row that does not apply or was not measured leaves nothing out."""
    with pytest.raises(ResultError, match="row C01 gives no answer and names unjudged"):
        build_result(
            PROFILE,
            "ALPHA",
            RepoKind.FLAGSHIP,
            COMMIT,
            {"F01": "y", "F02": "gap", "C01": status},
            core_stage=STAGE,
            rules_sha256=RULES,
            unjudged_languages={"C01": ("rust",)},
        )


def test_an_unborn_head_has_an_empty_commit() -> None:
    """An unborn head is recorded explicitly, with no commit id."""
    result = _result("EMPTY", RepoKind.MEMBER, ("pending", "pending", "pending"), commit="")
    assert result.unborn_head
    assert result.to_dict()["unborn_head"] is True


@pytest.mark.parametrize(
    ("repository", "commit", "statuses", "digests", "message"),
    [
        ("", COMMIT, {"F01": "y", "F02": "y", "C01": "y"}, None, "lacks a repository name"),
        ("A\tB", COMMIT, {"F01": "y", "F02": "y", "C01": "y"}, None, "tab or line break"),
        ("A\nB", COMMIT, {"F01": "y", "F02": "y", "C01": "y"}, None, "tab or line break"),
        ("A", "abc", {"F01": "y", "F02": "y", "C01": "y"}, None, "not a full commit id"),
        ("A", COMMIT, {"F01": "y", "F02": "y"}, None, r"missing \['C01'\]"),
        (
            "A",
            COMMIT,
            {"F01": "y", "F02": "y", "C01": "y", "R01": "y"},
            None,
            r"unknown \['R01'\]",
        ),
        ("A", COMMIT, {"F01": "y", "F02": "maybe", "C01": "y"}, None, "status 'maybe' outside"),
        ("A", COMMIT, {"F01": "y", "F02": "y", "C01": "y"}, {"profile": "short"}, "not a SHA-256"),
        ("A", COMMIT, {"F01": "y", "F02": "y", "C01": "y"}, {"": DIGEST}, "not a SHA-256"),
    ],
)
def test_malformed_results_are_refused(
    repository: str,
    commit: str,
    statuses: dict[str, str],
    digests: dict[str, str] | None,
    message: str,
) -> None:
    """A result that does not cover the profile exactly, or is malformed, is refused."""
    with pytest.raises(ResultError, match=message):
        build_result(
            PROFILE,
            repository,
            RepoKind.MEMBER,
            commit,
            statuses,
            digests,
            core_stage=STAGE,
            rules_sha256=RULES,
        )


@pytest.mark.parametrize("decided", [{"F01": DIGEST}, {"X01": DIGEST}, {"C01": "b" * 63}])
def test_a_decided_row_is_not_applicable_and_names_its_record(decided: dict[str, str]) -> None:
    """A met row, an unknown row and a malformed digest are refused."""
    with pytest.raises(ResultError, match="is not taken out by a decision record's digest"):
        build_result(
            PROFILE,
            "A",
            RepoKind.MEMBER,
            COMMIT,
            {"F01": "y", "F02": "y", "C01": "n/a"},
            core_stage=STAGE,
            rules_sha256=RULES,
            decided_rows=decided,
        )


def test_a_malformed_digest_of_the_rules_is_refused() -> None:
    """The digest of the audit rules has the form of every other digest."""
    with pytest.raises(ResultError, match="digest of the audit rules"):
        build_result(
            PROFILE,
            "A",
            RepoKind.MEMBER,
            COMMIT,
            dict.fromkeys(PROFILE.row_ids, "y"),
            core_stage=STAGE,
            rules_sha256="d" * 63,
        )


def test_the_tabular_renderings_follow_the_parity_contract() -> None:
    """The three renderings reproduce the established files byte for byte."""
    results = [
        _result("ALPHA", RepoKind.FLAGSHIP, ("y", "gap", "n/a")),
        _result("BETA", RepoKind.MEMBER, ("gap", "check", "owner")),
    ]
    ids = PROFILE.row_ids
    assert render_profile_check(results, ids) == (
        "repository\tkind\tF01\tF02\tC01\nALPHA\tflagship\ty\tgap\tn/a\nBETA\tmember\tgap\tcheck\towner\n"
    )
    assert render_summary(results, ids) == (
        "row\ty\tgap\tpending\tn/a\towner\tcheck\ttarget\n"
        "F01\t1\t1\t0\t0\t0\t0\t0\n"
        "F02\t0\t1\t0\t0\t0\t1\t0\n"
        "C01\t0\t0\t0\t1\t1\t0\t0\n"
    )
    expected_gaps = {
        "ALPHA": {"gap": ["F02"], "check": [], "owner": []},
        "BETA": {"gap": ["F01"], "check": ["F02"], "owner": ["C01"]},
    }
    assert render_gaps(results, ids) == json.dumps(expected_gaps, indent=1) + "\n"


@pytest.mark.parametrize("renderer", [render_profile_check, render_gaps, render_summary])
def test_renderings_refuse_results_out_of_profile_order(renderer: object) -> None:
    """A result whose rows are not the given order cannot be rendered into one table."""
    other = build_result(
        _profile("F02", "F01", "C01"),
        "GAMMA",
        RepoKind.MEMBER,
        COMMIT,
        {"F01": "y", "F02": "y", "C01": "y"},
        core_stage=STAGE,
        rules_sha256=RULES,
    )
    assert callable(renderer)
    with pytest.raises(ResultError, match="does not follow the profile row order"):
        renderer([other], PROFILE.row_ids)


@pytest.mark.parametrize("renderer", [render_profile_check, render_gaps, render_summary])
def test_renderings_refuse_a_repeated_repository(renderer: object) -> None:
    """One table holds each repository once."""
    first = _result("ALPHA", RepoKind.MEMBER, ("y", "y", "y"))
    assert callable(renderer)
    with pytest.raises(ResultError, match="repeat a repository"):
        renderer([first, first], PROFILE.row_ids)
