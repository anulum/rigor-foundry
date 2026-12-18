# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — header years against an admitted base, at the audit's UTC year
"""Hold header years to the current UTC year on changed files and to 2026 on the rest."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_base import BaseAdmission, admit_base, parse_release_base
from rigor_foundry.standards_headers import (
    HEADER_REGION,
    MINIMUM_EXISTING_END_YEAR,
    YearLine,
    check_years,
    evaluate_headers,
    year_lines,
)
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

NOW = datetime(2026, 7, 2, 12, tzinfo=UTC)


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def header(end: int, *, concepts: str = "1996", code: str = "2020") -> str:
    """Return a Python header whose lines end in ``end``."""
    return f"# © Concepts {concepts}–{end} Owner.\n# © Code {code}–{end} Owner.\n"


def sidecar(end: int) -> str:
    """Return a ``.license`` sidecar whose provenance lines end in ``end``."""
    # The sidecar's tags are test data, not this file's licence.
    # REUSE-IgnoreStart
    return (
        "# SPDX-License-Identifier: Apache-2.0\n"
        f"SPDX-FileCopyrightText: 1996-{end} Owner <owner@example.invalid> (concepts)\n"
        f"SPDX-FileCopyrightText: 2020-{end} Owner <owner@example.invalid> (code)\n"
    )
    # REUSE-IgnoreEnd


def _codes(lines: str, *, changed: bool, year: int = 2026) -> list[str]:
    """Return the finding codes against one file's text."""
    parsed = year_lines(enumerate(lines.splitlines(), start=1))
    return [code for code, _detail in check_years(parsed, changed=changed, year=year)]


def test_the_rule_floor_is_the_pinned_profiles_minimum_existing_end_year() -> None:
    """Keep the floor and the header region the rule documents."""
    assert MINIMUM_EXISTING_END_YEAR == 2026
    assert HEADER_REGION == 20


def test_header_lines_are_read_in_both_forms_and_nothing_else() -> None:
    """Read the symbol and labelled sidecar forms; skip unlabelled, other and late lines."""
    text = (
        "# © Concepts 1996–2026 Owner.\n"
        "// © Code 2020-2027 Owner.\n"
        "SPDX-FileCopyrightText: 1996-2026 Owner <o@example.invalid> (concepts)\n"
        "SPDX-FileCopyrightText: 2019 Someone Else\n"
        "SPDX-FileCopyrightText: 2020 Owner (code)\n"
        "# © Concepts 19960–2026\n"
        "# © 2026 Other Owner\n"
    )
    late = [(HEADER_REGION + 1, "# © Code 2020–2020 Owner.")]
    lines = year_lines([*enumerate(text.splitlines(), start=1), *late])
    assert lines == (
        YearLine("concepts", 1996, 2026, 1),
        YearLine("code", 2020, 2027, 2),
        YearLine("concepts", 1996, 2026, 3),
        YearLine("code", 2020, None, 5),
    )


def test_a_current_pair_holds_whether_or_not_the_file_changed() -> None:
    """Find nothing against a canonical pair ending in the current year."""
    assert _codes(header(2026), changed=True) == []
    assert _codes(header(2026), changed=False) == []
    assert _codes(sidecar(2026), changed=True) == []


@pytest.mark.parametrize(
    ("text", "changed", "codes"),
    [
        (header(2025), True, ["header-stale-year"]),
        (header(2025), False, ["header-stale-year"]),
        (header(2027), False, ["header-future-year"]),
        ("# © Concepts 1996–2026 Owner.\n", False, ["header-incomplete"]),
        ("SPDX-FileCopyrightText: 2020-2026 O (code)\n", False, ["header-incomplete"]),
        ("# © Concepts 1996 Owner.\n# © Code 2020 Owner.\n", True, ["header-single-year"] * 2),
        (header(2026, concepts="1997"), False, ["header-wrong-start"]),
        (header(2026, code="2021"), False, ["header-wrong-start"]),
        (
            "# © Concepts 1996–2026 Owner.\n# © Code 2020–2025 Owner.\n",
            True,
            ["header-mixed-years", "header-stale-year"],
        ),
    ],
)
def test_each_way_a_header_fails_has_its_own_code(
    text: str, changed: bool, codes: list[str]
) -> None:
    """Refuse a stale, future, incomplete, single, wrongly started or mixed header."""
    assert _codes(text, changed=changed) == codes


def test_an_unchanged_file_keeps_any_end_year_from_2026_to_now() -> None:
    """Accept 2026 on an unchanged file in 2027, and require 2027 on a changed one."""
    assert _codes(header(2026), changed=False, year=2027) == []
    assert _codes(header(2026), changed=True, year=2027) == ["header-stale-year"]
    assert _codes(header(2027), changed=True, year=2027) == []


@pytest.fixture
def repository(tmp_path: Path) -> tuple[GitRepository, str]:
    """Return a repository with a base commit and a tip that changes some files."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("kept.py", header(2026))
    repository.write_text("old.py", header(2025))
    repository.write_text("edited.py", header(2026) + "one\n")
    repository.write_text("data.json", "{}\n")
    repository.write_text("data.json.license", sidecar(2026))
    repository.write_text("late.py", "x = 1\n" * HEADER_REGION + "# © Code 2020–2019 fixture\n")
    base = repository.commit()
    repository.write_text("edited.py", header(2026) + "two\n")
    repository.write_text("added.py", header(2025))
    repository.write_text("data.json", '{"changed": true}\n')
    repository.write_text("README.md", "# Demo\n")
    repository.write_text("late.py", "x = 2\n" * HEADER_REGION + "# © Code 2020–2019 fixture\n")
    repository.commit()
    return repository, base


def _admission(repository: GitRepository, base: str) -> tuple[CommittedTree, BaseAdmission]:
    """Return the tree at the tip and the admission of a release record naming ``base``."""
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    record: dict[str, Any] = {
        "schema_version": "rigor.standards.release-base.v1",
        "repository": "demo",
        "release": "v1.0.0",
        "release_commit": base,
        "tip_commit": tree.revision,
    }
    admission = admit_base(parse_release_base(json.dumps(record).encode()), tree, "demo")
    return tree, admission


def _findings(block: dict[str, Any]) -> list[tuple[str, str]]:
    """Return each finding's path and code."""
    return [(finding["path"], finding["code"]) for finding in block["findings"]]


def test_changed_files_need_the_current_year_and_unchanged_files_2026(
    repository: tuple[GitRepository, str],
) -> None:
    """Find the stale added and unchanged files, list headerless changes, read the sidecar."""
    tree, admission = _admission(*repository)
    block: dict[str, Any] = evaluate_headers(tree, admission, pinned=True, audited_at=NOW)
    assert _findings(block) == [("added.py", "header-stale-year"), ("old.py", "header-stale-year")]
    assert block["assessed"] is True
    assert block["complete"] is False
    assert (block["year"], block["changed_files"], block["checked_files"]) == (2026, 5, 5)
    assert block["without_header"] == ["README.md", "late.py"]
    assert [reason["code"] for reason in block["reasons"]] == ["header-years"]
    assert block["base"]["pinned"] is True


def test_the_year_is_the_utc_year_of_the_audit_instant(
    repository: tuple[GitRepository, str],
) -> None:
    """Hold changed files and sidecars to 2027 just after midnight UTC, whatever the offset."""
    tree, admission = _admission(*repository)
    west = datetime(2026, 12, 31, 23, 30, tzinfo=timezone(timedelta(hours=-1)))
    block: dict[str, Any] = evaluate_headers(tree, admission, pinned=True, audited_at=west)
    assert block["year"] == 2027
    assert _findings(block) == [
        ("added.py", "header-stale-year"),
        ("data.json.license", "header-stale-year"),
        ("edited.py", "header-stale-year"),
        ("old.py", "header-stale-year"),
    ]
    east = datetime(2027, 1, 1, 0, 30, tzinfo=timezone(timedelta(hours=2)))
    assert evaluate_headers(tree, admission, pinned=True, audited_at=east)["year"] == 2026


def test_a_clean_comparison_is_complete_only_with_a_pinned_base(tmp_path: Path) -> None:
    """Complete a pinned clean comparison; an unpinned one only diagnoses."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("kept.py", header(2026))
    base = repository.commit()
    repository.write_text("added.py", header(2026))
    repository.commit()
    tree, admission = _admission(repository, base)
    pinned: dict[str, Any] = evaluate_headers(tree, admission, pinned=True, audited_at=NOW)
    assert (pinned["complete"], pinned["findings"], pinned["reasons"]) == (True, [], [])
    unpinned: dict[str, Any] = evaluate_headers(tree, admission, pinned=False, audited_at=NOW)
    assert unpinned["complete"] is False
    assert [reason["code"] for reason in unpinned["reasons"]] == ["base-not-pinned"]


def test_without_an_admitted_base_nothing_is_checked(
    repository: tuple[GitRepository, str],
) -> None:
    """Leave the block unassessed without a record, and with a refused one."""
    tree, _admitted = _admission(*repository)
    missing: dict[str, Any] = evaluate_headers(tree, None, pinned=False, audited_at=NOW)
    assert (missing["assessed"], missing["complete"], missing["base"]) == (False, False, None)
    assert [reason["code"] for reason in missing["reasons"]] == ["base-missing"]
    record = parse_release_base(
        json.dumps(
            {
                "schema_version": "rigor.standards.release-base.v1",
                "repository": "demo",
                "release": "v1.0.0",
                "release_commit": tree.revision,
                "tip_commit": tree.revision,
            }
        ).encode()
    )
    refused: dict[str, Any] = evaluate_headers(
        tree, admit_base(record, tree, "demo"), pinned=True, audited_at=NOW
    )
    assert (refused["assessed"], refused["checked_files"]) == (False, 0)
    assert [reason["code"] for reason in refused["reasons"]] == ["base-is-tip"]
    assert refused["base"]["admitted"] is False
