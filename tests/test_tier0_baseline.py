# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of a tier0-audit result compared with an earlier one
"""Compare results by their rows, and through ``rigor tier0-audit --baseline``."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from standards_support import TIER0_PROFILE_BYTES, TIER0_PROFILE_SHA256

from rigor_foundry.cli import main
from rigor_foundry.language_capabilities import LanguageName
from rigor_foundry.tier0_baseline import (
    TIER0_RESULT_V1_SCHEMA,
    TIER0_RESULT_V2_SCHEMA,
    TIER0_RESULT_V3_SCHEMA,
    BaselineError,
    RowChange,
    Tier0Baseline,
    Tier0Comparison,
    compare_with_baseline,
    parse_tier0_baseline,
)
from rigor_foundry.tier0_profile import STATUSES, Tier0Profile, Tier0Row
from rigor_foundry.tier0_repository import RepoKind
from rigor_foundry.tier0_result import TIER0_RESULT_SCHEMA, Tier0Result, build_result
from rigor_foundry.tier0_source import CoreStage, CoreStart

ROWS = ("F01", "F02", "P01", "C01", "C02", "R01", "T01")
PROFILE = Tier0Profile(
    revision="test-v1",
    sha256="c" * 64,
    rows=tuple(
        Tier0Row(row_id, "practice", row_id[0], "phase", "all", "marker", "decided")
        for row_id in ROWS
    ),
)
RULES = "d" * 64
MET = dict.fromkeys(ROWS, "y")


def _result(
    cells: dict[str, str],
    *,
    commit: str = "b" * 40,
    rules: str = RULES,
    snapshot: bool = True,
    repository_profile: bool = False,
    languages: tuple[LanguageName, ...] = ("python", "shell"),
    unjudged: dict[str, tuple[LanguageName, ...]] | None = None,
    notes: dict[str, str] | None = None,
) -> Tier0Result:
    """Return a result in which every row is met unless ``cells`` says otherwise."""
    given = {"snapshot": snapshot, "repository-profile": repository_profile}
    return build_result(
        PROFILE,
        "demo",
        RepoKind.FLAGSHIP,
        commit,
        MET | cells,
        {name: "e" * 64 for name, present in given.items() if present},
        core_stage=CoreStage(CoreStart.SOURCE, languages),
        rules_sha256=rules,
        unjudged_languages=unjudged,
        row_notes=notes,
    )


def _baseline(cells: dict[str, str], **changes: Any) -> Tier0Baseline:
    """Return what a comparison reads from such a result after it was stored."""
    stored = json.loads(_result(cells, commit="a" * 40, **changes).to_json())
    return parse_tier0_baseline(stored)


def _compare(before: dict[str, str], now: dict[str, str]) -> Tier0Comparison:
    """Compare two results that differ from a met repository in these rows."""
    return compare_with_baseline(_baseline(before), _result(now))


LOST = "lost"
UNREACHED = "met before, not measured now"
WITHDRAWN = "does not apply now, needs a written reason"
OPENED = "open now, not open before"
UNMEASURED = "not measured now"
MET_NOW = "met now"
OTHER = "another answer"
ORDER = ("y", "gap", "check", "owner", "target", "pending", "n/a")
MEANING = {
    "y": ("", LOST, LOST, LOST, LOST, UNREACHED, WITHDRAWN),
    "gap": (MET_NOW, "", OTHER, OTHER, OTHER, UNMEASURED, WITHDRAWN),
    "check": (MET_NOW, OTHER, "", OTHER, OTHER, UNMEASURED, WITHDRAWN),
    "owner": (MET_NOW, OTHER, OTHER, "", OTHER, UNMEASURED, WITHDRAWN),
    "target": (MET_NOW, OPENED, OPENED, OPENED, "", UNMEASURED, WITHDRAWN),
    "pending": (MET_NOW, OPENED, OPENED, OPENED, OTHER, "", OTHER),
    "n/a": (MET_NOW, OPENED, OPENED, OPENED, OTHER, UNMEASURED, ""),
}
"""What each change means, by the earlier status and, in the order above, the present one."""


def test_every_change_of_a_status_has_its_meaning() -> None:
    """The table holds every status in both directions, and the comparison agrees with it."""
    assert set(ORDER) == set(MEANING) == set(STATUSES)
    for before, meanings in MEANING.items():
        for now, meaning in zip(ORDER, meanings, strict=True):
            if now != before:
                assert RowChange("C01", before, now).kind.value == meaning, (before, now)


def test_a_comparison_names_the_changed_rows_in_the_order_of_the_profile() -> None:
    """An unchanged row is no change, whatever its status is."""
    comparison = _compare(
        {"C02": "gap", "F02": "check"}, {"C02": "gap", "R01": "gap", "F01": "n/a"}
    )
    assert comparison.changes == (
        RowChange("F01", "y", "n/a"),
        RowChange("F02", "check", "y"),
        RowChange("R01", "y", "gap"),
    )


def test_open_rows_are_counted_over_the_rows_that_both_runs_measured() -> None:
    """Rows that are pending in one of the runs change neither number."""
    comparison = _compare(
        {"F01": "gap", "F02": "check", "P01": "pending", "C01": "owner", "R01": "gap"},
        {"F01": "gap", "P01": "gap", "C01": "n/a", "C02": "target", "R01": "pending"},
    )
    assert comparison.open_rows == (5, 3, 1)


@pytest.mark.parametrize(
    ("before", "now", "failures"),
    [
        ({"C01": "gap"}, {"C01": "gap"}, ()),
        ({"C01": "gap"}, {"C01": "y"}, ()),
        ({"C01": "gap", "C02": "gap"}, {"C01": "y", "C02": "gap", "F01": "gap"}, (LOST,)),
        ({}, {"C01": "gap"}, (LOST, "rose")),
        ({}, {"T01": "target"}, (LOST,)),
        ({}, {"C01": "pending"}, ("measured",)),
        ({"R01": "gap"}, {"R01": "pending"}, ()),
        ({"C01": "n/a"}, {"C01": "gap"}, ("rose",)),
        ({"C01": "n/a", "C02": "gap"}, {"C01": "gap"}, ()),
        ({"C01": "pending", "C02": "pending"}, {"C01": "gap", "C02": "check"}, ()),
        ({}, {"F01": "n/a"}, ()),
    ],
)
def test_a_baseline_is_held_when_no_met_row_is_lost_and_no_open_row_is_added(
    before: dict[str, str], now: dict[str, str], failures: tuple[str, ...]
) -> None:
    """A stage that starts, a row that no longer applies and a closed row do not fail it."""
    reasons = {
        LOST: "a met row is lost",
        "measured": "a met row was not measured",
        "rose": "the number of open rows rose",
    }
    comparison = _compare(before, now)
    assert comparison.failures == tuple(reasons[failure] for failure in failures)
    last = comparison.report().splitlines()[-1]
    assert last == (
        "baseline not held: " + "; ".join(comparison.failures) if failures else "baseline held"
    )


def test_the_report_has_one_line_for_each_kind_of_change() -> None:
    """The lost rows come first and the verdict last."""
    comparison = _compare(
        {"C01": "gap", "C02": "check", "T01": "target"},
        {
            "F01": "gap",
            "F02": "check",
            "P01": "pending",
            "C02": "gap",
            "R01": "n/a",
            "T01": "target",
        },
    )
    assert comparison.report() == (
        f"compared with demo at {'a' * 40}\n"
        "lost: F01 (y to gap), F02 (y to check)\n"
        "met before, not measured now: P01 (y to pending)\n"
        "does not apply now, needs a written reason: R01 (y to n/a)\n"
        "met now: C01 (gap to y)\n"
        "another answer: C02 (check to gap)\n"
        "open among the 6 rows measured in both runs: 2 before, 3 now\n"
        "this run: 1 met\n"
        "baseline not held: a met row is lost; a met row was not measured; "
        "the number of open rows rose\n"
    )


def test_the_report_names_the_rows_that_leave_a_language_out() -> None:
    """The number of met rows and one line for each language stand before the verdict."""
    result = _result(
        {"C02": "gap"},
        languages=("go", "python", "rust"),
        unjudged={"C01": ("go", "rust"), "C02": ("go",), "R01": ("rust",)},
    )
    report = compare_with_baseline(_baseline({"C02": "gap"}), result).report()
    assert report.splitlines()[-4:] == [
        "this run: 6 met, 2 of them with an unjudged language",
        "rows that say nothing about go: C01 (y), C02 (gap)",
        "rows that say nothing about rust: C01 (y), R01 (y)",
        "baseline held",
    ]


def test_the_report_names_the_decision_that_took_a_row_out() -> None:
    """The written reason of such a row is the record that the result names."""
    result = build_result(
        PROFILE,
        "demo",
        RepoKind.FLAGSHIP,
        "b" * 40,
        MET | {"F01": "n/a", "F02": "n/a"},
        {"snapshot": "e" * 64},
        core_stage=CoreStage(CoreStart.SOURCE, ("python",)),
        rules_sha256=RULES,
        decided_rows={"F01": "f" * 64},
    )
    report = compare_with_baseline(_baseline({"F01": "gap", "F02": "gap"}), result).report()
    assert (
        "does not apply now, needs a written reason: "
        f"F01 (gap to n/a by decision {'f' * 64}), F02 (gap to n/a)\n"
    ) in report


def test_the_report_repeats_the_notes_of_this_run() -> None:
    """A note stands before the verdict, whether its row changed or not."""
    noted = _result({"P01": "check"}, notes={"P01": "State it.", "F01": "Read it."})
    lines = compare_with_baseline(_baseline({"P01": "check"}), noted).report().splitlines()
    assert lines[-3:] == ["note on F01: Read it.", "note on P01: State it.", "baseline held"]


def test_the_report_says_which_stage_started() -> None:
    """Rows of a stage that starts between the runs are open and not lost."""
    waiting: dict[str, str] = dict.fromkeys(("P01", "C01", "C02", "R01"), "pending")
    comparison = _compare(
        waiting, {"C01": "gap", "C02": "n/a", "P01": "check"} | {"R01": "pending"}
    )
    assert comparison.failures == ()
    assert [line for line in comparison.report().splitlines() if "started" in line] == [
        "the core stage started: its rows were pending before, so none of them is lost "
        "(started by first-party-source; languages: python, shell)",
        "the publication stage started: its rows were pending before, so none of them is lost",
    ]
    released = _compare({"R01": "pending", "C01": "pending"}, {"R01": "gap", "C01": "gap"})
    assert [line for line in released.report().splitlines() if "started" in line] == [
        "the release stage started: its rows were pending before, so none of them is lost"
    ]


def test_a_started_stage_without_source_says_so() -> None:
    """A packaging table alone starts the core stage, with no language to name."""
    waiting = {"C01": "pending", "C02": "pending"}
    result = _result({}, languages=())
    report = compare_with_baseline(_baseline(waiting), result).report()
    assert "languages: none)" in report


@pytest.mark.parametrize(
    "schema",
    [TIER0_RESULT_V1_SCHEMA, TIER0_RESULT_V2_SCHEMA, TIER0_RESULT_V3_SCHEMA, TIER0_RESULT_SCHEMA],
)
def test_the_report_says_when_other_rules_made_the_baseline(schema: str) -> None:
    """The first schema does not name its rules, the later ones can name others."""
    stored = json.loads(_result({}, commit="", rules="f" * 64).to_json())
    stored["schema_version"] = schema
    if schema == TIER0_RESULT_V1_SCHEMA:
        del stored["rules_sha256"], stored["core_stage"]
    baseline = parse_tier0_baseline(stored)
    assert baseline.rules_sha256 == (None if schema == TIER0_RESULT_V1_SCHEMA else "f" * 64)
    lines = compare_with_baseline(baseline, _result({})).report().splitlines()
    assert lines == [
        "compared with demo at a repository without a commit",
        "the baseline was not made with the audit rules of this run, so a changed rule can be the "
        "reason for a changed row; audit the baseline's commit again to tell them apart",
        "open among the 7 rows measured in both runs: 0 before, 0 now",
        "this run: 7 met",
        "baseline held",
    ]


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        (
            {"schema_version": "rigor.tier0.v5"},
            r"must be one of rigor\.tier0\.v1, rigor\.tier0\.v2, "
            r"rigor\.tier0\.v3, rigor\.tier0\.v4$",
        ),
        ({"schema_version": None}, "baseline schema must be"),
        ({"repository": None}, "repository must be a string"),
        ({"kind": 3}, "kind must be a string"),
        ({"commit_sha": "a" * 39}, "full commit id or empty"),
        ({"commit_sha": "a" * 40 + "\n"}, "full commit id or empty"),
        ({"commit_sha": None}, "commit_sha must be a string"),
        ({"cells": ["F01"]}, "cells must be an object"),
        ({"cells": {"F01": "met"}}, "'F01' has no status of the profile"),
        ({"cells": {"F01": ["y"]}}, "'F01' has no status of the profile"),
        ({"profile_sha256": "c" * 63}, "baseline profile_sha256"),
        ({"rules_sha256": None}, "baseline rules_sha256"),
        ({"evidence_digests": None}, "evidence_digests must be an object"),
    ],
)
def test_a_malformed_baseline_is_refused(changes: dict[str, object], message: str) -> None:
    """Every field that the comparison reads is checked."""
    stored = json.loads(_result({}).to_json())
    with pytest.raises(BaselineError, match=message):
        parse_tier0_baseline(stored | changes)


def test_a_baseline_that_is_no_object_is_refused() -> None:
    """A list of rows, as another tool may store it, is not a result."""
    with pytest.raises(BaselineError, match="must be a JSON object"):
        parse_tier0_baseline([{"F01": "y"}])


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"repository": "other"}, "of repository 'other', this run of 'demo'; --name sets"),
        ({"kind": "member"}, "of kind 'member', this run of 'flagship'"),
        ({"profile_sha256": "0" * 64}, "against another profile"),
        ({"cells": {"F01": "y"}}, "does not have the rows of the profile"),
        ({"cells": MET | {"X01": "y"}}, "does not have the rows of the profile"),
    ],
)
def test_a_baseline_of_something_else_is_not_compared(
    changes: dict[str, object], message: str
) -> None:
    """Rows are comparable only within one repository, kind and profile."""
    stored = json.loads(_result({}).to_json())
    with pytest.raises(BaselineError, match=message):
        compare_with_baseline(parse_tier0_baseline(stored | changes), _result({}))


def test_a_run_without_the_settings_is_not_compared_with_one_that_had_them() -> None:
    """Missing settings would read as lost rows; the other way round only more is measured."""
    with pytest.raises(BaselineError, match="this run has none; pass --snapshot"):
        compare_with_baseline(_baseline({}), _result({}, snapshot=False))
    assert not compare_with_baseline(_baseline({}, snapshot=False), _result({})).failures


def test_a_run_without_the_profile_is_not_compared_with_one_that_had_it() -> None:
    """The sale that the profile states decides a row; stating it later is no loss."""
    stated = _baseline({"P01": "n/a"}, repository_profile=True)
    assert stated.repository_profile
    with pytest.raises(BaselineError, match="this run has none; pass --repository-profile"):
        compare_with_baseline(stated, _result({"P01": "check"}))
    now = _result({"P01": "n/a"}, repository_profile=True)
    assert not compare_with_baseline(stated, now).failures
    assert not compare_with_baseline(_baseline({"P01": "check"}), now).failures


def _command(root: Path, profile: Path, *extra: str) -> list[str]:
    """Return the command line of one audit of the repository at ``root``."""
    return [
        "tier0-audit",
        "--profile",
        str(profile),
        "--profile-sha256",
        TIER0_PROFILE_SHA256,
        "--repository",
        str(root),
        *extra,
    ]


def test_the_command_compares_a_run_with_a_stored_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An unchanged repository holds its baseline; one that drops a practice does not."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text(".editorconfig", "root = true\n")
    repository.write_text("README.md", "# Demo\n")
    repository.commit()
    profile = tmp_path / "profile.json"
    profile.write_bytes(TIER0_PROFILE_BYTES)
    stored = tmp_path / "baseline.json"
    assert main(_command(repository.root, profile, "--out", str(stored))) == 0
    with_baseline = _command(repository.root, profile, "--baseline", str(stored))

    assert main(with_baseline) == 0
    same = capsys.readouterr()
    assert same.out == stored.read_text(encoding="utf-8")
    assert same.err.splitlines()[-1] == "baseline held"
    default = "nobody stated the kind; flagship is the default of --kind"
    assert same.err.splitlines()[1] == default
    assert main([*with_baseline, "--kind", "flagship"]) == 0
    stated = capsys.readouterr()
    assert json.loads(stated.out) == json.loads(same.out) | {"kind_stated": True}
    assert default not in stated.err

    (repository.root / ".editorconfig").unlink()
    repository.commit("drop the editor settings")
    written = tmp_path / "now.json"
    assert main([*with_baseline, "--out", str(written)]) == 1
    lost = capsys.readouterr()
    assert json.loads(written.read_text(encoding="utf-8"))["cells"]["F34"] == "gap"
    assert lost.out == ""
    assert "lost: F34 (y to gap)" in lost.err.splitlines()
    assert lost.err.splitlines()[-1] == (
        "baseline not held: a met row is lost; the number of open rows rose"
    )


def test_the_command_says_that_the_core_stage_started(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The first source file opens the core rows and loses none."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("README.md", "# Demo\n")
    repository.commit()
    profile = tmp_path / "profile.json"
    profile.write_bytes(TIER0_PROFILE_BYTES)
    stored = tmp_path / "baseline.json"
    assert main(_command(repository.root, profile, "--out", str(stored))) == 0
    assert json.loads(stored.read_text(encoding="utf-8"))["core_stage"] == {
        "started_by": None,
        "languages": [],
    }
    repository.write_text("rank.py", "RANK = 1\n")
    repository.commit("add the first source")
    assert main(_command(repository.root, profile, "--baseline", str(stored))) == 0
    streams = capsys.readouterr()
    result = json.loads(streams.out)
    assert result["core_stage"] == {"started_by": "first-party-source", "languages": ["python"]}
    assert "(started by first-party-source; languages: python)" in streams.err
    assert "open now, not open before: C02 (pending to gap)" in streams.err


def test_the_command_writes_nothing_for_a_baseline_it_cannot_use(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The reason goes to standard error and no result is written."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text("README.md", "# Demo\n")
    repository.commit()
    profile = tmp_path / "profile.json"
    profile.write_bytes(TIER0_PROFILE_BYTES)
    assert hashlib.sha256(profile.read_bytes()).hexdigest() == TIER0_PROFILE_SHA256
    out, stored = tmp_path / "now.json", tmp_path / "baseline.json"
    stored.write_text("[]", encoding="utf-8")
    command = _command(repository.root, profile, "--baseline", str(stored), "--out", str(out))
    assert main(command) == 2
    streams = capsys.readouterr()
    assert "the baseline must be a JSON object" in streams.err
    assert streams.out == "" and not out.exists()
