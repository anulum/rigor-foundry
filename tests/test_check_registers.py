# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — size and residual register check tests
"""Change real files under real registers, and see each forgotten entry named."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT
from tools.check_registers import exclusion_findings, main, register_findings, size_findings

REGISTER = "module-size-decisions.json"
LONG = "src/pkg/long.py"
GUARD = "src/pkg/guard.py"


def _decision(path: str, lines: int) -> dict[str, object]:
    """Return one complete size decision."""
    return {
        "path": path,
        "lines": lines,
        "responsibility": "three constants",
        "dependency_boundary": "no dependencies",
        "reassess_when": "a fourth constant appears",
    }


def _guarded(comment: str) -> str:
    """Return a function with one guard and a comment at it."""
    return f"def read(value):\n    if value is None: raise ValueError{comment}\n"


def _register(repository: GitRepository, source: str, *further: str, **changed: object) -> None:
    """Write a register with an entry about the guard in ``source``, and ``further`` ids."""
    today = datetime.now(UTC).date()
    entry: dict[str, object] = {
        "residual_id": "CR-READ-INVARIANT",
        "classification": "runtime-invariant",
        "source_path": GUARD,
        "symbol": "read",
        "guard": "if value is None:",
        "source_digest": hashlib.sha256(source.encode()).hexdigest(),
        "owner": "tests",
        "rationale": "the caller gives a value",
        "public_verification": ["tests/test_read.py::test_read"],
        "revisit_triggers": ["another caller"],
        "reviewed_on": today.isoformat(),
        "review_by": (today + timedelta(days=1)).isoformat(),
        **changed,
    }
    search = {
        "search_id": "NS-NOTHING",
        "patterns": ["never written"],
        "include": ["tests/test_read.py"],
        "forbidden_import_prefixes": ["never.imported"],
        "dynamic_import_policy": "forbid-syntax",
        "rationale": "the register needs one search",
    }
    repository.write_text("tests/test_read.py", "def test_read():\n    pass\n")
    residuals = [entry, *({**entry, "residual_id": name} for name in further)]
    manifest = {"schema_version": "1.2", "residuals": residuals, "negative_searches": [search]}
    repository.write_text("coverage-residuals.json", json.dumps(manifest))


def _decide(repository: GitRepository, *decisions: dict[str, object]) -> None:
    """Write the size register."""
    repository.write_text(REGISTER, json.dumps({"files": list(decisions)}))


@pytest.fixture
def repository(tmp_path: Path) -> GitRepository:
    """Return a repository with one large file and its decision."""
    made = GitRepository.create(tmp_path / "repository")
    made.write_text(LONG, "A = 1\nB = 2\nC = 3\n")
    made.write_text("src/pkg/short.py", "A = 1\n")
    _decide(made, _decision(LONG, 3))
    policy = made.write_policy(source_threshold=2, registries=[REGISTER])
    policy.rename(made.root / "rigor-foundry-policy.json")
    made.commit()
    return made


def test_decisions_that_fit_give_no_finding(repository: GitRepository) -> None:
    """The register of the fixture names its one large file with the right count."""
    assert size_findings(repository.root) == []


def test_a_changed_file_needs_a_new_decision(repository: GitRepository) -> None:
    """A line more is named before the commit, from the file in the working tree."""
    repository.write_text(LONG, "A = 1\nB = 2\nC = 3\nD = 4\n")
    assert size_findings(repository.root) == [f"{LONG}: recorded_lines=3; current_lines=4"]


def test_a_large_file_without_a_decision_is_named(repository: GitRepository) -> None:
    """A second file above the threshold has to be decided too."""
    repository.write_text("src/pkg/short.py", "A = 1\nB = 2\nC = 3\n")
    (finding,) = size_findings(repository.root)
    assert finding.startswith("src/pkg/short.py: lines=3; threshold=2;")
    assert finding.endswith(", no decision")


def test_a_decision_about_a_small_file_is_named(repository: GitRepository) -> None:
    """A file that was split leaves no decision behind."""
    _decide(repository, _decision(LONG, 3), _decision("src/pkg/short.py", 1))
    assert size_findings(repository.root) == [
        "src/pkg/short.py: a decision, but no large file",
    ]


@pytest.mark.parametrize(
    ("trigger", "limit"),
    [
        ("The file exceeds 11 lines, or another constant appears.", "11"),
        ("Another constant appears, or the file exceeds 9 lines.", "9"),
        ("The file exceeds 12 lines.", None),
        ("The file exceeds 40 lines.", None),
        ("The file has 2 lines more.", None),
    ],
)
def test_a_decision_holds_up_to_its_own_line_limit(
    repository: GitRepository, trigger: str, limit: str | None
) -> None:
    """A renewed line count does not renew a decision whose own condition is met."""
    repository.write_text(LONG, "A = 1\n" * 12)
    _decide(repository, {**_decision(LONG, 12), "reassess_when": trigger})
    assert size_findings(repository.root) == (
        []
        if limit is None
        else [f"{LONG}: 12 lines, above the {limit} of its decision; split it or decide again"]
    )


def test_a_register_that_cannot_be_read_is_a_finding(repository: GitRepository) -> None:
    """A broken or missing register never passes for an empty one."""
    repository.write_text(REGISTER, "{")
    (broken,) = size_findings(repository.root)
    assert broken.startswith(f"{REGISTER}: ")
    (repository.root / REGISTER).unlink()
    (missing,) = size_findings(repository.root)
    assert missing == f"{REGISTER}: configured registry is missing or not UTF-8 text"


def test_an_excluded_guard_with_its_entry_gives_no_finding(repository: GitRepository) -> None:
    """The comment and the entry of the class for unreachable guards belong together."""
    source = _guarded("  # pragma: no cover")
    repository.write_text(GUARD, source)
    _register(repository, source)
    repository.commit()
    assert exclusion_findings(repository.root) == []


@pytest.mark.parametrize(
    "changed",
    [
        {"symbol": "other"},
        {"source_path": LONG},
        {"guard": "raise TypeError"},
        {"classification": "race-window"},
    ],
)
def test_an_excluded_guard_needs_an_entry_of_its_own(
    repository: GitRepository, changed: dict[str, object]
) -> None:
    """An entry about another place, or about a guard that a race can reach, is none."""
    source = _guarded("  # pragma: no cover")
    repository.write_text(GUARD, source)
    _register(repository, source, **changed)
    repository.commit()
    finding, *others = exclusion_findings(repository.root)
    assert finding == (
        f"{GUARD}:2: excluded from coverage with 0 entries in coverage-residuals.json, needs one"
    )
    assert len(others) == (changed.get("classification") is None)


def test_two_entries_about_one_guard_are_named(repository: GitRepository) -> None:
    """One of them could change its reason and leave the other behind."""
    source = _guarded("  # pragma: no cover")
    repository.write_text(GUARD, source)
    _register(repository, source, "CR-READ-SECOND")
    repository.commit()
    assert exclusion_findings(repository.root) == [
        f"{GUARD}:2: excluded from coverage with 2 entries in coverage-residuals.json, needs one"
    ]


def test_a_comment_that_belongs_to_no_statement_is_named(repository: GitRepository) -> None:
    """Coverage leaves out the whole ``else``, and no entry can name it as a guard."""
    source = (
        "def read(value):\n"
        "    if value is None:\n"
        "        raise ValueError\n"
        "    else:  # pragma: no cover\n"
        "        return value\n"
    )
    repository.write_text(GUARD, source)
    _register(repository, source)
    repository.commit()
    finding, unread = exclusion_findings(repository.root)
    assert finding == (
        f"{GUARD}:4: excluded from coverage with 0 entries in coverage-residuals.json, needs one"
    )
    assert unread.startswith("CR-READ-INVARIANT: ")


def test_an_entry_about_a_measured_guard_is_named(repository: GitRepository) -> None:
    """Without the comment the guard counts as code that a test has to run."""
    source = _guarded("")
    repository.write_text(GUARD, source)
    _register(repository, source)
    repository.commit()
    named = "CR-READ-INVARIANT: no input reaches its guard, but coverage still measures it"
    assert exclusion_findings(repository.root) == [named]
    assert register_findings(repository.root) == [named]
    _register(repository, source, classification="race-window")
    assert exclusion_findings(repository.root) == []


def test_only_the_source_roots_are_compared(repository: GitRepository) -> None:
    """A test, a page and a file outside the source roots may hold the comment."""
    source = _guarded("")
    _register(repository, source, classification="race-window")
    for path in ("tests/test_guard.py", "scripts/guard.py", "src/pkg/guard.md"):
        repository.write_text(path, _guarded("  # pragma: no cover"))
    repository.write_text(GUARD, source)
    repository.commit()
    assert exclusion_findings(repository.root) == []


def test_both_registers_are_checked(
    repository: GitRepository, capsys: pytest.CaptureFixture[str]
) -> None:
    """The fixture has no residual register, which is the one finding."""
    (finding,) = register_findings(repository.root)
    assert "coverage-residuals.json" in finding
    assert main(repository.root) == 1
    assert capsys.readouterr().out == f"register: {finding}\n"


def test_the_registers_of_this_repository_fit() -> None:
    """The command that the commit hook runs accepts the current files."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_registers"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert completed.stdout == "The size and residual registers fit the files\n"
