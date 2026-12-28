# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the locks against the OSV database
"""Run the installed OSV-Scanner on copies of the real locks, with a database made here."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from datetime import date
from pathlib import Path
from shutil import copy2, which
from typing import Any

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_dependency_audits import EXPORTED_LOCK, NODE_LOCK
from tools.check_dependency_waivers import WAIVER_PATH
from tools.check_osv_locks import LOCKS, main, osv_lock_errors

DAY = date(2026, 12, 28)
RUNTIME = "requirements/runtime.txt"
NPM = json.loads((ROOT / NODE_LOCK).read_text(encoding="utf-8"))["packages"]
KOFFI = NPM["node_modules/koffi"]["version"]


def _entry(ecosystem: str, name: str, known_as: str, *aliases: str) -> dict[str, Any]:
    """Return a record of OSV against every version of a package."""
    affected = {
        "package": {"ecosystem": ecosystem, "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
    }
    times = {"modified": "2026-12-28T00:00:00Z", "published": "2026-12-28T00:00:00Z"}
    return {"id": known_as, "aliases": list(aliases), "affected": [affected], **times}


def _database(folder: Path, *entries: dict[str, Any]) -> Path:
    """Write the local database of the scanner with these records."""
    unrelated = (_entry(eco, "no-such-package", "OSV-1") for eco in ("PyPI", "npm"))
    records = (*unrelated, *entries)
    for ecosystem in ("PyPI", "npm"):
        archive = folder / "osv-scalibr" / ecosystem / "all.zip"
        archive.parent.mkdir(parents=True)
        with zipfile.ZipFile(archive, "w") as packed:
            for record in records:
                if record["affected"][0]["package"]["ecosystem"] == ecosystem:
                    packed.writestr(f"{record['id']}.json", json.dumps(record))
    return folder


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """Return a folder with a copy of every lock and of the register of waivers."""
    root = tmp_path / "repository"
    for name in (*LOCKS, WAIVER_PATH.as_posix()):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        copy2(ROOT / name, root / name)
    return root


def _waive(root: Path, **changes: str) -> None:
    """Enter a waiver for koffi that holds for four days from the day of these tests."""
    waiver = {
        "advisory": "GHSA-aaaa-bbbb-cccc",
        "ecosystem": "npm",
        "expires": "2027-01-01",
        "granted": "2026-12-28",
        "lock": NODE_LOCK,
        "node": "node_modules/koffi",
        "package": "koffi",
        "reason": "No release repairs it.",
        "required_by": "node_modules/koffi",
        "version": KOFFI,
        **changes,
    }
    document = {"schema_version": "1.1", "waivers": [waiver]}
    (root / WAIVER_PATH).write_text(json.dumps(document), encoding="utf-8")


def test_locks_without_an_entry_pass(tmp_path: Path, repository: Path) -> None:
    """The scanner reads every lock, and an entry against another package says nothing."""
    assert osv_lock_errors(repository, database=_database(tmp_path / "osv"), today=DAY) == []


def test_a_malicious_package_is_named_in_every_lock_that_holds_it(
    tmp_path: Path, repository: Path
) -> None:
    """The record has no vulnerability, only the report of a malicious package."""
    database = _database(tmp_path / "osv", _entry("PyPI", "pycparser", "MAL-0000-1"))
    holding = [
        lock
        for lock in LOCKS
        if lock.endswith(".txt") and "\npycparser==" in (repository / lock).read_text("utf-8")
    ]
    assert RUNTIME in holding
    errors = osv_lock_errors(repository, database=database, today=DAY)
    assert {error.split(":")[0] for error in errors} == {*holding, EXPORTED_LOCK}
    assert {error.split(" has ")[1] for error in errors} == {"MAL-0000-1"}


def test_a_file_beside_a_lock_cannot_hide_an_entry(tmp_path: Path, repository: Path) -> None:
    """The scanner reads such a file of its own accord, so an empty one takes its place."""
    database = _database(tmp_path / "osv", _entry("npm", "koffi", "GHSA-aaaa-bbbb-cccc"))
    (repository / NODE_LOCK).with_name("osv-scanner.toml").write_text(
        '[[IgnoredVulns]]\nid = "GHSA-aaaa-bbbb-cccc"\nreason = "Hidden."\n', encoding="utf-8"
    )
    assert osv_lock_errors(repository, database=database, today=DAY) == [
        f"{NODE_LOCK}: koffi {KOFFI} has GHSA-aaaa-bbbb-cccc"
    ]


@pytest.mark.parametrize(
    ("changes", "day", "covered"),
    [
        ({}, DAY, True),
        ({}, date(2027, 1, 1), False),
        ({"advisory": "GHSA-aaaa-bbbb-dddd"}, DAY, False),
        ({"version": "0.0.1"}, DAY, False),
        ({"reason": ""}, DAY, False),
    ],
)
def test_only_a_waiver_that_holds_covers_its_entry(
    tmp_path: Path, repository: Path, changes: dict[str, str], day: date, covered: bool
) -> None:
    """It names the advisory, also as an alias, and the version, and ends on its day."""
    known = _entry("npm", "koffi", "OSV-2026-1", "GHSA-aaaa-bbbb-cccc")
    _waive(repository, **changes)
    errors = osv_lock_errors(repository, database=_database(tmp_path / "osv", known), today=day)
    assert errors == ([] if covered else [f"{NODE_LOCK}: koffi {KOFFI} has OSV-2026-1"])


def test_a_lock_that_the_scanner_does_not_read_is_named(tmp_path: Path, repository: Path) -> None:
    """The scanner leaves an empty lock out of its answer without a word."""
    (repository / RUNTIME).write_text("# nothing\n", encoding="utf-8")
    errors = osv_lock_errors(repository, database=_database(tmp_path / "osv"), today=DAY)
    assert errors == [f"{RUNTIME}: the scanner read no package"]


def test_no_answer_is_no_clean_result(tmp_path: Path, repository: Path) -> None:
    """An absent lock and an absent database end the scanner with another code."""
    (tmp_path / "empty").mkdir()
    errors = osv_lock_errors(repository, database=tmp_path / "empty", today=DAY)
    assert errors == ["osv-scanner ended with 127 and gave no answer"]
    (repository / RUNTIME).unlink()
    errors = osv_lock_errors(repository, database=_database(tmp_path / "osv"), today=DAY)
    assert errors == ["osv-scanner ended with 127 and gave no answer"]


@pytest.mark.parametrize("text", [None, "{", "[]", "{}", '{"waivers": [1]}'])
def test_waivers_that_cannot_be_read_stop_the_check(repository: Path, text: str | None) -> None:
    """The scanner does not start without them."""
    register = repository / WAIVER_PATH
    if text is None:
        register.unlink()
    else:
        register.write_text(text, encoding="utf-8")
    expected = ["the waivers cannot be read"] if text != '{"waivers": [1]}' else []
    errors = osv_lock_errors(repository, database=repository / "absent", today=DAY)
    assert [error.split(": ")[1] for error in errors if "waivers" in error] == expected


def test_the_command_reports_each_entry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """It reads the locks of the project and ends with 1 when there is an entry."""
    assert main(["--database", str(_database(tmp_path / "clean"))]) == 0
    assert capsys.readouterr().out == "OSV has no entry against the packages of 15 locks\n"
    known = _entry("npm", "koffi", "MAL-0000-2")
    assert main(["--database", str(_database(tmp_path / "osv", known))]) == 1
    assert capsys.readouterr().out == f"{NODE_LOCK}: koffi {KOFFI} has MAL-0000-2\n"


@pytest.mark.parametrize(
    ("program", "answer"),
    [(None, "cannot be started"), ("true", "gave an answer of another form")],
)
def test_an_absent_scanner_and_another_program_of_its_name_are_no_answer(
    tmp_path: Path, program: str | None, answer: str
) -> None:
    """The check runs as its own process whose search path holds this program alone."""
    if program is not None:
        (tmp_path / "osv-scanner").symlink_to(str(which(program)))
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_osv_locks"],
        cwd=ROOT,
        env={**os.environ, "PATH": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert (completed.returncode, completed.stdout) == (1, f"osv-scanner {answer}\n")
