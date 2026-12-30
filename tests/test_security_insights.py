# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — SECURITY-INSIGHTS.yml grounding and schema tests
"""Hold every SECURITY-INSIGHTS.yml value to the repository file it rests on.

The schema test runs the pinned CUE executable against the pinned v2.2.0 schema,
supplied through ``RIGOR_SECURITY_INSIGHTS_SCHEMA_PATH`` as CI fetches it.
"""

from __future__ import annotations

import os
import re
import subprocess  # nosec B404
import sys
import tomllib
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from hang_guard import HANG_GUARD_SECONDS

from tools.check_security_insights import (
    DOCUMENT,
    ROOT_DEFINITION,
    SCHEMA_ENV,
    SCHEMA_SHA256,
    SCHEMA_URL,
    SecurityInsightsError,
    check,
    main,
    vet_command,
)

ROOT = Path(__file__).resolve().parents[1]
BLOB = "https://github.com/anulum/rigor-foundry/blob/main/"
WORKFLOWS = ROOT / ".github" / "workflows"
# Each listed tool names the file that runs it and the text of the step that runs it.
TOOL_STEPS = {
    "CodeQL": ("codeql.yml", "github/codeql-action/analyze@"),
    "OpenSSF Scorecard": ("scorecard.yml", "ossf/scorecard-action@"),
    "Bandit": ("security.yml", "python -m bandit"),
    "Semgrep": ("security.yml", "bash tools/run_policy_scan.sh"),
    "pip-audit": ("security.yml", "python -m pip_audit"),
    "Trivy": ("docker.yml", '"$RUNNER_TEMP/trivy" image'),
    "Atheris": ("fuzz.yml", "atheris"),
}


def _document() -> dict[str, Any]:
    """Return the committed Security Insights document.

    Returns
    -------
    dict[str, Any]
        The parsed document.
    """
    loaded = yaml.safe_load((ROOT / DOCUMENT).read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def _urls(value: object) -> list[str]:
    """Return every string in a nested document that starts with ``https://``.

    Parameters
    ----------
    value : object
        A parsed document or part of one.

    Returns
    -------
    list[str]
        The URLs found, in document order.
    """
    if isinstance(value, dict):
        return [url for item in value.values() for url in _urls(item)]
    if isinstance(value, list):
        return [url for item in value for url in _urls(item)]
    return [value] if isinstance(value, str) and value.startswith("https://") else []


def _triggers(workflow: str) -> set[str]:
    """Return the event names that start a workflow.

    Parameters
    ----------
    workflow : str
        The workflow file name.

    Returns
    -------
    set[str]
        The trigger names under ``on``.
    """
    loaded = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))
    # PyYAML reads the bare key ``on`` as the boolean True.
    events = loaded.get("on", loaded.get(True))
    return set(events)


def test_the_licence_and_every_repository_link_rest_on_tracked_files() -> None:
    """The licence expression is pyproject's, and each repository URL names a file."""
    document = _document()
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    for licence in (
        document["repository"]["license"],
        document["repository"]["release"]["license"],
    ):
        assert licence["expression"] == project["license"]
        assert licence["url"] == BLOB + "LICENSE"
    tracked = (
        subprocess.run(  # nosec B603 B607
            ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
        )
        .stdout.decode()
        .split("\0")
    )
    internal = [url for url in _urls(document) if url.startswith(BLOB)]
    assert internal
    for url in internal:
        assert url.removeprefix(BLOB) in tracked, url
    assert document["header"]["url"] == BLOB + DOCUMENT
    assert project["urls"]["Homepage"] == document["project"]["homepage"]
    assert (
        project["urls"]["Documentation"] == document["project"]["documentation"]["detailed-guide"]
    )


def test_every_contact_is_the_maintainer_and_the_reporting_channel_is_security_md() -> None:
    """Administrators, core team and the reporting contact are MAINTAINERS.md's entry."""
    document = _document()
    maintainers = (ROOT / "MAINTAINERS.md").read_text(encoding="utf-8")
    rows = [line for line in maintainers.splitlines() if line.startswith("| ") and "@" in line]
    assert len(rows) == 1
    name = rows[0].split("|")[1].split("(")[0].strip()
    email = rows[0].split("|")[3].strip()
    contacts = [
        *document["project"]["administrators"],
        *document["repository"]["core-team"],
        document["project"]["vulnerability-reporting"]["contact"],
    ]
    assert all(c == {"name": name, "primary": True, "email": email} for c in contacts)
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    reporting = document["project"]["vulnerability-reporting"]
    assert f"mailto:{email}" in security
    assert reporting["policy"] == BLOB + "SECURITY.md"
    assert reporting["reports-accepted"] is True
    assert reporting["bug-bounty-available"] is ("bounty" in security.lower())


def test_every_tool_runs_where_it_says_and_its_flags_follow_the_triggers() -> None:
    """Each tool has a step that runs it, and its integration flags match the workflow."""
    tools = {tool["name"]: tool for tool in _document()["repository"]["security"]["tools"]}
    assert set(tools) == {*TOOL_STEPS, "Dependabot"}
    for name, (workflow, step) in TOOL_STEPS.items():
        assert step in (WORKFLOWS / workflow).read_text(encoding="utf-8"), name
        triggers = _triggers(workflow)
        expected = {
            "adhoc": "workflow_dispatch" in triggers,
            "ci": bool(triggers & {"push", "pull_request", "schedule"}),
            "release": False,
        }
        assert tools[name]["integration"] == expected, name
        assert workflow in tools[name]["comment"], name
    dependabot = yaml.safe_load((ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    ecosystems = {update["package-ecosystem"] for update in dependabot["updates"]}
    assert ecosystems == {"pip", "github-actions", "docker"}
    assert tools["Dependabot"]["integration"] == {"adhoc": False, "ci": False, "release": False}
    assert _document()["repository"]["accepts-automated-change-request"] is True


def test_the_dates_are_not_later_than_the_checked_out_commit() -> None:
    """Both dates are real dates and no later than HEAD's committer date in UTC."""
    header = _document()["header"]
    stamp = subprocess.run(  # nosec B603 B607
        ["git", "log", "-1", "--format=%ct", "HEAD"],
        cwd=ROOT,
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    committed = datetime.fromtimestamp(int(stamp), tz=UTC).date()
    for key in ("last-updated", "last-reviewed"):
        assert date.fromisoformat(header[key]) <= committed, key


@pytest.fixture(scope="module")
def tooling() -> tuple[Path, Path]:
    """Return the installed pinned CUE executable and the CI-fetched pinned schema.

    Returns
    -------
    tuple[Path, Path]
        The CUE executable and the schema path.
    """
    schema = os.environ.get(SCHEMA_ENV)
    assert schema, (
        f"The pinned Security Insights schema must be supplied through {SCHEMA_ENV}; "
        f"fetch {SCHEMA_URL} and check SHA-256 {SCHEMA_SHA256}"
    )
    return Path(sys.prefix) / "bin" / "cue", Path(schema)


def test_the_document_satisfies_the_pinned_schema(tooling: tuple[Path, Path]) -> None:
    """The committed document passes ``cue vet -d '#SecurityInsights'``.

    Parameters
    ----------
    tooling : tuple[Path, Path]
        The CUE executable and the schema.
    """
    cue, schema = tooling
    check(cue, schema, ROOT / DOCUMENT)
    assert (
        main(
            [
                "check",
                "--cue",
                str(cue),
                "--schema",
                str(schema),
                "--document",
                str(ROOT / DOCUMENT),
            ]
        )
        == 0
    )


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("status: active", "status: shiny"),
        ("schema-version: 2.2.0", "schema-version: v2"),
        ("bug-bounty-available: false", "bug-bounty-available: maybe"),
        (r"  last-reviewed: '[0-9-]+'\n", ""),
    ],
)
def test_a_schema_invalid_document_is_refused(
    tooling: tuple[Path, Path], tmp_path: Path, old: str, new: str
) -> None:
    """An invalid value or a missing required field fails the exact CI command.

    Parameters
    ----------
    tooling : tuple[Path, Path]
        The CUE executable and the schema.
    tmp_path : Path
        Where the changed document is written.
    old : str
        A pattern of the text that is replaced in the committed document.
    new : str
        Its replacement.
    """
    cue, schema = tooling
    text = (ROOT / DOCUMENT).read_text(encoding="utf-8")
    invalid, replaced = re.subn(old, new, text)
    assert replaced == 1
    changed = tmp_path / DOCUMENT
    changed.write_text(invalid, encoding="utf-8")
    with pytest.raises(SecurityInsightsError, match=ROOT_DEFINITION):
        check(cue, schema, changed)
    assert (
        main(["check", "--cue", str(cue), "--schema", str(schema), "--document", str(changed)])
        == 1
    )


def test_an_unpinned_schema_and_a_missing_schema_are_refused(
    tooling: tuple[Path, Path], tmp_path: Path
) -> None:
    """A schema with other bytes is refused before CUE runs; a missing one fails the CLI.

    Parameters
    ----------
    tooling : tuple[Path, Path]
        The CUE executable and the schema.
    tmp_path : Path
        Where the altered schema is written.
    """
    cue, schema = tooling
    altered = tmp_path / "schema.cue"
    altered.write_bytes(schema.read_bytes() + b"\n")
    with pytest.raises(SecurityInsightsError, match="differs from the pin"):
        check(cue, altered, ROOT / DOCUMENT)
    environment = {key: value for key, value in os.environ.items() if key != SCHEMA_ENV}
    completed = subprocess.run(  # nosec B603
        [sys.executable, "-m", "tools.check_security_insights", "check", "--cue", str(cue)],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert completed.returncode == 1
    assert completed.stdout == ""


def test_the_pin_fields_and_the_vet_command(capsys: pytest.CaptureFixture[str]) -> None:
    """The CLI prints each pin field, and the vet command names the root definition.

    Parameters
    ----------
    capsys : pytest.CaptureFixture[str]
        Captures printed fields.
    """
    assert main(["url"]) == 0
    assert main(["sha256"]) == 0
    assert capsys.readouterr().out.split() == [SCHEMA_URL, SCHEMA_SHA256]
    assert vet_command(Path("cue"), Path("s.cue"), Path("d.yml")) == [
        "cue",
        "vet",
        "-d",
        "#SecurityInsights",
        "s.cue",
        "d.yml",
    ]
