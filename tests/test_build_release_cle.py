# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the lifecycle document of a release
"""Exercise the document through its functions and through the command on a real repository."""

from __future__ import annotations

import json
import os
import subprocess
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from hang_guard import HANG_GUARD_SECONDS
from repository_audit_git_repository import GitRepository

from tools._repository import ROOT
from tools.build_release_cle import (
    SCHEMA,
    SUPPORT,
    SUPPORT_ID,
    CleError,
    build_cle,
    check_cle,
    previous_release,
)

MOMENT = datetime(2027, 1, 7, 11, 15, 51, tzinfo=timezone(timedelta(hours=1)))
WHEN = "2027-01-07T10:15:51Z"
RELEASED = {"id": 1, "type": "released", "effective": WHEN, "published": WHEN, "version": "1.1.0"}


def test_a_later_release_ends_the_support_of_every_earlier_version() -> None:
    """The newest event comes first, and the policy is the one of ``SECURITY.md``."""
    document = build_cle("1.1.0", "1.0.0", "owner/repository", MOMENT)
    assert document == {
        "$schema": json.loads(SCHEMA.read_bytes())["$id"],
        "identifier": "pkg:pypi/rigor-foundry",
        "updatedAt": WHEN,
        "definitions": {
            "support": [
                {
                    "id": SUPPORT_ID,
                    "description": SUPPORT,
                    "url": "https://github.com/owner/repository/blob/main/SECURITY.md"
                    "#supported-versions",
                }
            ]
        },
        "events": [
            {
                "id": 2,
                "type": "endOfSupport",
                "effective": WHEN,
                "published": WHEN,
                "versions": [{"range": "vers:semver/<1.1.0"}],
                "supportId": SUPPORT_ID,
            },
            RELEASED,
        ],
    }
    policy = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "\n## Supported versions\n\nSecurity reports are accepted for the latest" in policy


def test_the_first_release_only_records_itself() -> None:
    """Nothing came before it, so no support ends."""
    assert build_cle("1.1.0", None, "owner/repository", MOMENT)["events"] == [RELEASED]


@pytest.mark.parametrize(
    ("version", "tags", "previous"),
    [
        ("1.1.0", ["v0.1.1", "v1.0.0", "v1.1.0", "nightly", "v1.0", "v1.0.5rc1"], "1.0.0"),
        ("1.1.0", ["v1.1.0"], None),
        ("1.1.0", ["1.0.0", "11.0.0"], None),
        ("0.11.0", ["v0.9.1", "v0.10.2", "v0.8.2", "v0.11.1"], "0.10.2"),
        ("1.0.0", [], None),
    ],
    ids=["others-are-ignored", "only-itself", "no-v", "by-number", "no-tags"],
)
def test_the_previous_release_is_the_newest_tag_below(
    version: str, tags: list[str], previous: str | None
) -> None:
    """Versions are compared as numbers."""
    assert previous_release(version, tags) == previous


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"version": "1.1"}, "version '1.1' is not X.Y.Z"),
        ({"version": "1.01.0"}, "version '1.01.0' is not X.Y.Z"),
        ({"version": "1.1.0rc1"}, "version '1.1.0rc1' is not X.Y.Z"),
        ({"previous": "1.0"}, "version '1.0' is not X.Y.Z"),
        ({"previous": "1.1.0"}, "the earlier release 1.1.0 is not below 1.1.0"),
        ({"repository": "owner"}, "repository 'owner' is not owner/name"),
        ({"repository": "a/b/c"}, "repository 'a/b/c' is not owner/name"),
        ({"moment": datetime(2027, 1, 7)}, "the release time has no time zone"),
    ],
    ids=lambda value: next(iter(value.items()))[0] if isinstance(value, dict) else None,
)
def test_a_release_that_cannot_be_described_is_refused(
    changes: dict[str, Any], message: str
) -> None:
    """Every input is checked before the document is made."""
    given: dict[str, Any] = {
        "version": "1.1.0",
        "previous": None,
        "repository": "owner/repository",
        "moment": MOMENT,
    }
    with pytest.raises(CleError, match=message):
        build_cle(**{**given, **changes})


def test_another_schema_is_refused() -> None:
    """The document is held against the published schema and no other."""
    with pytest.raises(CleError, match="the schema is not the published one"):
        check_cle({}, SCHEMA.read_bytes() + b"\n")


def _with_library(*arguments: str) -> subprocess.CompletedProcess[str]:
    """Run Python in the environment of ``requirements/ci.txt``, which has the schema library."""
    return subprocess.run(
        [os.environ["RIGOR_DOCUMENTATION_PYTHON"], *arguments],
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": f"{ROOT / 'src'}{os.pathsep}{ROOT}"},
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )


def test_a_document_that_breaks_the_schema_is_refused() -> None:
    """A time that is no time and a missing member are both named."""
    completed = _with_library(
        "-c",
        "from tools.build_release_cle import SCHEMA, check_cle\n"
        "check_cle({'identifier': 'pkg:pypi/a', 'updatedAt': 'today'}, SCHEMA.read_bytes())",
    )
    assert completed.returncode == 1
    refusal = completed.stderr.splitlines()[-1]
    assert "CleError: the document does not hold against the schema" in refusal
    assert "'events' is a required property" in refusal
    assert "$.updatedAt: 'today' is not a 'date-time'" in refusal


def test_the_command_reads_the_release_from_the_repository(tmp_path: Path) -> None:
    """Tag, history and time come from Git; an existing file is not written over.

    The tag of another history does not count, and the time is the one of the commit, not
    the one at which its author wrote the change.
    """
    repository = GitRepository.create(tmp_path / "release")
    for branch, tag in (("main", "v1.0.0"), ("aside", "v0.9.9"), ("main", "v1.1.0")):
        repository.git_command("checkout", "-q", "-B", branch, *(["v1.0.0"] * (tag != "v1.0.0")))
        repository.write_text("version.txt", f"{tag}\n")
        repository.commit()
        repository.git_command("commit", "-q", "--amend", "--no-edit", "--date", "2020-01-01T00Z")
        repository.git_command("tag", tag)
    output = tmp_path / "cle.json"

    def write(tag: str) -> subprocess.CompletedProcess[str]:
        return _with_library(
            *("-m", "tools.build_release_cle", "--tag", tag, "--repository", "owner/repository"),
            *("--root", str(repository.root), "--output", str(output)),
        )

    for other in ("v1.0.0", "v1.1"):
        refused = write(other)
        assert (refused.returncode, output.exists()) == (1, False)
        assert f"the tag {other} does not name the commit of the checkout" in refused.stderr
    completed = write("v1.1.0")
    assert (completed.returncode, completed.stderr) == (0, "")
    assert completed.stdout == f"{output}: lifecycle of rigor-foundry 1.1.0\n"
    document = json.loads(output.read_bytes())
    committed = repository.git_command("show", "-s", "--format=%ct", "HEAD").stdout
    moment = datetime.fromtimestamp(int(committed), UTC)
    assert document == build_cle("1.1.0", "1.0.0", "owner/repository", moment)
    again = write("v1.1.0")
    assert (again.returncode, "File exists" in again.stderr) == (1, True)
    assert json.loads(output.read_bytes()) == document
    # The first release follows none, although a lower tag stands in another history.
    repository.git_command("checkout", "-q", "--detach", "v1.0.0")
    output.unlink()
    assert write("v1.0.0").returncode == 0
    assert [event["type"] for event in json.loads(output.read_bytes())["events"]] == ["released"]


def test_a_folder_without_a_repository_is_refused(tmp_path: Path) -> None:
    """The message is the one of Git."""
    completed = _with_library(
        *("-m", "tools.build_release_cle", "--tag", "v1.1.0", "--repository", "owner/repository"),
        *("--root", str(tmp_path), "--output", str(tmp_path / "cle.json")),
    )
    assert completed.returncode == 1
    assert completed.stderr.startswith("lifecycle document refused: Git does not answer: fatal:")
    assert not (tmp_path / "cle.json").exists()
