# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Native coverage input and path qualification
"""Admit real native inputs and preserve original foreign branch data under ordinary path mapping."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest
from test_run_native_tests import completed_native as completed_native

from tools.native_coverage import native_coverage_inputs
from tools.test_shard_evidence import digest, read_record


def test_standalone_linux_union_preserves_original_no_native_scope(completed_native: Path) -> None:
    """Retain the original standalone utility without claiming a native-platform union.

    Parameters
    ----------
    completed_native : Path
        Actual completed source and local producer evidence.
    """
    record = read_record(completed_native / ".rigor-native-coverage/receipt.json")
    assert native_coverage_inputs(completed_native, None, record["identity"]) == ([], [], [])


def test_actual_local_profile_keeps_its_venue_and_original_paths(
    completed_native: Path, tmp_path: Path
) -> None:
    """Admit complete explicit local inputs and refuse their use as hosted evidence.

    Parameters
    ----------
    completed_native : Path
        Actual successful native producer fixture.
    tmp_path : Path
        Owned platform artifact layout.
    """
    directory = tmp_path / "native"
    artifact = shutil.copytree(
        completed_native / ".rigor-native-coverage", directory / sys.platform
    )
    record = read_record(artifact / "receipt.json")
    before = digest(artifact / ".coverage")
    inputs, packages, tests = native_coverage_inputs(
        completed_native,
        directory,
        record["identity"],
        platforms=(sys.platform,),
        expected_venue="local",
    )
    assert inputs == [str((artifact / ".coverage").resolve())]
    assert packages == [
        (completed_native / "src/rigor_foundry").as_posix(),
        record["package_root"],
    ]
    assert tests == [(completed_native / "tests").as_posix()]
    assert digest(artifact / ".coverage") == before
    with pytest.raises(ValueError):
        native_coverage_inputs(
            completed_native, directory, record["identity"], platforms=(sys.platform,)
        )


@pytest.mark.parametrize(
    "case", ["absent", "missing", "extra", "duplicate", "unsupported", "identity"]
)
def test_incomplete_or_different_platform_inputs_are_refused(
    completed_native: Path, tmp_path: Path, case: str
) -> None:
    """Refuse wrong slots and expected identity without changing genuine input receipts.

    Parameters
    ----------
    completed_native : Path
        Immutable actual completed producer.
    tmp_path : Path
        Owned artifact copy.
    case : str
        Actual layout or declared-input defect.
    """
    directory = tmp_path / "native"
    shutil.copytree(completed_native / ".rigor-native-coverage", directory / sys.platform)
    record = read_record(completed_native / ".rigor-native-coverage/receipt.json")
    platforms: tuple[str, ...] = (sys.platform,)
    identity = dict(record["identity"])
    if case == "absent":
        directory = tmp_path / "absent"
    elif case == "missing":
        platforms = ("win32", "darwin")
    elif case == "extra":
        (directory / "extra").mkdir()
    elif case == "duplicate":
        platforms = (sys.platform, sys.platform)
    elif case == "unsupported":
        platforms = ("unsupported",)
    else:
        identity["head"] = "different-head"
    with pytest.raises(ValueError):
        native_coverage_inputs(
            completed_native, directory, identity, platforms=platforms, expected_venue="local"
        )
