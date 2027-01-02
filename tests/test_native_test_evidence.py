# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Native producer artifact qualification
"""Validate actual producer artifacts and refuse altered metadata without inventing execution."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from test_run_native_tests import NATIVE_OWNER
from test_run_native_tests import completed_native as completed_native

from tools._repository import ROOT
from tools.native_test_evidence import (
    PRIMARY_TEST_HASHES,
    native_pytest_command,
    native_test_files,
    validate_native_observations,
    validate_native_receipt,
)
from tools.native_test_profiles import DARWIN_TEST_FILES
from tools.test_shard_evidence import (
    ARTIFACT_NAMES,
    digest,
    read_record,
)


@pytest.mark.parametrize(
    ("native_platform", "python_version", "hosted", "primary"),
    [
        ("win32", "3.12.16", True, True),
        ("win32", "3.12.16", False, False),
        ("win32", "3.12.16", True, False),
        ("win32", "3.11.18", True, False),
        ("win32", "3.13.18", True, False),
        ("linux", "3.12.16", True, False),
        ("darwin", "3.12.16", True, False),
    ],
)
def test_actual_native_inventory_preserves_primary_platform_and_interpreter_boundary(
    native_platform: str, python_version: str, hosted: bool, primary: bool
) -> None:
    """Inspect maintained file identities without executing reserved native controls.

    Parameters
    ----------
    native_platform : str
        Declared producer platform metadata.
    python_version : str
        Supported pinned interpreter metadata.
    hosted : bool
        Declared hosted inventory admission.
    primary : bool
        Whether that exact profile admits the two unchanged primary-owned files.
        Every ordinary darwin profile also holds the named macOS test module.
    """
    actual = native_test_files(
        ROOT,
        native_platform,
        python_version,
        hosted=hosted,
        role="primary" if primary else "ordinary",
    )
    complete = sorted(
        path.relative_to(ROOT).as_posix() for path in ROOT.glob("tests/test_windows_*.py")
    )
    darwin = list(DARWIN_TEST_FILES) if native_platform == "darwin" else []
    expected = (
        sorted(PRIMARY_TEST_HASHES)
        if primary
        else sorted([name for name in complete if name not in PRIMARY_TEST_HASHES] + darwin)
    )
    assert actual == expected


def test_empty_or_unsupported_native_inventory_is_refused(tmp_path: Path) -> None:
    """Refuse an absent native profile or unsupported platform input.

    Parameters
    ----------
    tmp_path : Path
        Actual empty directory.
    """
    with pytest.raises(ValueError):
        native_test_files(tmp_path, "linux", "3.12.16", hosted=False)
    with pytest.raises(ValueError):
        native_test_files(ROOT, "unsupported", "3.12.16", hosted=False)


def test_hosted_primary_profile_refuses_an_actual_local_source_subset(
    completed_native: Path,
) -> None:
    """Refuse a real ordinary-only checkout before reading absent reserved-owner files.

    Parameters
    ----------
    completed_native : Path
        Genuine complete package fixture with one ordinary maintained test file
        and actual successful local producer evidence.
    """
    with pytest.raises(ValueError):
        native_test_files(completed_native, "win32", "3.12.16", hosted=True, role="primary")


def test_local_receipt_requires_explicit_local_admission(completed_native: Path) -> None:
    """Accept real local execution only in local mode and retain strict hosted rejection.

    Parameters
    ----------
    completed_native : Path
        Actual successful producer fixture from the owning launcher tests.
    """
    directory = completed_native / ".rigor-native-coverage"
    record = read_record(directory / "receipt.json")
    assert record["command"] == native_pytest_command(
        record["python_executable"], directory, [NATIVE_OWNER]
    )
    assert (
        validate_native_receipt(
            directory,
            record["identity"],
            record["platform"],
            [NATIVE_OWNER],
            expected_venue="local",
        )
        == record
    )
    with pytest.raises(ValueError):
        validate_native_receipt(directory, record["identity"], record["platform"], [NATIVE_OWNER])
    assert validate_native_observations(directory, [NATIVE_OWNER], require_primary=False) == {
        name: digest(directory / name) for name in ARTIFACT_NAMES
    }
    with pytest.raises(ValueError):
        validate_native_observations(directory, [], require_primary=False)
    with pytest.raises(ValueError):
        validate_native_observations(directory, [NATIVE_OWNER], require_primary=True)
    with pytest.raises(ValueError):
        validate_native_receipt(directory, {}, record["platform"], [NATIVE_OWNER])


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("extra", True),
        ("schema_version", True),
        ("schema_version", 1),
        ("role", "primary"),
        ("role", "unknown"),
        ("kind", "different-evidence"),
        ("venue", "different-venue"),
        ("identity", {}),
        ("platform", "different-platform"),
        ("files", []),
        ("source_root", None),
        ("source_root", ""),
        ("package_root", 0),
        ("python_executable", ""),
        ("command", []),
        ("artifacts", {}),
    ],
)
def test_changed_receipt_cannot_substitute_identity_command_or_raw_artifacts(
    completed_native: Path, tmp_path: Path, field: str, value: Any
) -> None:
    """Reject known-invalid copies while retaining every original raw producer byte.

    Parameters
    ----------
    completed_native : Path
        Unchanged real terminal producer artifacts.
    tmp_path : Path
        Owned mutation directory.
    field : str
        Receipt field to alter.
    value : Any
        Invalid JSON metadata value; never accepted as an execution.
    """
    original = completed_native / ".rigor-native-coverage"
    directory = shutil.copytree(original, tmp_path / "artifacts")
    record = read_record(original / "receipt.json")
    changed = {**record, field: value}
    (directory / "receipt.json").write_text(json.dumps(changed))
    with pytest.raises(ValueError):
        validate_native_receipt(
            directory,
            record["identity"],
            record["platform"],
            [NATIVE_OWNER],
            expected_venue="local",
        )
