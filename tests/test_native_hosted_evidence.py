# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests that read what the Windows jobs of the same run recorded
"""Judge the evidence that the two Windows jobs of this very run have uploaded.

The job ``native-quality`` downloads both artifacts and runs this file by path. ``conftest.py``
keeps it out of the exhaustive suite, whose machines therefore need not wait for Windows.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import warnings
from pathlib import Path

import coverage
import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.native_coverage import native_coverage_inputs
from tools.native_test_evidence import (
    PRIMARY_TEST_NAMES,
    native_test_files,
    validate_native_observations,
    validate_native_receipt,
)
from tools.test_shard_evidence import (
    ARTIFACT_NAMES,
    UNPLANNED,
    digest,
    read_record,
    source_identity,
    validate_observations,
)


def test_real_windows_data_maps_every_original_package_and_test_arc(
    tmp_path: Path,
) -> None:
    """Read genuine foreign data and map paths without altering any branch or context.

    This metadata-only test does not merge different interpreter executions.
    Local qualification can supply the exact retained source snapshot of an
    earlier Windows producer; hosted CI supplies the current source and artifact.

    Parameters
    ----------
    tmp_path : Path
        Owned mapped database and copied Windows artifact allocation.
    """
    value = os.environ.get("RIGOR_NATIVE_WINDOWS_EVIDENCE_DIR")
    assert value, "Actual complete Windows producer evidence must be supplied"
    source = Path(os.environ.get("RIGOR_NATIVE_WINDOWS_SOURCE_ROOT", str(ROOT)))
    original = Path(value)
    record = read_record(original / "receipt.json")
    assert record["platform"] == "win32" and record["venue"] in {"local", "github"}
    identity = record["identity"]
    environment = {
        "GITHUB_REPOSITORY": identity["repository"],
        "GITHUB_RUN_ID": identity["run_id"],
        "GITHUB_RUN_ATTEMPT": identity["run_attempt"],
        "GITHUB_SHA": identity["head"],
    }
    actual = json.loads(
        subprocess.check_output(
            [
                sys.executable,
                "-P",
                "-c",
                "import json,os;from pathlib import Path;"
                "from tools.test_shard_evidence import source_identity;"
                "print(json.dumps(source_identity(Path.cwd(),dict(os.environ))))",
            ],
            cwd=source,
            env={
                **os.environ,
                **environment,
                "PYTHONPATH": os.pathsep.join((str(source / "src"), str(source))),
            },
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
    )
    assert all(actual[name] == identity[name] for name in identity if name != "python")
    assert (
        subprocess.check_output(
            ["git", "-C", str(source), "rev-parse", "HEAD"], text=True, timeout=HANG_GUARD_SECONDS
        ).strip()
        == identity["head"]
    )
    directory = tmp_path / "native"
    artifact = shutil.copytree(original, directory / "win32")
    before = digest(artifact / ".coverage")
    inputs, packages, tests = native_coverage_inputs(
        source,
        directory,
        identity,
        platforms=("win32",),
        expected_venue=record["venue"],
    )
    measured = coverage.Coverage(config_file=False, data_file=str(tmp_path / ".coverage"))
    measured.set_option(
        "paths",
        {
            "rigor_foundry": [str(source / "src/rigor_foundry"), *packages],
            "native_tests": [str(source / "tests"), *tests],
        },
    )
    raw = coverage.CoverageData(basename=str(artifact / ".coverage"))
    raw.read()
    try:
        with warnings.catch_warnings(record=True) as emitted:
            warnings.simplefilter("always")
            measured.combine(data_paths=inputs, strict=True, keep=True)
        assert not emitted
        measured.save()
        mapped = measured.get_data()
        assert raw.has_arcs() and mapped.has_arcs()
        assert raw.measured_contexts() == mapped.measured_contexts()
        expected: dict[str, set[tuple[int, int]]] = {}
        groups = {
            record["package_root"]: source / "src/rigor_foundry",
            record["source_root"] + "/src/rigor_foundry": source / "src/rigor_foundry",
            record["source_root"] + "/tests": source / "tests",
        }
        for filename in raw.measured_files():
            posix = filename.replace("\\", "/")
            matches = [
                (prefix, target)
                for prefix, target in groups.items()
                if posix.startswith(prefix + "/")
            ]
            assert len(matches) == 1
            prefix, target = matches[0]
            suffix = posix.removeprefix(prefix + "/")
            local = str((target / suffix).resolve(strict=True))
            expected.setdefault(local, set()).update(raw.arcs(filename) or [])
        assert len(expected) == len(raw.measured_files())
        assert set(mapped.measured_files()) == set(expected)
        assert all(set(mapped.arcs(name) or []) == arcs for name, arcs in expected.items())
        assert digest(artifact / ".coverage") == before
    finally:
        raw.close(force=True)
        measured.get_data().close(force=True)


@pytest.fixture(scope="module")
def actual_primary_artifacts() -> Path:
    """Require existing independent native observations without launching primary controls.

    Returns
    -------
    Path
        Complete genuine primary/native artifact directory supplied by the
        competent producer. CI must download it before these metadata tests.
    """
    value = os.environ.get("RIGOR_NATIVE_PRIMARY_EVIDENCE_DIR")
    assert value, (
        "Actual primary/native observations must be supplied before metadata qualification"
    )
    directory = Path(value)
    assert all((directory / name).is_file() for name in ARTIFACT_NAMES)
    return directory


def test_actual_primary_observations_have_all_required_successful_calls(
    actual_primary_artifacts: Path,
) -> None:
    """Parse existing real independent events; this test performs no primary execution.

    Parameters
    ----------
    actual_primary_artifacts : Path
        Genuine unchanged producer observations, JUnit and branch database.
    """
    consumer = source_identity(ROOT, dict(os.environ))
    # Only hosted Windows Python 3.12 produces the primary profile, while every
    # interpreter shard consumes it. The run, source, configuration and schedule
    # must equal this consumer's; the producer interpreter is the receipt's, and
    # the primary inventory admits only 3.12.
    receipt = read_record(actual_primary_artifacts / "receipt.json")
    identity = {**consumer, "python": receipt["identity"]["python"]}
    expected = native_test_files(ROOT, "win32", identity["python"], hosted=True, role="primary")
    assert (
        validate_native_receipt(
            actual_primary_artifacts, identity, "win32", expected, role="primary"
        )["role"]
        == "primary"
    )
    observed = read_record(actual_primary_artifacts / "observations.json")
    selected = validate_observations(observed, 0, 1, None, UNPLANNED)
    files = sorted({node.split("::", 1)[0] for node in selected})
    assert PRIMARY_TEST_NAMES.issubset({Path(name.replace("\\", "/")).name for name in files})
    assert validate_native_observations(actual_primary_artifacts, files, require_primary=True) == {
        name: digest(actual_primary_artifacts / name) for name in ARTIFACT_NAMES
    }


@pytest.mark.parametrize("case", ["parent", "subtest"])
def test_primary_admission_refuses_missing_actual_parent_or_subtest_success(
    actual_primary_artifacts: Path, tmp_path: Path, case: str
) -> None:
    """Reject altered metadata copies without changing or replaying the competent originals.

    Parameters
    ----------
    actual_primary_artifacts : Path
        Immutable independent real native observations.
    tmp_path : Path
        Owned copy for known-invalid metadata.
    case : str
        Change a required actual parent call or one of its actual subtest calls.
    """
    directory = shutil.copytree(actual_primary_artifacts, tmp_path / "artifacts")
    observed = read_record(directory / "observations.json")
    selected = validate_observations(observed, 0, 1, None, UNPLANNED)
    files = sorted({node.split("::", 1)[0] for node in selected})
    node = next(
        item
        for item in selected
        if Path(item.split("::", 1)[0].replace("\\", "/")).name in PRIMARY_TEST_NAMES
        and observed["subtests"].get(item)
    )
    if case == "parent":
        observed["phases"][node][1] = ["call", "skipped"]
    else:
        observed["subtests"][node][0] = ["call", "skipped"]
    (directory / "observations.json").write_text(json.dumps(observed))
    with pytest.raises(ValueError):
        validate_native_observations(directory, files, require_primary=True)
