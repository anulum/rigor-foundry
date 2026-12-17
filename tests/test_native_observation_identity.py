# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Native observation identity qualification
"""Hold native observations to one unplanned partition at the producer and the consumer."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest
from test_run_native_tests import NATIVE_OWNER, execute_native, native_repository
from test_run_native_tests import completed_native as completed_native

from tools.native_coverage import native_coverage_inputs
from tools.test_shard_evidence import UNPLANNED, digest, read_record


@pytest.mark.parametrize("case", ["plan", "selection"])
def test_ordinary_consumer_refuses_a_planned_or_partial_native_observation(
    completed_native: Path, tmp_path: Path, case: str
) -> None:
    """Refuse invalid copies whose updated digest claims a plan or drops an item.

    Parameters
    ----------
    completed_native : Path
        Genuine successful ordinary local producer, kept unchanged.
    tmp_path : Path
        Owned known-invalid artifact copy; no raw arcs are altered.
    case : str
        Claim a shard plan's digest, or select less than was collected.
    """
    directory = tmp_path / "native"
    artifact = shutil.copytree(
        completed_native / ".rigor-native-coverage", directory / sys.platform
    )
    record = read_record(artifact / "receipt.json")
    observed = read_record(artifact / "observations.json")
    assert observed["plan"] == UNPLANNED
    assert observed["selected"] == observed["collected"]
    assert all(node.startswith(NATIVE_OWNER) for node in observed["selected"])
    before = digest(artifact / ".coverage")
    if case == "plan":
        observed["plan"] = "a" * 64
    else:
        observed["selected"] = observed["selected"][1:]
    (artifact / "observations.json").write_text(json.dumps(observed))
    record["artifacts"]["observations.json"] = digest(artifact / "observations.json")
    (artifact / "receipt.json").write_text(json.dumps(record))
    with pytest.raises(ValueError):
        native_coverage_inputs(
            completed_native,
            directory,
            record["identity"],
            platforms=(sys.platform,),
            expected_venue="local",
        )
    assert digest(artifact / ".coverage") == before


@pytest.mark.parametrize("case", ["plan", "selection"])
def test_actual_native_cli_refuses_observation_change_before_publication(
    completed_native: Path, tmp_path: Path, case: str
) -> None:
    """Reject real successful pytest output changed by its finalisation hook.

    Parameters
    ----------
    completed_native : Path
        Genuine unchanged successful baseline on this same actual host.
    tmp_path : Path
        Genuine ordinary-only Git fixture and unchanged production package.
    case : str
        Claim a shard plan, or drop a selected item, after observation.
    """
    root = native_repository(tmp_path / "repository")
    (root / "conftest.py").write_text(
        "import json\nfrom pathlib import Path\n"
        "def pytest_sessionfinish(session):\n"
        "    path = Path('.rigor-native-coverage/observations.json')\n"
        "    record = json.loads(path.read_text())\n"
        + (
            "    record['plan'] = 'a' * 64\n"
            if case == "plan"
            else "    record['selected'] = record['selected'][1:]\n"
        )
        + "    path.write_text(json.dumps(record))\n"
    )
    result = execute_native(root)
    observed = read_record(root / ".rigor-native-coverage/observations.json")
    assert observed["exitstatus"] == 0 and len(observed["collected"]) == 6
    baseline = read_record(completed_native / ".rigor-native-coverage/observations.json")
    assert observed["collected"] == baseline["collected"]
    assert observed["phases"] == baseline["phases"]
    assert observed["subtests"] == baseline["subtests"]
    assert result.returncode == 1
    assert result.stderr == "Native test evidence is incomplete\n"
    assert not (root / ".rigor-native-coverage/receipt.json").exists()
