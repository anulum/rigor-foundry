# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the shard run with the declared types checked at run time
"""Show that a wrong type which no type checker sees fails the run with Typeguard."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from test_ci_workflows import copy_workflow_repository
from test_run_test_shard import execute_shard, place_plan, shard_environment, shard_repository

from tools._repository import ROOT
from tools.check_ci_workflows import ci_workflow_errors
from tools.ci_workflows import CI_WORKFLOWS
from tools.run_typed_shard import run_typed_shard

READ_PORT = '''import json


def read_port(text: str) -> int:
    """Return the port that a JSON text holds."""
    return json.loads(text)
'''


def _repository(tmp_path: Path, port: str) -> Path:
    """Return a repository whose test reads ``port`` and accepts whatever comes back."""
    root = shard_repository(tmp_path)
    (root / "src/rigor_foundry/ports.py").write_text(READ_PORT)
    (root / "tests/test_ports.py").write_text(
        "import json\nfrom rigor_foundry.ports import read_port\n\n"
        f"def test_port():\n    assert read_port({port!r}) == json.loads({port!r})\n"
    )
    return root


def _typed(root: Path, *options: str) -> subprocess.CompletedProcess[str]:
    """Run the only shard of ``root`` with the checks at run time."""
    place_plan(root, 1)
    return subprocess.run(
        [sys.executable, "-m", "tools.run_typed_shard", "--index=0", "--count=1", *options],
        cwd=root,
        env=shard_environment(root) | {"PYTEST_ADDOPTS": "--not-a-real-option"},
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )


def test_a_result_of_another_type_than_declared_fails_only_the_typed_run(tmp_path: Path) -> None:
    """The ordinary shard accepts the text that stands for a port, and this one refuses it."""
    root = _repository(tmp_path, '"8080"')
    plain = execute_shard(root, count=1)
    assert plain.returncode == 0, plain.stdout + plain.stderr
    typed = _typed(root)
    assert typed.returncode == 1, typed.stdout + typed.stderr
    assert "TypeCheckError: the return value (str) is not an instance of int" in typed.stdout
    assert "Traceback" not in typed.stderr


@pytest.mark.parametrize(
    ("given", "missing"), [("--count=1", "--index"), ("--index=0", "--count")]
)
def test_the_command_names_a_missing_number(given: str, missing: str) -> None:
    """The partition is chosen by the workflow, so neither number has a default."""
    ended = subprocess.run(
        [sys.executable, "-m", "tools.run_typed_shard", given],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert ended.returncode == 2
    assert f"the following arguments are required: {missing}\n" in ended.stderr


def test_a_package_that_keeps_its_types_passes_and_leaves_its_observations(tmp_path: Path) -> None:
    """Every planned test runs, and a second run does not write over the first."""
    root = _repository(tmp_path, "8080")
    typed = _typed(root)
    assert typed.returncode == 0, typed.stdout + typed.stderr
    assert (root / ".rigor-typed-shard/shard-0/observations.json").is_file()
    assert not (root / ".rigor-test-shard").exists()
    assert "FileExistsError" in _typed(root).stderr


def test_an_annotation_that_cannot_be_checked_fails_the_run(tmp_path: Path) -> None:
    """A name that Typeguard cannot find is reported and not passed over."""
    root = _repository(tmp_path, "8080")
    (root / "src/rigor_foundry/ports.py").write_text(
        "from typing import Optional\n\nText = Optional['MissingName']\n"
        + READ_PORT.replace("text: str", "text: Text")
    )
    typed = _typed(root)
    assert typed.returncode == 1, typed.stdout + typed.stderr
    assert "TypeHintWarning" in typed.stdout


@pytest.mark.parametrize(("index", "count"), [(-1, 4), (4, 4), (0, 0)])
def test_a_shard_outside_the_plan_is_refused(index: int, count: int) -> None:
    """A wrong number stops before any process or folder exists."""
    with pytest.raises(ValueError, match="incomplete test shard"):
        run_typed_shard(index, count)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("-m tools.run_typed_shard", "-m tools.run_test_shard"),
        ("--count 4", "--count 3"),
        ("    timeout-minutes: 60\n", "    timeout-minutes: 600\n"),
        ("        - 3\n", ""),
        ("        - 3.12.16\n", "        - 3.11.18\n"),
        ("    - *test-plan\n", ""),
        ("    env: *test-env\n", ""),
        ("    - shard-plan", "    - shard-plan\n    if: false"),
    ],
    ids=[
        "unchecked",
        "count",
        "limit",
        "shard",
        "interpreter",
        "plan",
        "environment",
        "condition",
    ],
)
def test_a_weaker_hosted_job_is_refused(tmp_path: Path, old: str, new: str) -> None:
    """The job has the steps of the ordinary shards and differs from them only as recorded."""
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS["test"]
    before, marker, rest = path.read_text(encoding="utf-8").partition("\n  test-types:\n")
    job, following, after = rest.partition("\n  test-coverage:\n")
    assert marker and following and old in job
    changed = before + marker + job.replace(old, new, 1) + following + after
    path.write_text(changed, encoding="utf-8")
    assert ci_workflow_errors(root) != []
    path.write_text(before + marker + rest, encoding="utf-8")
    assert ci_workflow_errors(root) == []
