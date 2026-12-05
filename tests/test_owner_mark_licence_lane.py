# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the owner brand mark licence test keeps its lane
"""Keep the owner brand mark licence test running somewhere.

The exhaustive suite does not collect ``test_owner_mark_licences.py``, because
it needs the REUSE library. Only the quality job runs it. Without these checks,
removing that quality step, or ignoring more files in ``conftest.py``, would
stop a test from running while CI stayed green.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, cast

from tools.ci_workflows import CI_WORKFLOWS, read_workflow

ROOT = Path(__file__).resolve().parents[1]
LICENCE_TEST = "tests/test_owner_mark_licences.py"
QUALITY_COMMAND = f"python -m pytest -p no:cacheprovider {LICENCE_TEST}"


def _quality_runs() -> list[str]:
    """Return the ``run`` text of every quality-job step, in order."""
    workflow = read_workflow(ROOT / CI_WORKFLOWS["quality"])
    steps = cast(list[dict[str, Any]], workflow["jobs"]["quality"]["steps"])
    return [str(step["run"]) for step in steps if "run" in step]


def test_the_exhaustive_suite_ignores_only_the_licence_test() -> None:
    """``conftest.py`` keeps exactly the REUSE-dependent module out of collection."""
    tree = ast.parse((ROOT / "tests" / "conftest.py").read_text(encoding="utf-8"))
    values = [
        ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "collect_ignore"
            for target in node.targets
        )
    ]
    assert values == [[Path(LICENCE_TEST).name]]


def test_the_quality_job_runs_the_licence_test_after_reuse_lint() -> None:
    """The quality job installs REUSE, lints licences, then runs the licence test."""
    runs = _quality_runs()
    install = next(index for index, run in enumerate(runs) if "-r requirements/ci.txt" in run)
    lint = runs.index("python -m reuse lint")
    licence = runs.index(QUALITY_COMMAND)
    assert install < lint < licence
