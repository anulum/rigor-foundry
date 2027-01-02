# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the owner brand mark licence test keeps its lane
"""Keep the tests that need another environment running somewhere.

The exhaustive suite does not collect ``test_owner_mark_licences.py``, because
it needs the REUSE library, ``test_build_release_csaf.py``, because its tool
needs ``jsonschema``, ``test_lean_mutation_gate.py``, because it asks Lean, and
``test_native_hosted_evidence.py``, because it reads what the Windows jobs of
the same run have uploaded. The quality job runs the first two, the workflow for
the proofs the third, which ``test_lean_mutation_gate_commands.py`` checks, and
the job ``native-quality`` the fourth. Without these checks, removing such a
step, or ignoring more files in ``conftest.py``, would stop a test from running
while CI stayed green.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, cast

from tools.ci_workflows import CI_WORKFLOWS, read_workflow

ROOT = Path(__file__).resolve().parents[1]
LICENCE_TEST = "tests/test_owner_mark_licences.py"
ADVISORY_TEST = "tests/test_build_release_csaf.py"
LEAN_TEST = "tests/test_lean_mutation_gate.py"
WINDOWS_EVIDENCE_TEST = "tests/test_native_hosted_evidence.py"
QUALITY_COMMAND = f"python -m pytest -p no:cacheprovider {LICENCE_TEST} {ADVISORY_TEST}"


def _quality_runs() -> list[str]:
    """Return the ``run`` text of every quality-job step, in order."""
    workflow = read_workflow(ROOT / CI_WORKFLOWS["quality"])
    steps = cast(list[dict[str, Any]], workflow["jobs"]["quality"]["steps"])
    return [str(step["run"]) for step in steps if "run" in step]


def test_the_exhaustive_suite_ignores_only_tests_that_another_job_runs() -> None:
    """``conftest.py`` keeps exactly these four modules out of collection."""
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
    ignored = (ADVISORY_TEST, LEAN_TEST, WINDOWS_EVIDENCE_TEST, LICENCE_TEST)
    assert values == [[Path(one).name for one in ignored]]


def test_the_job_that_has_the_windows_evidence_runs_its_tests_after_both_downloads() -> None:
    """Every interpreter of ``native-quality`` runs the file, which fails without evidence."""
    workflow = read_workflow(ROOT / CI_WORKFLOWS["test"])
    steps = cast(list[dict[str, Any]], workflow["jobs"]["native-quality"]["steps"])
    runs = [index for index, step in enumerate(steps) if WINDOWS_EVIDENCE_TEST in str(step)]
    downloads = [index for index, step in enumerate(steps) if "download-artifact" in str(step)]
    assert len(runs) == 1 and len(downloads) == 2 and max(downloads) < runs[0]
    # Nothing else may stand in the step, such as a condition or a failure that is let pass.
    assert set(steps[runs[0]]) == {"name", "shell", "env", "run"}


def test_the_quality_job_runs_these_tests_after_reuse_lint() -> None:
    """The quality job installs its lock, lints licences, then runs both files."""
    runs = _quality_runs()
    install = next(index for index, run in enumerate(runs) if "-r requirements/ci.txt" in run)
    lint = runs.index("python -m reuse lint")
    licence = runs.index(QUALITY_COMMAND)
    assert install < lint < licence
