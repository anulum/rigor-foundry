# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Complete CI workflow inventory and graph guard
"""Enforce cohesive workflow ownership, bounded sources and the required CI gate."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, cast

from tools._repository import ROOT, redacted_guard_exit_code
from tools.ci_editor_workflows import check_editor_jobs
from tools.ci_native_workflows import (
    NATIVE_COVERAGE_DOWNLOAD,
    NATIVE_WHOLE_FILE_STEP,
    PRIMARY_PYTHON,
    UNION_PREREQUISITE_STEP,
    check_native_jobs,
)
from tools.ci_release_workflows import (
    BUILD_RELEASE_WORKFLOW,
    RELEASE_FILES_CALL,
    RELEASE_WORKFLOW,
    check_caches_at_a_release,
    check_release_build,
)
from tools.ci_workflows import (
    CI_WORKFLOWS,
    LINT_EXECUTABLES_STEP,
    LINTER_STEPS,
    PLAN_DOWNLOAD,
    PYTHON_VERSIONS,
    REQUIRED_JOB,
    SARIF_SCHEMA_STEP,
    SECURITY_INSIGHTS_SCHEMA_STEP,
    SHARD_MACHINES,
    SHARD_PLAN_JOB,
    SHARD_STEP,
    SHARD_TIMINGS_JOB,
    SHARD_UPLOAD,
    TYPED_SHARD_STEP,
    UNION_DOWNLOAD,
    UNION_STEP,
    ci_jobs,
    read_workflow,
)
from tools.workflow_hardening import HARDEN_RUNNER_STEP

WORKFLOW_VALIDATION_STEP = {
    "name": "Validate distributed CI workflows",
    "shell": "bash",
    "run": r"""set -euo pipefail
python -m tools.check_ci_workflows
python -m ruff check --config 'lint.per-file-ignores={}' --config 'lint.ignore=[]' tools/test_shard_schedule.py tools/plan_test_shards.py tools/record_test_timings.py tools/ci_workflows.py tools/ci_native_workflows.py tools/check_ci_workflows.py tools/pytest_test_shards.py tools/test_shard_evidence.py tools/run_test_shard.py tools/combine_test_shards.py tests/test_test_shard_schedule.py tests/test_plan_test_shards.py tests/test_record_test_timings.py tests/test_ci_workflows.py tests/test_ci_native_workflows.py tests/test_check_ci_workflows.py tests/test_ci_workflow_steps.py tests/test_pytest_test_shards.py tests/test_test_shard_evidence.py tests/test_run_test_shard.py tests/test_combine_test_shards.py tests/test_ci_workflow.py tests/test_documentation_publication.py tests/test_packaging_contract.py tests/test_pypi_downloads.py tools/check_full_file_coverage.py tests/test_check_full_file_coverage.py tools/native_test_evidence.py tools/run_native_tests.py tools/pytest_native_tests.py tools/native_coverage.py tests/test_native_test_evidence.py tests/test_run_native_tests.py tests/test_pytest_native_tests.py tests/test_native_coverage.py tests/test_native_hosted_evidence.py tools/native_test_profiles.py tools/ordinary_coverage.py tests/test_native_test_profiles.py tests/test_ordinary_coverage.py tests/test_native_coverage_ownership.py tests/test_native_observation_identity.py tools/ci_editor_workflows.py tests/test_ci_editor_workflows.py tools/ci_release_workflows.py tests/test_ci_release_workflows.py tools/workflow_downloads.py tests/test_workflow_downloads.py tools/workflow_hardening.py tests/test_workflow_hardening.py tools/shards_together.py tests/test_shards_together.py tools/run_typed_shard.py tests/test_run_typed_shard.py
python -m pytest tests/test_test_shard_schedule.py tests/test_plan_test_shards.py tests/test_record_test_timings.py tests/test_ci_workflows.py tests/test_ci_native_workflows.py tests/test_check_ci_workflows.py tests/test_ci_workflow_steps.py tests/test_pytest_test_shards.py tests/test_test_shard_evidence.py tests/test_run_test_shard.py tests/test_combine_test_shards.py tests/test_ci_workflow.py tests/test_documentation_publication.py tests/test_packaging_contract.py tests/test_pypi_downloads.py tests/test_check_full_file_coverage.py --cov=tools.test_shard_schedule --cov=test_test_shard_schedule --cov=tools.plan_test_shards --cov=test_plan_test_shards --cov=tools.record_test_timings --cov=test_record_test_timings --cov=tools.ci_workflows --cov=tools.ci_native_workflows --cov=test_ci_native_workflows --cov=tools.check_ci_workflows --cov=tools.pytest_test_shards --cov=tools.test_shard_evidence --cov=tools.run_test_shard --cov=tools.combine_test_shards --cov=test_ci_workflows --cov=test_check_ci_workflows --cov=test_ci_workflow_steps --cov=test_pytest_test_shards --cov=test_test_shard_evidence --cov=test_run_test_shard --cov=test_combine_test_shards --cov=test_ci_workflow --cov=test_documentation_publication --cov=test_packaging_contract --cov=test_pypi_downloads --cov=tools.check_full_file_coverage --cov=test_check_full_file_coverage tests/test_ci_editor_workflows.py --cov=tools.ci_editor_workflows --cov=test_ci_editor_workflows tests/test_ci_release_workflows.py --cov=tools.ci_release_workflows --cov=test_ci_release_workflows tests/test_workflow_downloads.py --cov=tools.workflow_downloads --cov=test_workflow_downloads tests/test_workflow_hardening.py --cov=tools.workflow_hardening --cov=test_workflow_hardening tests/test_shards_together.py --cov=tools.shards_together --cov=test_shards_together tests/test_run_typed_shard.py --cov=tools.run_typed_shard --cov=test_run_typed_shard --cov-branch --cov-report=term-missing --cov-fail-under=100
""",
}

CONTEXT_SOURCE_VALIDATION_STEP = {
    "name": "Context source ownership and lifetime coverage",
    "shell": "bash",
    "run": """python -m ruff check --config 'lint.per-file-ignores={}' --config 'lint.ignore=[]' src/rigor_foundry/context_source_resolution.py tests/test_context_source_resolution.py tests/test_context_source_lease.py
python -m pytest tests/test_context_source_resolution.py tests/test_context_source_lease.py --cov=rigor_foundry.context_source_resolution --cov=test_context_source_resolution --cov=test_context_source_lease --cov-branch --cov-report=term-missing --cov-fail-under=100
""",
}

# The commit whose records a change may not exceed: the last pushed one, or the pull
# request's base.
BUDGET_BASE = {
    "BASE": "${{ github.event.pull_request.base.sha || github.event.before || github.sha }}"
}

# Audit row C23: pydoclint finds nothing in the package's docstrings beyond the record.
DOCSTRING_BUDGET_STEP = {
    "name": "Docstring consistency budget (pydoclint)",
    "env": BUDGET_BASE,
    "run": """git fetch --no-tags --depth=1 origin "$BASE"
python -m tools.check_docstring_budget --base "$BASE"
""",
}

# Every function keeps to the complexity limit or to its own ceiling.
COMPLEXITY_BUDGET_STEP = {
    "name": "Complexity budget (Ruff C901)",
    "env": BUDGET_BASE,
    "run": """git fetch --no-tags --depth=1 origin "$BASE"
python -m tools.check_complexity_budget --base "$BASE"
""",
}

# A break of the Python API since the base is declared. This step and the one about the change
# fragments ask what the newest release has, so its tag comes along.
API_BREAKS_STEP = {
    "name": "Breaks of the Python API (Griffe)",
    "env": BUDGET_BASE,
    "run": """git fetch --no-tags --depth=1 origin "$BASE" "refs/tags/v*:refs/tags/v*"
python -m tools.check_api_breaks --base "$BASE"
""",
}

# The locks, the declared packages, the imports, the changes and the unused code, each against
# its record, and the types as a second checker reads them.
RECORD_STEPS = (
    {
        "name": "Dependency locks against their inputs",
        "run": "python -m tools.check_lock_inputs",
    },
    {
        "name": "Exported lock against the locks (PEP 751)",
        "run": "python -m tools.check_lock_export",
    },
    {
        "name": "Declared dependencies (deptry)",
        "run": """python -m deptry src
python -m deptry --ignore DEP002,DEP004 tools fuzz benchmarks tests
""",
    },
    {
        "name": "Contracts for imports (import-linter)",
        "run": "python -m tools.check_import_contracts",
    },
    {
        "name": "Change fragments (towncrier)",
        "run": "python -m tools.check_changelog",
    },
    {
        "name": "Reasons for unused code (Vulture)",
        "run": "python -m tools.check_dead_code",
    },
    {
        "name": "Second type checker (basedpyright)",
        "run": "python -m basedpyright --warnings",
    },
)

# Tier 0 v2 row F28: SECURITY-INSIGHTS.yml is vetted against the pinned v2.2.0 CUE schema,
# naming the root definition, by the pinned CUE executable.
SECURITY_INSIGHTS_STEP = {
    "name": "Security Insights schema (pinned CUE)",
    "run": (
        "set -euo pipefail\n"
        'python3 -m tools.install_cue --destination "$RUNNER_TEMP/cue"\n'
        'schema="$RUNNER_TEMP/security-insights-2.2.0.cue"\n'
        "curl --proto '=https' --tlsv1.2 --fail --location --connect-timeout 10 --max-time 60 "
        '--retry 5 --retry-all-errors --output "$schema" '
        '"$(python3 -m tools.check_security_insights url)"\n'
        "printf '%s  %s\\n' \"$(python3 -m tools.check_security_insights sha256)\" "
        '"$schema" | sha256sum --check --strict\n'
        'python3 -m tools.check_security_insights check --cue "$RUNNER_TEMP/cue" --schema "$schema"\n'
    ),
}

MAX_WORKFLOW_LINES = 1_000
MAX_WORKFLOW_BYTES = 100 * 1_024
MAX_COORDINATOR_LINES = 200
MAX_COORDINATOR_BYTES = 32 * 1_024
MAX_REUSABLE_WORKFLOWS = 16
HOOK_WORKFLOW = ".github/workflows/pre-commit.yml"
STANDALONE_EDITOR_CALL = {
    "name": "Editor integration",
    "needs": "hooks",
    "if": "${{ !cancelled() && needs.hooks.outputs.editor_in_ci != 'true' }}",
    "uses": f"./{CI_WORKFLOWS['vscode']}",
}
CALLS = {
    HOOK_WORKFLOW: {"editor": STANDALONE_EDITOR_CALL},
    RELEASE_WORKFLOW: {"files": RELEASE_FILES_CALL},
}
"""Every workflow beside the coordinator that calls another one, with exactly its calls."""
GATE_COMMAND = "set -euo pipefail\n" + "".join(
    'test "$' + name.upper() + '_RESULT" = success\n' for name in (*CI_WORKFLOWS, "required")
)
GATE_JOB = {
    "name": "CI gate",
    "if": "${{ always() }}",
    "needs": [*CI_WORKFLOWS, "required"],
    "runs-on": "ubuntu-24.04",
    "timeout-minutes": 5,
    "env": {
        name.upper() + "_RESULT": "${{ needs." + name + ".result }}"
        for name in (*CI_WORKFLOWS, "required")
    },
    "steps": [
        HARDEN_RUNNER_STEP,
        {"name": "Require every CI category", "shell": "bash", "run": GATE_COMMAND},
    ],
}
CATEGORIES = {
    "coordination",
    *CI_WORKFLOWS,
    "security",
    "container",
    "documentation",
    "fuzz",
    "hooks",
    "publication",
    "metrics",
    "release",
    "maintenance",
}


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Refuse duplicate JSON fields rather than silently replacing ownership."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate inventory field")
        result[key] = value
    return result


def _require(condition: bool) -> None:
    """Stop qualification on the first incomplete contract."""
    if not condition:
        raise ValueError("invalid CI workflow contract")


def _inventory(root: Path) -> dict[str, Any]:
    """Read the versioned inventory and validate its closed schema."""
    path = root / ".github/ci-workflows.json"
    _require(not path.is_symlink())
    document: Any = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    _require(isinstance(document, dict))
    _require(set(document) == {"schema_version", "coordinator", "aggregate", "workflows"})
    _require(type(document["schema_version"]) is int and document["schema_version"] == 1)
    _require(document["coordinator"] == ".github/workflows/ci.yml")
    _require(document["aggregate"] == "ci-gate")
    records = document["workflows"]
    _require(isinstance(records, dict) and bool(records))
    for relative, record in records.items():
        _require(re.fullmatch(r"\.github/workflows/[\w-]+\.ya?ml", relative) is not None)
        _require(isinstance(record, dict))
        _require(set(record) == {"owner", "category", "jobs"})
        _require(record["owner"] == "@anulum")
        _require(isinstance(record["category"], str))
        _require(record["category"] in CATEGORIES)
        jobs = record["jobs"]
        _require(isinstance(jobs, list) and bool(jobs))
        _require(all(isinstance(job, str) for job in jobs))
        _require(all(re.fullmatch(r"[A-Za-z_][\w-]*", job) for job in jobs))
        _require(len(jobs) == len(set(jobs)))
    return dict(records)


def _check_graph(root: Path, documents: dict[str, Any], records: dict[str, Any]) -> None:
    """Require the complete original category graph and one strict aggregate."""
    coordinator = documents[".github/workflows/ci.yml"]
    _require(set(coordinator) == {"name", "on", "permissions", "concurrency", "jobs"})
    _require(coordinator["name"] == "CI")
    _require(
        coordinator["on"]
        == {
            "push": {"branches": ["main"]},
            "pull_request": {"branches": ["main"]},
            "workflow_dispatch": None,
        }
    )
    _require(coordinator["permissions"] == {"contents": "read"})
    _require(
        coordinator["concurrency"]
        == {
            "group": "ci-${{ github.workflow }}-${{ github.ref }}",
            "cancel-in-progress": True,
        }
    )
    callers = coordinator["jobs"]
    _require(set(callers) == {*CI_WORKFLOWS, "required", "ci-gate"})
    _require(callers["required"] == REQUIRED_JOB)
    _require(callers["ci-gate"] == GATE_JOB)
    _require(records[".github/workflows/ci.yml"]["category"] == "coordination")
    ci_jobs(root)
    reusables = {
        relative
        for relative, document in documents.items()
        if "workflow_call" in document.get("on", {})
    }
    _require(len(reusables) <= MAX_REUSABLE_WORKFLOWS)
    _require(reusables == {*CI_WORKFLOWS.values(), BUILD_RELEASE_WORKFLOW})
    check_release_build((root / BUILD_RELEASE_WORKFLOW).read_text(encoding="utf-8"))
    for name, relative in CI_WORKFLOWS.items():
        document = documents[relative]
        _require(set(document) == {"name", "on", "permissions", "concurrency", "jobs"})
        _require(document["on"] == {"workflow_call": None})
        _require(document["permissions"] == {"contents": "read"})
        _require(
            document["concurrency"]
            == {
                "group": "ci-" + name + "-${{ github.workflow }}-${{ github.ref }}",
                "cancel-in-progress": True,
            }
        )
        _require(records[relative]["category"] == name)
        job = document["jobs"][name]
        _require(not set(job).intersection({"if", "continue-on-error", "defaults"}))
        prerequisites = {
            "test": ["shard-plan"],
            "vscode": ["vscode-native", "vscode-host"],
        }
        _require(
            job.get("needs") == prerequisites[name]
            if name in prerequisites
            else "needs" not in job
        )
        expected = {"contents": "read", "id-token": "write"} if name == "coverage" else None
        _require(job.get("permissions") == expected)
    quality_steps = documents[CI_WORKFLOWS["quality"]]["jobs"]["quality"]["steps"]
    _require(quality_steps.count(WORKFLOW_VALIDATION_STEP) == 1)
    _require(quality_steps.count(CONTEXT_SOURCE_VALIDATION_STEP) == 1)
    _require(quality_steps.count(DOCSTRING_BUDGET_STEP) == 1)
    _require(quality_steps.count(COMPLEXITY_BUDGET_STEP) == 1)
    _require(quality_steps.count(API_BREAKS_STEP) == 1)
    _require(all(quality_steps.count(step) == 1 for step in RECORD_STEPS))
    _require(quality_steps.count(SECURITY_INSIGHTS_STEP) == 1)
    _require(quality_steps.count(LINT_EXECUTABLES_STEP) == 1)
    installed = quality_steps.index(LINT_EXECUTABLES_STEP)
    _require(
        all(
            quality_steps.count(step) == 1 and quality_steps.index(step) > installed
            for step in LINTER_STEPS
        )
    )
    test_jobs = documents[CI_WORKFLOWS["test"]]["jobs"]
    check_editor_jobs(documents[CI_WORKFLOWS["vscode"]]["jobs"], root)
    check_native_jobs(test_jobs)
    execution = test_jobs["test"]
    # The shards' race-point tests require the pinned strace the job installs, the
    # editor host download tests require the runner's pwsh, and the full-size SARIF
    # test runs only where the job requires it.
    _require(
        execution["env"]
        == {
            "PYTHONPATH": "${{ github.workspace }}/src",
            "RIGOR_REQUIRE_FULL_SIZE_SARIF": "1",
            "RIGOR_REQUIRE_PWSH": "1",
            "RIGOR_REQUIRE_STRACE": "1",
        }
    )
    _require([step.get("name") for step in execution["steps"]].count("Install pinned strace") == 1)
    _require(
        execution["strategy"]
        == {
            "fail-fast": False,
            "matrix": {"python-version": PYTHON_VERSIONS, "shard": list(range(SHARD_MACHINES))},
        }
    )
    _require(execution["steps"][:1] == [HARDEN_RUNNER_STEP])
    _require(
        execution["steps"][-6:]
        == [
            LINT_EXECUTABLES_STEP,
            SECURITY_INSIGHTS_SCHEMA_STEP,
            SARIF_SCHEMA_STEP,
            PLAN_DOWNLOAD,
            SHARD_STEP,
            SHARD_UPLOAD,
        ]
    )
    # The run with the types checked differs in its interpreter, its limit and its last step.
    _require(
        test_jobs["test-types"]
        == {
            **execution,
            "timeout-minutes": 60,
            "strategy": {
                "fail-fast": False,
                "matrix": {
                    "python-version": [PRIMARY_PYTHON],
                    "shard": list(range(SHARD_MACHINES)),
                },
            },
            "steps": [*execution["steps"][:-2], TYPED_SHARD_STEP],
        }
    )
    _require(test_jobs["shard-plan"] == SHARD_PLAN_JOB)
    _require(test_jobs["shard-timings"] == SHARD_TIMINGS_JOB)
    union = test_jobs["test-coverage"]
    _require(
        set(union) == {"needs", "if", "env", "runs-on", "timeout-minutes", "strategy", "steps"}
    )
    _require(
        union["needs"] == ["native", "native-primary", "native-quality", "test"]
        and union["runs-on"] == "ubuntu-24.04"
        and union["if"] == "${{ always() }}"
    )
    _require(
        union["env"]
        == {
            "PYTHONPATH": "${{ github.workspace }}/src",
            "TEST_RESULT": "${{ needs.test.result }}",
            "NATIVE_RESULT": "${{ needs.native.result }}",
            "NATIVE_QUALITY_RESULT": "${{ needs['native-quality'].result }}",
            "PRIMARY_RESULT": "${{ needs['native-primary'].result }}",
        }
    )
    _require(union["timeout-minutes"] == 10)
    _require(
        union["strategy"] == {"fail-fast": False, "matrix": {"python-version": PYTHON_VERSIONS}}
    )
    _require(union["steps"][:1] == [HARDEN_RUNNER_STEP])
    steps = union["steps"][1:]
    _require(
        len(steps) == 11
        and steps[0] == UNION_PREREQUISITE_STEP
        and steps[4:8] == [UNION_DOWNLOAD, NATIVE_COVERAGE_DOWNLOAD, PLAN_DOWNLOAD, UNION_STEP]
        and steps[9] == NATIVE_WHOLE_FILE_STEP
    )
    _require(steps[1] == execution["steps"][1])
    _require(
        steps[2]
        == {
            "uses": "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
            "with": {
                "python-version": "${{ matrix.python-version }}",
                "cache": "pip",
                "cache-dependency-path": "requirements/bootstrap.txt\nrequirements/ci.txt\n",
            },
        }
    )
    _require(
        steps[3]
        == {
            "name": "Install hash-locked coverage environment",
            "run": "python -m pip install --require-hashes -r requirements/bootstrap.txt\npython -m pip install --require-hashes --no-build-isolation -r requirements/ci.txt\n",
        }
    )
    _require(
        steps[8]
        == {
            "name": "Enforce exact native dispatch coverage",
            "run": "python -m coverage report --include='*/native_dispatch.py' --fail-under=100",
        }
    )
    _require(
        steps[10]
        == {
            "uses": SHARD_UPLOAD["uses"],
            "if": f"matrix.python-version == '{PRIMARY_PYTHON}'",
            "with": {
                "name": "coverage-python-3.12",
                "path": "coverage.xml",
                "if-no-files-found": "error",
                "retention-days": 14,
            },
        }
    )
    for relative, document in documents.items():
        if relative == ".github/workflows/ci.yml":
            continue
        calls = {name: job for name, job in document["jobs"].items() if "uses" in job}
        _require(calls == CALLS.get(relative, {}))


def ci_workflow_errors(root: Path = ROOT) -> list[str]:
    """Audit every real workflow job and the complete distributed CI graph.

    Parameters
    ----------
    root : Path
        Repository containing the versioned inventory and actual workflow files.

    Returns
    -------
    list[str]
        Fixed, source-free findings. No workflow command or provider is executed.
    """
    try:
        records = _inventory(root)
        _require("* @anulum" in (root / ".github/CODEOWNERS").read_text().splitlines())
        paths = sorted((root / ".github/workflows").glob("*.y*ml"))
        _require({str(path.relative_to(root)) for path in paths} == set(records))
        documents: dict[str, Any] = {}
        # Import locally because the normal action-pin guard also invokes us.
        from tools.check_action_pins import workflow_errors

        for path in paths:
            relative = path.relative_to(root).as_posix()
            raw = path.read_bytes()
            coordinator = relative == ".github/workflows/ci.yml"
            _require(len(raw) <= (MAX_COORDINATOR_BYTES if coordinator else MAX_WORKFLOW_BYTES))
            _require(
                len(raw.splitlines())
                <= (MAX_COORDINATOR_LINES if coordinator else MAX_WORKFLOW_LINES)
            )
            document = read_workflow(path)
            jobs = document.get("jobs")
            _require(isinstance(jobs, dict) and bool(jobs))
            actual_jobs = cast(dict[str, Any], jobs)
            _require(all(isinstance(job, dict) for job in actual_jobs.values()))
            _require(list(actual_jobs) == records[relative]["jobs"])
            _require(not workflow_errors(path))
            check_caches_at_a_release(relative, raw.decode("utf-8"))
            documents[relative] = document
        _check_graph(root, documents, records)
    except (OSError, UnicodeError, ValueError, TypeError, KeyError):
        return ["CI workflow inventory or graph is invalid"]
    return []


def main() -> int:
    """Run the ordinary repository guard with fixed redacted output."""
    return redacted_guard_exit_code("CI workflow guard", ci_workflow_errors)


if __name__ == "__main__":
    raise SystemExit(main())
