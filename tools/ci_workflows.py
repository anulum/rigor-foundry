# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Distributed CI source reader
"""Read the actual same-revision CI categories for repository contract checks."""

from __future__ import annotations

import copy
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

import yaml

from rigor_foundry.workflow_yaml import parse_workflow_yaml
from tools._repository import ROOT
from tools.ci_native_workflows import NATIVE_METADATA_ENV, PRIMARY_PYTHON
from tools.ci_native_workflows import PYTHON_VERSIONS as PYTHON_VERSIONS
from tools.workflow_hardening import HARDEN_RUNNER_STEP

CI_WORKFLOWS = {
    "quality": ".github/workflows/ci-quality.yml",
    "test": ".github/workflows/ci-tests.yml",
    "coverage": ".github/workflows/ci-coverage.yml",
    "distribution": ".github/workflows/ci-distribution.yml",
    "vscode": ".github/workflows/ci-vscode.yml",
}
CI_CATEGORY_JOBS: dict[str, tuple[str, ...]] = {name: (name,) for name in CI_WORKFLOWS}
CI_CATEGORY_JOBS["test"] = (
    "native",
    "native-primary",
    "native-quality",
    "shard-plan",
    "test",
    "test-types",
    "test-coverage",
    "shard-timings",
)
CI_CATEGORY_JOBS["vscode"] = ("vscode-native", "vscode-host", "vscode")
CI_CALL_NAMES = {
    "quality": "Repository quality",
    "test": "Interpreter tests",
    "coverage": "Coverage publication",
    "distribution": "Distribution integrations",
    "vscode": "Editor integration",
}
SHARD_COUNT = 8
REQUIRED_CONTEXTS = [
    {"context": name, "category": name} for name in ("quality", "distribution", "coverage")
] + [
    # The protected branch asks for these names, so they hold no patch release.
    {"context": f"test ({version.rpartition('.')[0]})", "category": "test"}
    for version in PYTHON_VERSIONS
]
REQUIRED_JOB = {
    "name": "${{ matrix.context }}",
    "if": "${{ always() }}",
    "needs": list(CI_WORKFLOWS),
    "runs-on": "ubuntu-24.04",
    "timeout-minutes": 5,
    "strategy": {"fail-fast": False, "matrix": {"include": REQUIRED_CONTEXTS}},
    "env": {"CATEGORY_RESULT": "${{ needs[matrix.category].result }}"},
    "steps": [
        HARDEN_RUNNER_STEP,
        {
            "name": "Require complete category",
            "shell": "bash",
            "run": 'set -euo pipefail\ntest "$CATEGORY_RESULT" = success\n',
        },
    ],
}
SARIF_SCHEMA_STEP = {
    "name": "Fetch the pinned SARIF schema",
    "shell": "bash",
    "run": 'set -euo pipefail\nschema="$RUNNER_TEMP/sarif-schema-2.1.0.json"\ncurl --proto \'=https\' --tlsv1.2 --fail --location --connect-timeout 10 --max-time 60 --retry 5 --retry-all-errors --output "$schema" "$(python -m tools.sarif_schema_pin url)"\nprintf \'%s  %s\\n\' "$(python -m tools.sarif_schema_pin sha256)" "$schema" | sha256sum --check --strict\n',
}
# Tier 0 v2 row F28: the shards vet SECURITY-INSIGHTS.yml against the pinned schema.
SECURITY_INSIGHTS_SCHEMA_STEP = {
    "name": "Fetch the pinned Security Insights schema",
    "shell": "bash",
    "run": 'set -euo pipefail\nschema="$RUNNER_TEMP/security-insights-2.2.0.cue"\ncurl --proto \'=https\' --tlsv1.2 --fail --location --connect-timeout 10 --max-time 60 --retry 5 --retry-all-errors --output "$schema" "$(python -m tools.check_security_insights url)"\nprintf \'%s  %s\\n\' "$(python -m tools.check_security_insights sha256)" "$schema" | sha256sum --check --strict\n',
}
# Tier 0 v2 rows F22 and F23: the pinned linters, installed beside the interpreter. The
# quality job runs them over the repository; the shards test them over real defects.
LINT_EXECUTABLES_COMMAND = (
    "set -euo pipefail\n"
    "for name in actionlint shellcheck hadolint lychee taplo vale axe.min.js; do\n"
    "  curl --proto '=https' --tlsv1.2 --fail --location --connect-timeout 10 --max-time 120 "
    '--retry 5 --retry-all-errors --output "$RUNNER_TEMP/$name.download" '
    '"$(python -m tools.lint_executables url "$name")"\n'
    '  python -m tools.lint_executables install "$name" '
    '--download "$RUNNER_TEMP/$name.download"\n'
    "done\n"
)
LINT_EXECUTABLES_STEP = {
    "name": "Install the pinned linters",
    "shell": "bash",
    "run": LINT_EXECUTABLES_COMMAND,
}
SHELL_AND_CONTAINER_STEP = {
    "name": "Workflows, shell scripts and container definitions",
    "run": "python -m tools.check_shell_and_containers",
}
TEXT_FORMATS_STEP = {
    "name": "YAML, Markdown and TOML formats",
    "run": "python -m tools.check_text_formats",
}
LINKS_STEP = {
    "name": "Links of the Markdown pages (Lychee)",
    "run": "python -m tools.check_links",
}
PROSE_STEP = {
    "name": "Wording of the Markdown pages (Vale)",
    "run": "python -m tools.check_prose",
}
LINTER_STEPS = (SHELL_AND_CONTAINER_STEP, TEXT_FORMATS_STEP, PROSE_STEP, LINKS_STEP)
"""The steps that need the pinned linters installed."""
SHARD_STEP = {
    "name": "Run exhaustive CI-owned suite",
    "env": {
        "RIGOR_DOCUMENTATION_PYTHON": "${{ runner.temp }}/rigor-docs-venv/bin/python",
        "RIGOR_SARIF_SCHEMA_PATH": "${{ runner.temp }}/sarif-schema-2.1.0.json",
        "RIGOR_SECURITY_INSIGHTS_SCHEMA_PATH": "${{ runner.temp }}/security-insights-2.2.0.cue",
        **NATIVE_METADATA_ENV,
    },
    "run": "python -m tools.run_test_shard --index ${{ matrix.shard }} --count 8 "
    '--random-order-seed "$GITHUB_RUN_ID"',
}
TYPED_SHARD_STEP = {
    "name": "Run the same suite with the declared types checked",
    "env": SHARD_STEP["env"],
    "run": "python -m tools.run_typed_shard --index ${{ matrix.shard }} --count 8 "
    '--random-order-seed "$GITHUB_RUN_ID"',
}
SHARD_UPLOAD = {
    "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "with": {
        "name": "test-shard-${{ matrix.python-version }}-${{ github.run_attempt }}-${{ matrix.shard }}",
        "path": ".rigor-test-shard/",
        "include-hidden-files": True,
        "if-no-files-found": "error",
        "retention-days": 14,
    },
}
UNION_DOWNLOAD = {
    "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "with": {
        "pattern": "test-shard-${{ matrix.python-version }}-${{ github.run_attempt }}-*",
        "path": "test-shards",
    },
}
CHECKOUT_STEP = {
    "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
    "with": {"persist-credentials": False},
}
INSTALL_CI_STEP = {
    "name": "Install hash-locked shard timing environment",
    "run": "python -m pip install --require-hashes -r requirements/bootstrap.txt\n"
    "python -m pip install --require-hashes --no-build-isolation -r requirements/ci.txt\n",
}
# actions/cache v6.1.0; the record is saved on main only and read by every run.
CACHE_ACTION = "actions/cache/{}@55cc8345863c7cc4c66a329aec7e433d2d1c52a9"


def timings_key(lane: str) -> str:
    """Return the cache key a lane's record is saved under: per lane, run and attempt."""
    return f"rigor-test-timings-v2-{lane}-" + "${{ github.run_id }}-${{ github.run_attempt }}"


# The plan belongs to the run, not to an attempt, so a later attempt still finds it.
PLAN_ARTIFACT = "test-shard-plan-${{ github.run_id }}"
PLAN_DOWNLOAD = {
    "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "with": {"name": PLAN_ARTIFACT, "path": ".rigor-test-shard-plan"},
}


def _setup_python(version: str) -> dict[str, Any]:
    """Return the pinned interpreter setup with the shard timing environment's pip cache."""
    return {
        "uses": "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
        "with": {
            "python-version": version,
            "cache": "pip",
            "cache-dependency-path": "requirements/bootstrap.txt\nrequirements/ci.txt\n",
        },
    }


def _restore_step(lane: str) -> dict[str, Any]:
    """Return the step that restores a lane's newest timing record from main."""
    return {
        "name": f"Restore the {lane} timing record",
        "id": "timings-" + lane.replace(".", "-"),
        "uses": CACHE_ACTION.format("restore"),
        "with": {
            "path": f".rigor-test-timings/{lane}.json",
            "key": timings_key(lane),
            "restore-keys": f"rigor-test-timings-v2-{lane}-",
        },
    }


SHARD_PLAN_JOB = {
    "env": {"PYTHONPATH": "${{ github.workspace }}/src"},
    "runs-on": "ubuntu-24.04",
    "timeout-minutes": 5,
    "steps": [
        HARDEN_RUNNER_STEP,
        CHECKOUT_STEP,
        _setup_python(PRIMARY_PYTHON),
        INSTALL_CI_STEP,
        *(_restore_step(lane) for lane in PYTHON_VERSIONS),
        {
            "name": "Plan every lane's shards from the records",
            # The restored keys reach the command through the environment, never
            # through the script text.
            "env": {
                "TIMINGS_KEY_" + lane.replace(".", "_"): "${{ steps.timings-"
                + lane.replace(".", "-")
                + ".outputs.cache-matched-key }}"
                for lane in PYTHON_VERSIONS
            },
            "run": "python -m tools.plan_test_shards --count "
            + str(SHARD_COUNT)
            + "".join(
                f' --lane {lane} --cache-key "{lane}=$TIMINGS_KEY_{lane.replace(".", "_")}"'
                for lane in PYTHON_VERSIONS
            ),
        },
        {
            "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            "with": {
                "name": PLAN_ARTIFACT,
                "path": ".rigor-test-shard-plan/",
                "include-hidden-files": True,
                "if-no-files-found": "error",
                "retention-days": 14,
                "overwrite": True,
            },
        },
    ],
}
SHARD_RENAME_STEP = {
    "name": "Name each shard's retained evidence",
    "shell": "bash",
    "run": """set -euo pipefail
for index in 0 1 2 3 4 5 6 7; do
  mv "test-shards/test-shard-${{ matrix.python-version }}-${{ github.run_attempt }}-$index" "test-shards/shard-$index"
done
""",
}
SHARD_TIMINGS_JOB = {
    "needs": ["test-coverage"],
    "if": "github.event_name == 'push' && github.ref == 'refs/heads/main'",
    "env": {"PYTHONPATH": "${{ github.workspace }}/src"},
    "runs-on": "ubuntu-24.04",
    "timeout-minutes": 10,
    "strategy": {"fail-fast": False, "matrix": {"python-version": PYTHON_VERSIONS}},
    "steps": [
        HARDEN_RUNNER_STEP,
        CHECKOUT_STEP,
        _setup_python("${{ matrix.python-version }}"),
        INSTALL_CI_STEP,
        {
            "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
            "with": {
                "pattern": "test-shard-${{ matrix.python-version }}-${{ github.run_attempt }}-*",
                "path": "test-shards",
            },
        },
        SHARD_RENAME_STEP,
        {
            "name": "Record this lane's module durations",
            "run": "python -m tools.record_test_timings --directory test-shards "
            "--lane ${{ matrix.python-version }} --count "
            + str(SHARD_COUNT)
            + " --output .rigor-test-timings/${{ matrix.python-version }}.json",
        },
        {
            "name": "Save this lane's record for the next run",
            "uses": CACHE_ACTION.format("save"),
            "with": {
                "path": ".rigor-test-timings/${{ matrix.python-version }}.json",
                "key": timings_key("${{ matrix.python-version }}"),
            },
        },
    ],
}
UNION_STEP = {
    "name": "Combine complete interpreter coverage",
    "shell": "bash",
    "run": """set -euo pipefail
for index in 0 1 2 3 4 5 6 7; do
  mv "test-shards/test-shard-${{ matrix.python-version }}-${{ github.run_attempt }}-$index" "test-shards/shard-$index"
done
for platform in win32 darwin; do
  mv "native-data/native-python-ordinary-$platform-${{ matrix.python-version }}-${{ github.run_attempt }}" "native-data/$platform"
done
python -m tools.combine_test_shards --directory test-shards --count 8 --native-directory native-data --random-order-seed "$GITHUB_RUN_ID"
""",
}


@lru_cache(maxsize=128)
def _document(text: str) -> dict[str, Any]:
    """Read one workflow text. The guard and its tests ask for the same files many times."""
    literal = parse_workflow_yaml(text).mapping()
    document = cast(dict[object, Any], yaml.safe_load(text))
    # PyYAML's YAML 1.1 resolver treats the literal GitHub event key as True.
    if True in document:
        document["on"] = document.pop(True)
    if set(document) != set(literal):
        raise ValueError("ambiguous workflow keys")
    return cast(dict[str, Any], document)


def read_workflow(path: Path) -> dict[str, Any]:
    """Read one real YAML mapping with bounded, duplicate-aware validation.

    Parameters
    ----------
    path : Path
        Actual workflow source file.

    Returns
    -------
    dict[str, Any]
        Parsed workflow with literal event names retained. It belongs to the caller alone.

    Raises
    ------
    OSError
        The source file cannot be read.
    ValueError
        YAML is ambiguous, unsupported, malformed, or not a mapping.
    """
    if path.is_symlink():
        raise ValueError("linked workflow")
    return copy.deepcopy(_document(path.read_text(encoding="utf-8")))


def ci_jobs(root: Path = ROOT) -> dict[str, Any]:
    """Resolve every actual inner CI job and its effective dependencies.

    Parameters
    ----------
    root : Path
        Repository containing the coordinator and current reusable workflows.

    Returns
    -------
    dict[str, Any]
        Effective executable jobs, in category and actual job order. This is a job projection,
        not a substitute for checking the coordinator's aggregate gate.

    Raises
    ------
    OSError
        A required workflow source cannot be read.
    ValueError
        A category is absent, conditional, redirected, or structurally invalid.
    """
    callers = read_workflow(root / ".github/workflows/ci.yml").get("jobs")
    if not isinstance(callers, dict):
        raise ValueError("missing CI callers")
    result: dict[str, Any] = {}
    for name, relative in CI_WORKFLOWS.items():
        expected: dict[str, Any] = {"name": CI_CALL_NAMES[name], "uses": "./" + relative}
        if name == "coverage":
            expected.update(needs="test", permissions={"contents": "read", "id-token": "write"})
        if callers.get(name) != expected:
            raise ValueError("unexpected CI call surface")
        document = read_workflow(root / relative)
        jobs = document.get("jobs")
        if not isinstance(jobs, dict) or list(jobs) != list(CI_CATEGORY_JOBS[name]):
            raise ValueError("unexpected CI category jobs")
        for identifier in CI_CATEGORY_JOBS[name]:
            job = jobs[identifier]
            if not isinstance(job, dict) or "uses" in job:
                raise ValueError("CI category must execute its own job")
            result[identifier] = dict(job)
            if name == "coverage":
                result[identifier]["needs"] = list(CI_CATEGORY_JOBS["test"])
    return result
