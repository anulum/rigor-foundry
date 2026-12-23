# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Complete workflow inventory qualification
"""Exercise the real inventory, graph, aggregate shell and copied guard CLIs."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hang_guard import HANG_GUARD_SECONDS
from test_ci_workflows import copy_workflow_repository, write_workflow

from tools._repository import ROOT
from tools.check_action_pins import action_pin_errors
from tools.check_ci_workflows import ci_workflow_errors
from tools.ci_workflows import CI_WORKFLOWS, read_workflow


def run_shell(command: str, environment: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    """Run the script of a workflow step in its own shell."""
    return subprocess.run(
        ["bash", "-c", command], env=environment, capture_output=True, timeout=HANG_GUARD_SECONDS
    )


def test_complete_actual_inventory_and_normal_action_guard() -> None:
    """Both public entrypoints enroll every actual job with unchanged sources."""
    assert ci_workflow_errors() == []
    assert action_pin_errors() == []
    inventory = json.loads((ROOT / ".github/ci-workflows.json").read_text())
    assert len(inventory["workflows"]) == 20
    for relative, record in inventory["workflows"].items():
        assert record["jobs"] == list(read_workflow(ROOT / relative)["jobs"])
        assert record["owner"] == "@anulum"


def test_an_unchanged_round_tripped_workflow_is_still_accepted(tmp_path: Path) -> None:
    """Every graph mutation case starts from a rewrite that the guard alone accepts.

    The mutation tests read a workflow, change one field and write it back. A rewrite that
    itself broke the workflow would make every such case pass whatever it changed, so each
    workflow is rewritten here unchanged, in the same key order, and must still qualify.

    Parameters
    ----------
    tmp_path : Path
        Independent copied workflow repository.
    """
    root = copy_workflow_repository(tmp_path)
    for path in sorted((root / ".github/workflows").glob("*.yml")):
        write_workflow(path, read_workflow(path))
        assert ci_workflow_errors(root) == [], path.name


def test_sbom_workflow_can_run_without_release_authority() -> None:
    """Keep pre-release inventory runnable on a pull request or manual dispatch."""
    workflow = read_workflow(ROOT / ".github/workflows/sbom.yml")
    assert set(workflow["on"]) == {"workflow_dispatch", "pull_request"}
    assert workflow["on"]["workflow_dispatch"] is None
    assert workflow["permissions"] == {"contents": "read"}
    assert set(workflow["jobs"]) == {"sbom"}
    job = workflow["jobs"]["sbom"]
    assert {"permissions", "environment", "if", "needs"}.isdisjoint(job)
    assert [step["uses"].split("@", 1)[0] for step in job["steps"] if "uses" in step] == [
        "step-security/harden-runner",
        "actions/checkout",
        "actions/setup-python",
        "actions/setup-node",
        "actions/upload-artifact",
    ]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", True),
        ("schema_version", 2),
        ("coordinator", "../outside"),
        ("aggregate", "quality"),
        ("workflows", []),
        ("workflows", {}),
        ("extra", 1),
    ],
)
def test_inventory_refuses_unknown_version_fields_and_empty_ownership(
    tmp_path: Path,
    field: str,
    value: Any,
) -> None:
    """A real altered policy cannot silently change the coordinator contract.

    Parameters
    ----------
    tmp_path : Path
        Independent actual repository copy.
    field : str
        Policy field to alter.
    value : Any
        Unsupported field value.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / ".github/ci-workflows.json"
    document = json.loads(path.read_text())
    document[field] = value
    path.write_text(json.dumps(document))
    assert ci_workflow_errors(root)


@pytest.mark.parametrize("text", ["[", "[]", '{"schema_version":1,"schema_version":1}'])
def test_inventory_refuses_invalid_or_duplicate_json(tmp_path: Path, text: str) -> None:
    """Malformed and duplicate fields refuse before any workflow is accepted.

    Parameters
    ----------
    tmp_path : Path
        Actual copied repository.
    text : str
        Invalid actual policy text.
    """
    root = copy_workflow_repository(tmp_path)
    (root / ".github/ci-workflows.json").write_text(text)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("owner", ""),
        ("owner", "@other"),
        ("category", []),
        ("category", "unowned"),
        ("jobs", []),
        ("jobs", None),
        ("jobs", [1]),
        ("jobs", ["bad/name"]),
        ("jobs", ["quality", "quality"]),
        ("jobs", ["absent"]),
        ("extra", True),
    ],
)
def test_inventory_refuses_unowned_duplicate_or_undeclared_jobs(
    tmp_path: Path,
    field: str,
    value: Any,
) -> None:
    """Every executable job must have one explicit eligible owner and category.

    Parameters
    ----------
    tmp_path : Path
        Actual copied repository.
    field : str
        Workflow ownership field to alter.
    value : Any
        Unsupported ownership value.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / ".github/ci-workflows.json"
    document = json.loads(path.read_text())
    document["workflows"][CI_WORKFLOWS["quality"]][field] = value
    path.write_text(json.dumps(document))
    assert ci_workflow_errors(root)


@pytest.mark.parametrize(
    "case",
    [
        "missing-policy",
        "linked-policy",
        "missing-owner",
        "wrong-owner",
        "invalid-record",
        "escape-path",
        "missing-workflow",
        "extra-workflow",
        "linked-workflow",
        "invalid-utf8",
        "unknown-yaml-syntax",
        "empty-jobs",
        "list-jobs",
        "null-job",
        "coordinator-bytes",
        "coordinator-lines",
        "reusable-bytes",
        "reusable-lines",
        "mutable-action",
        "extra-reusable",
        "nested-call",
    ],
)
def test_actual_inventory_refuses_missing_sources_and_budget_or_graph_drift(
    tmp_path: Path,
    case: str,
) -> None:
    """Use actual filesystem, source and graph changes without producer mocks.

    Parameters
    ----------
    tmp_path : Path
        Actual copied repository.
    case : str
        Real source mutation that violates the declared inventory.
    """
    root = copy_workflow_repository(tmp_path)
    policy = root / ".github/ci-workflows.json"
    owner = root / ".github/CODEOWNERS"
    quality = root / CI_WORKFLOWS["quality"]
    coordinator = root / ".github/workflows/ci.yml"
    document = json.loads(policy.read_text())
    if case == "missing-policy":
        policy.unlink()
    elif case == "linked-policy":
        target = root / "retained-policy"
        policy.rename(target)
        policy.symlink_to(target)
    elif case == "missing-owner":
        owner.unlink()
    elif case == "wrong-owner":
        owner.write_text("* @other\n")
    elif case == "invalid-record":
        document["workflows"][CI_WORKFLOWS["quality"]] = []
        policy.write_text(json.dumps(document))
    elif case == "escape-path":
        document["workflows"]["../outside.yml"] = document["workflows"].pop(
            CI_WORKFLOWS["quality"]
        )
        policy.write_text(json.dumps(document))
    elif case == "missing-workflow":
        quality.unlink()
    elif case == "extra-workflow":
        (root / ".github/workflows/unknown.yml").write_text("jobs: {}")
    elif case == "linked-workflow":
        target = root / "retained-workflow"
        quality.rename(target)
        quality.symlink_to(target)
    elif case == "invalid-utf8":
        quality.write_bytes(b"\xff")
    elif case == "unknown-yaml-syntax":
        quality.write_text("jobs:\n  quality: &x {steps: *x}")
    elif case in {"empty-jobs", "list-jobs", "null-job"}:
        workflow = read_workflow(quality)
        workflow["jobs"] = {"empty-jobs": {}, "list-jobs": [], "null-job": {"quality": None}}[case]
        write_workflow(quality, workflow)
    elif case in {"coordinator-bytes", "coordinator-lines", "reusable-bytes", "reusable-lines"}:
        path = coordinator if case.startswith("coordinator") else quality
        suffix = "#" + "a" * 102_401 if case.endswith("bytes") else "\n#" * 1_001
        path.write_text(path.read_text() + suffix)
    elif case == "mutable-action":
        quality.write_text(
            quality.read_text().replace(
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v4"
            )
        )
    elif case == "extra-reusable":
        workflow = read_workflow(root / ".github/workflows/stale.yml")
        workflow["on"] = {"workflow_call": None}
        write_workflow(root / ".github/workflows/stale.yml", workflow)
    else:
        workflow = read_workflow(root / ".github/workflows/stale.yml")
        job = next(iter(workflow["jobs"]))
        workflow["jobs"][job]["uses"] = "./.github/workflows/ci-quality.yml"
        write_workflow(root / ".github/workflows/stale.yml", workflow)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize("change", ["missing", "duplicate", "conditional", "coverage", "scope"])
def test_context_source_coverage_cannot_be_removed_or_weakened(
    tmp_path: Path, change: str
) -> None:
    """The actual quality workflow must retain the complete unconditional context gate.

    Parameters
    ----------
    tmp_path : Path
        Copied actual workflow repository.
    change : str
        Removal, duplication or weakening of the required owning-surface check.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS["quality"]
    document = read_workflow(path)
    steps = document["jobs"]["quality"]["steps"]
    step = next(
        step
        for step in steps
        if step.get("name") == "Context source ownership and lifetime coverage"
    )
    if change == "missing":
        steps.remove(step)
    elif change == "duplicate":
        steps.append(dict(step))
    elif change == "conditional":
        step["if"] = "${{ success() }}"
    elif change == "coverage":
        step["run"] = step["run"].replace("--cov-fail-under=100", "--cov-fail-under=99")
    else:
        step["run"] = step["run"].replace(" --cov=test_context_source_lease", "")
    write_workflow(path, document)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize("change", ["missing", "duplicate", "conditional", "allowed-failure"])
@pytest.mark.parametrize(
    ("workflow", "name"),
    [
        ("quality", "Docstring consistency budget (pydoclint)"),
        ("quality", "Security Insights schema (pinned CUE)"),
        ("test", "Fetch the pinned Security Insights schema"),
        (
            "quality",
            "Workflows, shell scripts and container definitions",
        ),
        ("quality", "YAML, Markdown and TOML formats"),
        ("quality", "Install the pinned Actionlint, ShellCheck, Hadolint and Taplo"),
        ("test", "Install the pinned Actionlint, ShellCheck, Hadolint and Taplo"),
    ],
)
def test_the_tier0_gate_steps_cannot_be_removed_or_weakened(
    tmp_path: Path, workflow: str, name: str, change: str
) -> None:
    """The steps for docstrings, shell, containers, formats and the schema stay, once each.

    Parameters
    ----------
    tmp_path : Path
        Copied actual workflow repository.
    workflow : str
        The workflow, and job of the same name, that holds the step.
    name : str
        The step's name.
    change : str
        Removal, duplication or weakening of the step.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS[workflow]
    document = read_workflow(path)
    steps = document["jobs"][workflow]["steps"]
    step = next(step for step in steps if step.get("name") == name)
    if change == "missing":
        steps.remove(step)
    elif change == "duplicate":
        steps.append(dict(step))
    elif change == "conditional":
        step["if"] = "${{ success() }}"
    else:
        step["continue-on-error"] = True
    write_workflow(path, document)
    assert ci_workflow_errors(root)


def test_the_linters_are_installed_before_they_run(tmp_path: Path) -> None:
    """The check of the pinned linters cannot stand before their installation.

    Parameters
    ----------
    tmp_path : Path
        Copied actual workflow repository.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS["quality"]
    document = read_workflow(path)
    steps = document["jobs"]["quality"]["steps"]
    install = next(
        step for step in steps if str(step.get("name")).startswith("Install the pinned")
    )
    steps.remove(install)
    steps.append(install)
    write_workflow(path, document)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize(
    ("workflow", "field", "value"),
    [
        ("ci.yml", "env", {"X": "override"}),
        ("ci.yml", "name", "other"),
        ("ci.yml", "on", {"push": {"paths": ["src/**"]}}),
        ("ci.yml", "permissions", {"contents": "write"}),
        ("ci.yml", "concurrency", {"group": "shared", "cancel-in-progress": True}),
        ("ci-quality.yml", "env", {"X": "override"}),
        ("ci-quality.yml", "on", {"workflow_call": {"secrets": {"TOKEN": {"required": True}}}}),
        ("ci-quality.yml", "permissions", {"contents": "write"}),
        (
            "ci-quality.yml",
            "concurrency",
            {"group": "ci-${{ github.workflow }}-${{ github.ref }}", "cancel-in-progress": True},
        ),
    ],
)
def test_real_workflow_call_surfaces_and_event_policy_are_closed(
    tmp_path: Path,
    workflow: str,
    field: str,
    value: Any,
) -> None:
    """Refuse implicit inputs, inherited secrets, filters and widened authority.

    Parameters
    ----------
    tmp_path : Path
        Actual copied repository.
    workflow : str
        Workflow source filename.
    field : str
        Top-level policy field.
    value : Any
        Actual replacement policy.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / ".github/workflows" / workflow
    document = read_workflow(path)
    document[field] = value
    write_workflow(path, document)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize(
    ("job", "field", "value"),
    [
        ("quality", "if", "false"),
        ("quality", "uses", "owner/repo/.github/workflows/ci.yml@main"),
        ("quality", "secrets", "inherit"),
        ("quality", "needs", "test"),
        ("coverage", "needs", "quality"),
        ("quality", "permissions", {"contents": "write"}),
        ("ci-gate", "if", "success()"),
        ("ci-gate", "needs", ["quality"]),
        ("ci-gate", "continue-on-error", True),
        ("ci-gate", "env", {}),
        ("ci-gate", "steps", [{"run": "true"}]),
    ],
)
def test_actual_caller_graph_and_aggregate_cannot_omit_a_category(
    tmp_path: Path,
    job: str,
    field: str,
    value: Any,
) -> None:
    """Alter actual callers and gate structure; no decoy commands satisfy them.

    Parameters
    ----------
    tmp_path : Path
        Actual copied repository.
    job : str
        Coordinator job identifier.
    field : str
        Job setting.
    value : Any
        Actual weakening or undeclared dependency.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / ".github/workflows/ci.yml"
    document = read_workflow(path)
    document["jobs"][job][field] = value
    write_workflow(path, document)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("needs", "test"),
        ("if", "false"),
        ("continue-on-error", True),
        ("defaults", {}),
        ("permissions", {"id-token": "write"}),
    ],
)
def test_reusable_job_cannot_introduce_cross_category_or_privilege_drift(
    tmp_path: Path,
    field: str,
    value: Any,
) -> None:
    """Keep category execution free of caller dependencies and privileges.

    Parameters
    ----------
    tmp_path : Path
        Actual copied repository.
    field : str
        Job setting.
    value : Any
        Actual undeclared override.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS["quality"]
    document = read_workflow(path)
    document["jobs"]["quality"][field] = value
    write_workflow(path, document)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("uses", "./.github/workflows/ci-quality.yml"),
        ("needs", "another-job"),
        ("if", "false"),
        ("permissions", {"id-token": "write"}),
        ("continue-on-error", True),
        ("secrets", "inherit"),
    ],
)
def test_standalone_editor_caller_refuses_route_or_privilege_drift(
    tmp_path: Path, field: str, value: Any
) -> None:
    """Reject mutations to the standalone workflow's admitted editor call.

    Parameters
    ----------
    tmp_path : Path
        Actual copied repository.
    field : str
        Edited workflow job setting.
    value : Any
        Undeclared job setting to reject.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / ".github/workflows/pre-commit.yml"
    document = read_workflow(path)
    document["jobs"]["editor"][field] = value
    write_workflow(path, document)
    assert ci_workflow_errors(root)


@pytest.mark.parametrize("category", [*CI_WORKFLOWS, "required"])
@pytest.mark.parametrize("state", ["failure", "cancelled", "skipped", "", "unknown"])
def test_actual_aggregate_shell_requires_every_category(
    category: str,
    state: str,
) -> None:
    """Execute the real aggregate command with success and each failing outcome.

    Parameters
    ----------
    category : str
        Actual upstream category.
    state : str
        Non-success upstream result.
    """
    gate = read_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]["ci-gate"]
    command = gate["steps"][-1]["run"]
    environment = {
        **os.environ,
        **{name.upper() + "_RESULT": "success" for name in (*CI_WORKFLOWS, "required")},
    }
    valid = run_shell(command, environment)
    assert valid.returncode == 0
    environment[category.upper() + "_RESULT"] = state
    invalid = run_shell(command, environment)
    assert invalid.returncode != 0
    assert not valid.stdout + valid.stderr + invalid.stdout + invalid.stderr


@pytest.mark.parametrize("module", ["tools.check_ci_workflows", "tools.check_action_pins"])
def test_actual_guard_cli_accepts_workflow_inventory(tmp_path: Path, module: str) -> None:
    """Execute actual copied guard modules, accept restoration, redact refusals.

    Parameters
    ----------
    tmp_path : Path
        Independent copied workflow and actual tool sources.
    module : str
        Actual normal guard entrypoint.
    """
    root = copy_workflow_repository(tmp_path)
    environment = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    path = root / CI_WORKFLOWS["quality"]
    original = path.read_bytes()
    for bad in (False, True, False):
        path.write_bytes(original + (b"\njobs: {}\n" if bad else b""))
        result = subprocess.run(
            [sys.executable, "-m", module],
            cwd=root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert result.returncode == int(bad)
        label = (
            "CI workflow guard" if module.endswith("check_ci_workflows") else "Action pin guard"
        )
        expected = label + (
            " failed; finding details are redacted from process output.\n" if bad else " passed\n"
        )
        assert result.stdout == expected
        assert result.stderr == ""
        assert str(root) not in result.stdout


@pytest.mark.parametrize(
    "case",
    [
        "missing",
        "duplicate",
        "conditional",
        "category",
        "coordinator-category",
        "extra-call",
        "extra-category-job",
    ],
)
def test_complete_workflow_contract_cannot_be_satisfied_by_partial_ownership(
    tmp_path: Path,
    case: str,
) -> None:
    """Reject realistic policy rewrites as well as simple undeclared-file drift.

    Parameters
    ----------
    tmp_path : Path
        Independent actual repository copy.
    case : str
        Real change to mandatory validation or category ownership.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS["quality"]
    document = read_workflow(path)
    steps = document["jobs"]["quality"]["steps"]
    index = next(
        i
        for i, step in enumerate(steps)
        if step.get("name") == "Validate distributed CI workflows"
    )
    if case == "missing":
        steps.pop(index)
    elif case == "duplicate":
        steps.append(dict(steps[index]))
    elif case == "conditional":
        steps[index]["if"] = "false"
    elif case == "extra-category-job":
        document["jobs"]["other"] = {"runs-on": "ubuntu-24.04", "steps": []}
    elif case == "extra-call":
        path = root / ".github/workflows/ci.yml"
        document = read_workflow(path)
        document["jobs"]["extra"] = {"uses": "./.github/workflows/ci-quality.yml"}
    else:
        policy = root / ".github/ci-workflows.json"
        inventory = json.loads(policy.read_text())
        relative = (
            ".github/workflows/ci.yml"
            if case == "coordinator-category"
            else CI_WORKFLOWS["quality"]
        )
        inventory["workflows"][relative]["category"] = "security"
        policy.write_text(json.dumps(inventory))
    write_workflow(path, document)
    if case in {"extra-call", "extra-category-job"}:
        policy = root / ".github/ci-workflows.json"
        inventory = json.loads(policy.read_text())
        inventory["workflows"][path.relative_to(root).as_posix()]["jobs"] = list(document["jobs"])
        policy.write_text(json.dumps(inventory))
    assert ci_workflow_errors(root)


def test_real_reusable_count_budget_precedes_provider_limit(tmp_path: Path) -> None:
    """A fully inventoried excess of actual reusable files must still refuse.

    Parameters
    ----------
    tmp_path : Path
        Actual independent repository copy.
    """
    root = copy_workflow_repository(tmp_path)
    policy = root / ".github/ci-workflows.json"
    inventory = json.loads(policy.read_text())
    template = (root / CI_WORKFLOWS["quality"]).read_text()
    for number in range(12):
        relative = f".github/workflows/additional-{number}.yml"
        (root / relative).write_text(template)
        inventory["workflows"][relative] = {
            "owner": "@anulum",
            "category": "quality",
            "jobs": ["quality"],
        }
    policy.write_text(json.dumps(inventory))
    assert ci_workflow_errors(root)


@pytest.mark.parametrize("state", ["failure", "cancelled", "skipped", "", "unknown", "absent"])
def test_stable_required_contexts_execute_the_actual_strict_shell(state: str) -> None:
    """Preserve all protected names and reject every incomplete category result.

    Parameters
    ----------
    state : str
        Actual non-success result or an absent environment variable.
    """
    jobs = read_workflow(ROOT / ".github/workflows/ci.yml")["jobs"]
    required = jobs["required"]
    assert required["if"] == "${{ always() }}"
    assert required["needs"] == list(CI_WORKFLOWS)
    assert required["strategy"]["fail-fast"] is False
    entries = required["strategy"]["matrix"]["include"]
    assert entries == [
        {"context": "quality", "category": "quality"},
        {"context": "distribution", "category": "distribution"},
        {"context": "coverage", "category": "coverage"},
        {"context": "test (3.11.15)", "category": "test"},
        {"context": "test (3.12.13)", "category": "test"},
        {"context": "test (3.13.14)", "category": "test"},
    ]
    assert required["name"] == "${{ matrix.context }}"
    assert required["env"] == {"CATEGORY_RESULT": "${{ needs[matrix.category].result }}"}
    command = required["steps"][-1]["run"]
    environment = {**os.environ, "CATEGORY_RESULT": "success"}
    assert run_shell(command, environment).returncode == 0
    if state == "absent":
        environment.pop("CATEGORY_RESULT")
    else:
        environment["CATEGORY_RESULT"] = state
    assert run_shell(command, environment).returncode != 0


@pytest.mark.parametrize(
    "case",
    [
        "shard-count",
        "execution-env",
        "interpreter",
        "fail-fast",
        "conditional-run",
        "hidden-data",
        "attempt-upload",
        "schema-removed",
        "schema-after-shard",
        "schema-unchecked",
        "plan-removed",
        "plan-needs",
        "plan-job",
        "plan-artifact",
        "timings-on-every-event",
        "timings-job",
        "union-plan",
        "union-needs",
        "union-if",
        "union-env",
        "union-timeout",
        "union-matrix",
        "union-download",
        "union-command",
        "union-install",
        "union-python",
        "union-checkout",
        "native-threshold",
        "xml-export",
        "required-context",
        "required-if",
    ],
)
def test_actual_complete_shard_and_union_graph_refuses_partial_execution(
    tmp_path: Path, case: str
) -> None:
    """No altered graph, hidden input, attempt mix or lowered gate can qualify.

    Parameters
    ----------
    tmp_path : Path
        Independent actual copied workflow repository.
    case : str
        Real executable graph mutation.
    """
    root = copy_workflow_repository(tmp_path)
    path = root / CI_WORKFLOWS["test"]
    document = read_workflow(path)
    execution = document["jobs"]["test"]
    union = document["jobs"]["test-coverage"]
    if case == "shard-count":
        execution["strategy"]["matrix"]["shard"].pop()
    elif case == "execution-env":
        execution["env"]["RIGOR_TEST_SHARD_STRATEGY"] = "module-lpt-v1"
    elif case == "interpreter":
        execution["strategy"]["matrix"]["python-version"].pop()
    elif case == "fail-fast":
        execution["strategy"]["fail-fast"] = True
    elif case == "conditional-run":
        execution["steps"][-2]["if"] = "false"
    elif case == "hidden-data":
        execution["steps"][-1]["with"]["include-hidden-files"] = False
    elif case == "attempt-upload":
        execution["steps"][-1]["with"]["name"] = "shared-attempt-input"
    elif case.startswith("schema-"):
        schema = execution["steps"][-4]
        assert schema["name"] == "Fetch the pinned SARIF schema"
        assert "sha256sum --check --strict" in schema["run"]
        if case == "schema-removed":
            del execution["steps"][-4]
        elif case == "schema-after-shard":
            execution["steps"][-4:-1] = [execution["steps"][-3], execution["steps"][-2], schema]
        else:
            schema["run"] = schema["run"].replace("sha256sum --check --strict", "true")
    elif case == "plan-removed":
        assert execution["steps"][-3]["with"]["name"] == "test-shard-plan-${{ github.run_id }}"
        del execution["steps"][-3]
    elif case == "plan-needs":
        execution["needs"].remove("shard-plan")
    elif case == "plan-job":
        document["jobs"]["shard-plan"]["steps"][-2]["run"] += " --count 7"
    elif case == "plan-artifact":
        upload = document["jobs"]["shard-plan"]["steps"][-1]["with"]
        upload["name"] = "test-shard-plan-${{ github.run_id }}-${{ github.run_attempt }}"
    elif case == "timings-on-every-event":
        del document["jobs"]["shard-timings"]["if"]
    elif case == "timings-job":
        document["jobs"]["shard-timings"]["steps"][-1]["with"]["key"] = "rigor-test-timings"
    elif case == "union-plan":
        union["steps"] = [
            step
            for step in union["steps"]
            if step.get("with", {}).get("name") != ("test-shard-plan-${{ github.run_id }}")
        ]
    elif case in {"union-needs", "union-if", "union-env", "union-timeout", "union-matrix"}:
        field, value = {
            "union-needs": ("needs", []),
            "union-if": ("if", "false"),
            "union-env": ("env", {}),
            "union-timeout": ("timeout-minutes", 1),
            "union-matrix": ("strategy", {}),
        }[case]
        union[field] = value
    elif case.startswith("required-"):
        path = root / ".github/workflows/ci.yml"
        document = read_workflow(path)
        required = document["jobs"]["required"]
        if case == "required-context":
            required["strategy"]["matrix"]["include"].pop()
        else:
            required["if"] = "success()"
    else:
        label = {
            "union-checkout": "actions/checkout",
            "union-python": "actions/setup-python",
            "union-install": "Install hash-locked coverage environment",
            "union-download": "test-shards",
            "union-command": "Combine complete interpreter coverage",
            "native-threshold": "Enforce exact native dispatch coverage",
            "xml-export": "coverage.xml",
        }[case]
        indices = [
            index
            for index, step in enumerate(union["steps"])
            if (
                step.get("name")
                or step.get("with", {}).get("path")
                or step.get("uses", "").partition("@")[0]
            )
            == label
        ]
        assert len(indices) == 1
        union["steps"][indices[0]] = {"run": "true"}
    write_workflow(path, document)
    assert ci_workflow_errors(root)
