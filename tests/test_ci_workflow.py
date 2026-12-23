# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — CI workflow contract tests
"""Verify hosted CI composition, hook ownership and coverage publication."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import coverage
import yaml
from hang_guard import HANG_GUARD_SECONDS

from tools.ci_workflows import ci_jobs, read_workflow


def test_coverage_jobs_share_source_imports_without_masking_wheel() -> None:
    """Measure checkout imports consistently while keeping wheel smoke isolated."""
    workflow = read_workflow(Path(".github/workflows/ci.yml"))
    workflow["jobs"] = ci_jobs()
    assert "PYTHONPATH" not in workflow.get("env", {})
    for name in ("quality", "test"):
        job = workflow["jobs"][name]
        assert job["env"]["PYTHONPATH"] == "${{ github.workspace }}/src"
        for step in job["steps"]:
            assert "PYTHONPATH" not in step.get("env", {})
    distribution = workflow["jobs"]["distribution"]
    assert "PYTHONPATH" not in distribution.get("env", {})
    for step in distribution["steps"]:
        assert "PYTHONPATH" not in step.get("env", {})
        assert "PYTHONPATH" not in step.get("run", "")
    steps = [step.get("name") for step in distribution["steps"]]
    assert steps.index("Smoke installed wheel outside checkout") < steps.index(
        "Verify installed offline evidence and replay"
    )


def test_coverage_combines_real_cli_copies_from_distinct_working_directories(
    tmp_path: Path,
) -> None:
    """Combine actual CLI execution from identical checkout and site-package bytes."""
    root = Path(__file__).resolve().parents[1]
    installed = tmp_path / "site-packages"
    shutil.copytree(
        root / "src/rigor_foundry",
        installed / "rigor_foundry",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    data_file = tmp_path / ".coverage"
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("COVERAGE_", "COV_CORE_"))
    }
    environment["COVERAGE_FILE"] = str(data_file)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    for source, cwd in ((root / "src", root), (installed, tmp_path)):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "coverage",
                "run",
                "--rcfile",
                str(root / "pyproject.toml"),
                "--parallel-mode",
                "-m",
                "rigor_foundry",
                "--version",
            ],
            cwd=cwd,
            env=environment | {"PYTHONPATH": str(source)},
            capture_output=True,
            text=True,
            check=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert result.stdout.strip()
    raw_versions: set[str] = set()
    for path in tmp_path.glob(".coverage.*"):
        raw = coverage.CoverageData(basename=str(path))
        raw.read()
        raw_versions.update(name for name in raw.measured_files() if name.endswith("/version.py"))
    assert raw_versions == {
        str(root / "src/rigor_foundry/version.py"),
        str(installed / "rigor_foundry/version.py"),
    }
    measured = coverage.Coverage(
        config_file=str(root / "pyproject.toml"), data_file=str(data_file)
    )
    measured.combine(strict=True, keep=True)
    data = measured.get_data()
    version_files = [name for name in data.measured_files() if name.endswith("/version.py")]
    assert version_files == [str(root / "src/rigor_foundry/version.py")]
    assert data.lines(version_files[0])
    assert not any("/site-packages/rigor_foundry/" in name for name in data.measured_files())


def test_codecov_upload_is_exact_oidc_and_fail_closed() -> None:
    """Require isolated OIDC upload of the existing Python 3.12 report."""
    callers = read_workflow(Path(".github/workflows/ci.yml"))
    assert callers["jobs"]["coverage"]["needs"] == "test"
    coverage_job = Path(".github/workflows/ci-coverage.yml").read_text(encoding="utf-8")
    assert "permissions:\n      contents: read\n      id-token: write" in coverage_job
    assert "persist-credentials: false" in coverage_job
    assert "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333" in coverage_job
    assert "codecov/codecov-action@303a32d7a59b442fa8d48b6a1cc6825c09c847a5" in coverage_job
    assert "use_oidc: true" in coverage_job
    assert "files: coverage.xml" in coverage_job
    assert "disable_search: true" in coverage_job
    assert "fail_ci_if_error: true" in coverage_job
    assert "CODECOV_TOKEN" not in coverage_job


def test_editor_hook_is_delegated_only_on_matching_ci_events(tmp_path: Path) -> None:
    """Run the hosted selector for each event and exact branch identity."""
    hooks = read_workflow(Path(".github/workflows/pre-commit.yml"))
    steps = hooks["jobs"]["hooks"]["steps"]
    selection = next(step for step in steps if step.get("id") == "editor")
    assert selection["shell"] == "python"
    output = tmp_path / "github-output"
    cases = (
        (("push", "refs/heads/main", ""), "true"),
        (("pull_request", "refs/pull/22/merge", "main"), "true"),
        (("pull_request", "refs/pull/22/merge", "Main"), "false"),
        (("pull_request", "refs/pull/22/merge", "release/1"), "false"),
        (("push", "refs/heads/Main", ""), "false"),
        (("push", "refs/tags/main", ""), "false"),
        (("workflow_dispatch", "refs/heads/main", ""), "false"),
        (("workflow_dispatch", "refs/heads/release/1", ""), "false"),
        (("pull_request", "refs/pull/22/merge", ""), "false"),
    )
    for context, expected in cases:
        event, revision, base = context
        output.write_text("", encoding="utf-8")
        subprocess.run(
            [sys.executable, "-c", selection["run"]],
            env=os.environ
            | {
                "GITHUB_EVENT_NAME": event,
                "GITHUB_REF": revision,
                "GITHUB_BASE_REF": base,
                "GITHUB_OUTPUT": str(output),
            },
            check=True,
            timeout=HANG_GUARD_SECONDS,
        )
        assert output.read_text(encoding="utf-8") == f"editor_in_ci={expected}\n", context


def test_editor_hook_delegation_keeps_the_required_editor_run() -> None:
    """Bind the one skipped hook to the required editor caller and fallback steps."""
    hooks = read_workflow(Path(".github/workflows/pre-commit.yml"))
    assert hooks["on"] == {
        "push": {"branches": ["main"]},
        "pull_request": None,
        "workflow_dispatch": None,
    }
    hook_job = hooks["jobs"]["hooks"]
    assert hook_job["outputs"] == {"editor_in_ci": "${{ steps.editor.outputs.editor_in_ci }}"}
    assert hooks["jobs"]["editor"] == {
        "name": "Editor integration",
        "needs": "hooks",
        "if": "${{ !cancelled() && needs.hooks.outputs.editor_in_ci != 'true' }}",
        "uses": "./.github/workflows/ci-vscode.yml",
    }
    run = hook_job["steps"][-1]
    assert "if" not in run
    assert run["env"] == {"SKIP": "vscode-native-check"}
    assert run["run"] == ".venv/bin/python -m pre_commit run --all-files --show-diff-on-failure"
    configuration = yaml.safe_load(Path(".pre-commit-config.yaml").read_text(encoding="utf-8"))
    local = next(
        hook
        for repository in configuration["repos"]
        for hook in repository["hooks"]
        if hook["id"] == "vscode-native-check"
    )
    assert local["entry"] == "make editor-check"
    assert local["always_run"] is True
    assert local["stages"] == ["pre-commit"]

    workflow = read_workflow(Path(".github/workflows/ci.yml"))
    assert workflow["on"]["push"] == workflow["on"]["pull_request"] == {"branches": ["main"]}
    jobs = workflow["jobs"]
    assert jobs["vscode"]["uses"] == "./.github/workflows/ci-vscode.yml"
    assert "if" not in jobs["vscode"]
    assert "vscode" in jobs["ci-gate"]["needs"]
    assert jobs["ci-gate"]["env"]["VSCODE_RESULT"] == "${{ needs.vscode.result }}"
    assert 'test "$VSCODE_RESULT" = success' in jobs["ci-gate"]["steps"][-1]["run"]


def test_memory_documentation_cohort_is_enforced_in_ci_and_commit_hook() -> None:
    """Keep moved memory test owners inside both non-exempt documentation checks."""
    workflow = read_workflow(Path(".github/workflows/ci.yml"))
    workflow["jobs"] = ci_jobs()
    hooks = yaml.safe_load(Path(".pre-commit-config.yaml").read_text(encoding="utf-8"))
    hosted = next(
        step["run"]
        for step in workflow["jobs"]["quality"]["steps"]
        if step.get("name") == "Memory preparation test documentation"
    )
    local = next(
        hook["entry"]
        for repository in hooks["repos"]
        for hook in repository["hooks"]
        if hook["id"] == "memory-test-documentation"
    )
    for command in (hosted, local):
        assert "--config 'lint.per-file-ignores={}'" in command
        for path in (
            "tests/test_project_memory_activation_plan.py",
            "tests/project_memory_store_support.py",
            "tests/test_project_memory_store.py",
            "tests/test_project_memory_reader.py",
            "tests/test_project_memory_history.py",
            "tests/test_project_memory_filesystem_safety.py",
            "tests/test_project_registry_cutover.py",
        ):
            assert path in command.split()


def test_native_dispatch_cohort_is_enforced_in_ci_and_commit_hook() -> None:
    """Keep the concrete native consumer inside strict local and hosted gates."""
    workflow = read_workflow(Path(".github/workflows/ci.yml"))
    workflow["jobs"] = ci_jobs()
    hooks = yaml.safe_load(Path(".pre-commit-config.yaml").read_text(encoding="utf-8"))
    hosted = next(
        step["run"]
        for step in workflow["jobs"]["quality"]["steps"]
        if step.get("name") == "Instruction dispatch documentation, typing and coverage"
    )
    local = next(
        hook["entry"]
        for repository in hooks["repos"]
        for hook in repository["hooks"]
        if hook["id"] == "instruction-dispatch-typing"
    )
    for command in (hosted, local):
        for path in (
            "src/rigor_foundry/adapter_workspace.py",
            "src/rigor_foundry/adapters.py",
            "src/rigor_foundry/native_dispatch.py",
            "tests/test_adapter_workspace.py",
            "tests/native_dispatch_support.py",
            "tests/test_native_dispatch.py",
            "tests/test_signed_native_dispatch.py",
            "tests/test_tool_authority_acceptance.py",
        ):
            assert path in command.split()
    exact_coverage = next(
        step["run"]
        for step in workflow["jobs"]["test-coverage"]["steps"]
        if step.get("name") == "Enforce exact native dispatch coverage"
    )
    assert "--include='*/native_dispatch.py'" in exact_coverage
    assert "--fail-under=100" in exact_coverage


def test_discovery_inventory_intake_is_enforced_in_ci_and_commit_hook() -> None:
    """Keep append-only intake inside strict docs, typing and 100% coverage gates."""
    workflow = read_workflow(Path(".github/workflows/ci.yml"))
    workflow["jobs"] = ci_jobs()
    hooks = yaml.safe_load(Path(".pre-commit-config.yaml").read_text(encoding="utf-8"))
    hosted_steps = workflow["jobs"]["quality"]["steps"]
    hosted_quality = next(
        step["run"]
        for step in hosted_steps
        if step.get("name") == "Discovery source documentation and typing"
    )
    hosted_coverage = next(
        step["run"]
        for step in hosted_steps
        if step.get("name") == "Discovery source closure coverage"
    )
    local_entries = {
        hook["id"]: hook["entry"] for repository in hooks["repos"] for hook in repository["hooks"]
    }
    path = "tests/test_discovery_inventory_intake.py"
    assert path in hosted_quality.split()
    assert path in hosted_coverage.split()
    assert path in local_entries["discovery-test-documentation"].split()
    assert path in local_entries["discovery-strict-typing"].split()
    assert "--cov=rigor_foundry.discovery_progress" in hosted_coverage
    assert "--cov-fail-under=100" in hosted_coverage
