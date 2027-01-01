# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — GitHub Action pin guard tests
"""Verify mutable actions and checkout credentials fail closed."""

import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools.check_action_pins import (
    action_metadata_errors,
    action_pin_errors,
    interpreter_release_errors,
    workflow_errors,
)


def test_action_guard_rejects_mutable_python_toolchain_selectors(tmp_path: Path) -> None:
    """Setup-python literals and matrices must bind exact patch releases."""
    workflow = tmp_path / "ci.yml"
    workflow.write_text(
        "permissions:\n"
        "  contents: read\n"
        "concurrency:\n"
        "  group: test\n"
        "jobs:\n"
        "  test:\n"
        "    strategy:\n"
        "      matrix:\n"
        "        python-version: ['3.11.18', '3.12']\n"
        "    steps:\n"
        "- uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n"
        "  with:\n"
        "    python-version: '3.12'\n",
        encoding="utf-8",
    )

    assert workflow_errors(workflow) == [
        "line 11: setup-python version must include a patch release",
        "line 9: Python matrix versions must include patch releases",
    ]


@pytest.mark.parametrize(
    ("version", "exact"),
    [
        ("3.16.0-alpha.3", True),
        ("3.16.0-rc.1", True),
        ("3.16.0-alpha", False),
        ("3.16.0-dev.1", False),
        ("3.16-dev", False),
    ],
)
def test_a_prerelease_is_exact_with_its_number(tmp_path: Path, version: str, exact: bool) -> None:
    """A prerelease without a number is another build tomorrow.

    Parameters
    ----------
    tmp_path : Path
        Holds the workflow.
    version : str
        The Python version that setup-python gets.
    exact : bool
        Whether it names one release.
    """
    workflow = tmp_path / "next.yml"
    workflow.write_text(
        "permissions:\n  contents: read\nconcurrency:\n  group: test\njobs:\n  test:\n"
        "    steps:\n      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n"
        f"        with:\n          python-version: {version}\n",
        encoding="utf-8",
    )
    message = "line 8: setup-python version must include a patch release"
    assert workflow_errors(workflow) == ([] if exact else [message])


def test_action_guard_accepts_exact_python_matrix_selector(tmp_path: Path) -> None:
    """An expression is immutable when its matrix contains exact releases."""
    workflow = tmp_path / "ci.yml"
    workflow.write_text(
        "permissions:\n"
        "  contents: read\n"
        "concurrency:\n"
        "  group: test\n"
        "jobs:\n"
        "  test:\n"
        "    strategy:\n"
        "      matrix:\n"
        "        python-version: ['3.11.18', '3.12.16', '3.13.18']\n"
        "    steps:\n"
        "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0\n"
        "        with:\n"
        "          python-version: ${{ matrix.python-version }}\n",
        encoding="utf-8",
    )

    assert workflow_errors(workflow) == []


def test_action_guard_rejects_mutable_checkout_and_credential_persistence(tmp_path: Path) -> None:
    """A tag pin and default checkout credentials fail the workflow contract."""
    workflow = tmp_path / "ci.yml"
    workflow.write_text(
        "permissions:\n"
        "  contents: read\n"
        "concurrency:\n"
        "  group: test\n"
        "jobs:\n"
        "  check:\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )
    errors = workflow_errors(workflow)
    assert "action is not pinned to a full commit: actions/checkout" in errors
    assert "line 8: checkout must disable persisted credentials" in errors


def test_action_guard_rejects_mutable_ubuntu_runner(tmp_path: Path) -> None:
    """Hosted Linux runners must bind an explicit Ubuntu release."""
    workflow = tmp_path / "ci.yml"
    workflow.write_text(
        "permissions:\n"
        "  contents: read\n"
        "concurrency:\n"
        "  group: test\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps: []\n",
        encoding="utf-8",
    )
    assert workflow_errors(workflow) == ["Ubuntu runners must use an exact release label"]


def test_action_guard_rejects_top_level_write_authority(tmp_path: Path) -> None:
    """Write scopes belong only to the job that consumes them."""
    workflow = tmp_path / "release.yml"
    workflow.write_text(
        "permissions:\n"
        "  contents: write\n"
        "concurrency:\n"
        "  group: release\n"
        "jobs:\n"
        "  release:\n"
        "    permissions:\n"
        "      contents: write\n"
        "    runs-on: ubuntu-24.04\n"
        "    steps: []\n",
        encoding="utf-8",
    )
    assert workflow_errors(workflow) == ["write permissions must be scoped to an explicit job"]


def test_repository_workflows_use_immutable_actions() -> None:
    """Every production workflow and composite action passes the public guard."""
    assert action_pin_errors() == []


def test_action_guard_rejects_mutable_uses_and_direct_input_interpolation(
    tmp_path: Path,
) -> None:
    """Composite actions pin nested actions and pass inputs through environment values."""
    action = tmp_path / "action.yml"
    action.write_text(
        "runs:\n"
        "  using: composite\n"
        "  steps:\n"
        "    - uses: actions/setup-python@v6\n"
        "    - shell: bash\n"
        "      run: echo '${{ inputs.policy-path }}'\n",
        encoding="utf-8",
    )

    assert action_metadata_errors(action) == [
        "action is not pinned to a full commit: actions/setup-python",
        "line 4: setup-python requires an exact version",
        "line 6: action inputs must enter shell commands through env",
    ]


def test_workflow_guard_rejects_missing_controls_target_context_and_unversioned_action(
    tmp_path: Path,
) -> None:
    """Workflow-level authority and absent revisions fail independently."""
    absent_controls = tmp_path / "absent.yml"
    absent_controls.write_text("jobs: {}\n", encoding="utf-8")
    assert workflow_errors(absent_controls) == [
        "explicit permissions block is required",
        "concurrency control is required",
    ]

    unsafe = tmp_path / "unsafe.yml"
    unsafe.write_text(
        "pull_request_target:\n"
        "permissions: write-all\n"
        "jobs:\n"
        "  check:\n"
        "    steps:\n"
        "      - uses: owner/unversioned-action\n",
        encoding="utf-8",
    )
    assert workflow_errors(unsafe) == [
        "pull_request_target is forbidden",
        "concurrency control is required",
        "write-all permissions are forbidden",
        "action has no immutable revision: owner/unversioned-action",
    ]


def test_action_guard_rejects_non_composite_runtime_but_accepts_env_and_output_inputs(
    tmp_path: Path,
) -> None:
    """Only composite actions may expose inputs through env or output values."""
    action = tmp_path / "action.yaml"
    action.write_text(
        "runs:\n"
        "  using: node20\n"
        "env:\n"
        "  RF_POLICY_PATH: ${{ inputs.policy-path }}\n"
        "outputs:\n"
        "  report:\n"
        "    value: ${{ inputs.report-path }}\n",
        encoding="utf-8",
    )
    assert action_metadata_errors(action) == ["action must use the composite or Docker runtime"]


def test_action_guard_requires_digest_bound_docker_image(tmp_path: Path) -> None:
    """A local Docker action cannot execute a mutable registry tag."""
    action = tmp_path / "action.yml"
    action.write_text(
        "runs:\n  using: docker\n  image: docker://ghcr.io/example/tool:v1\n",
        encoding="utf-8",
    )
    assert action_metadata_errors(action) == [
        "Docker action image must use one immutable OCI digest"
    ]

    action.write_text(
        "runs:\n  using: docker\n  image: docker://ghcr.io/example/tool@sha256:" + "a" * 64 + "\n",
        encoding="utf-8",
    )
    assert action_metadata_errors(action) == []


def test_each_python_version_has_one_patch_release(tmp_path: Path) -> None:
    """An interpreter that one file leaves behind is named with the files that differ."""
    workflow = tmp_path / "ci.yml"
    workflow.write_text(
        "      - uses: owner/tool@" + "a" * 40 + " # v3.12.3\n"
        "          python-version: '3.12.16'\n"
        "          name: native-win32-3.13.18-attempt\n",
        encoding="utf-8",
    )
    action = tmp_path / "action.yml"
    action.write_text('        python-version: "3.12.11"\n', encoding="utf-8")
    page = tmp_path / "page.md"
    page.write_text(
        "Use Python\n`3.13.17`. Measured on CPython 3.12.3 with protobuf 3.12.4.\n"
        "It needs Python 3.11 or Python 3.12.16.\n",
        encoding="utf-8",
    )

    assert interpreter_release_errors([workflow], [page]) == [
        "Python 3.13 stands in several patch releases: 3.13.17 in page.md, 3.13.18 in ci.yml"
    ]
    assert interpreter_release_errors([workflow, action], []) == [
        "Python 3.12 stands in several patch releases: 3.12.11 in action.yml, 3.12.16 in ci.yml"
    ]


def test_repository_guard_reports_absent_workflows_and_prefixes_nested_failures(
    tmp_path: Path,
) -> None:
    """Repository aggregation covers YAML variants and attributes every failure."""
    assert action_pin_errors(tmp_path) == [".github/workflows: no YAML workflows found"]

    workflows = tmp_path / ".github/workflows"
    actions = tmp_path / ".github/actions/example"
    workflows.mkdir(parents=True)
    actions.mkdir(parents=True)
    (workflows / "ci.yaml").write_text(
        "permissions:\n"
        "  contents: read\n"
        "concurrency:\n"
        "  group: test\n"
        "jobs:\n"
        "  check:\n"
        "    steps:\n"
        "      - uses: owner/unversioned\n"
        "      - name: fetch\n"
        "        run: curl https://example.org/a\n"
        "      - run: uv python install 3.12.16\n",
        encoding="utf-8",
    )
    (actions / "action.yaml").write_text(
        "runs:\n  using: node20\n",
        encoding="utf-8",
    )
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/guide.md").write_text("Use Python 3.12.13.\n", encoding="utf-8")

    assert action_pin_errors(tmp_path) == [
        ".github/workflows/ci.yaml: action has no immutable revision: owner/unversioned",
        ".github/actions/example/action.yaml: action must use the composite or Docker runtime",
        "Python 3.12 stands in several patch releases: 3.12.13 in guide.md, 3.12.16 in ci.yaml",
        ".github/workflows/ci.yaml: job check must start by hardening the runner",
        "tools/workflow_rights.toml: the record cannot be read",
        ".github/workflows/ci.yaml: step fetch must call curl with --retry 5 --retry-all-errors, "
        "--connect-timeout and --max-time",
        "CI workflow inventory or graph is invalid",
    ]


def test_module_entrypoint_reports_success_without_disclosing_findings() -> None:
    """The module entrypoint, run as a fresh process, prints only the fixed success line."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_action_pins"],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.splitlines()[-1] == "Action pin guard passed"
