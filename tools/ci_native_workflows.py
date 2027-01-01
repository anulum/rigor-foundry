# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Native CI producer and qualification contracts
"""Declare complete native producer slots, original whole-owner gates and artifact consumers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from tools.workflow_hardening import HARDEN_RUNNER_STEP

PRIMARY_PYTHON = "3.12.16"
PYTHON_VERSIONS = ["3.11.18", PRIMARY_PYTHON, "3.13.18", "3.14.11", "3.15.3"]
NATIVE_METADATA_ENV = {
    "RIGOR_NATIVE_PRIMARY_EVIDENCE_DIR": "${{ runner.temp }}/rigor-native-primary",
    "RIGOR_NATIVE_WINDOWS_EVIDENCE_DIR": "${{ runner.temp }}/rigor-native-windows",
}
NATIVE_METADATA_DOWNLOAD = {
    "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "with": {
        "name": f"native-python-ordinary-win32-{PRIMARY_PYTHON}-${{{{ github.run_attempt }}}}",
        "path": "${{ runner.temp }}/rigor-native-windows",
    },
}
NATIVE_COVERAGE_DOWNLOAD = {
    "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "with": {
        "pattern": "native-python-ordinary-*-${{ matrix.python-version }}-${{ github.run_attempt }}",
        "path": "native-data",
    },
}
NATIVE_RUNTIME_CACHE_PATHS = (
    "requirements/bootstrap.txt\nrequirements/test.txt\n"
    "requirements/runtime.txt\nrequirements/test-windows.txt\n"
)
# Scorecard counts an install from the checkout itself as not pinned, and one of a built
# wheel as pinned. The wheel stands beside the checkout, which stays unchanged.
PACKAGE_INSTALL = (
    "python -m pip wheel --no-build-isolation --no-deps --wheel-dir ../rigor-wheel .\n"
    "python -m pip install --no-deps ../rigor-wheel/*.whl\n"
)
NATIVE_LOCK_INSTALL = (
    "python -m pip install --require-hashes -r requirements/bootstrap.txt\n"
    "python -m pip install --require-hashes --no-build-isolation -r requirements/runtime.txt "
    "{locks}\n" + PACKAGE_INSTALL + "python -m pip check\n"
)
NATIVE_JOB: dict[str, Any] = {
    "env": {
        "PYTHONPATH": "${{ github.workspace }}",
        "PYTHONUTF8": "1",
    },
    "runs-on": "${{ matrix.runner }}",
    "timeout-minutes": 20,
    "strategy": {
        "fail-fast": False,
        "matrix": {
            "python-version": PYTHON_VERSIONS,
            "platform": ["win32", "darwin"],
            "include": [
                {
                    "platform": "win32",
                    "runner": "windows-latest",
                    "test-lock": "requirements/test-windows.txt",
                },
                {
                    "platform": "darwin",
                    "runner": "macos-15-intel",
                    "test-lock": "requirements/test.txt",
                },
            ],
        },
    },
    "steps": [
        HARDEN_RUNNER_STEP,
        {
            "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "with": {"persist-credentials": False},
        },
        {
            "uses": "./.github/actions/setup-native-python",
            "with": {
                "python-version": "${{ matrix.python-version }}",
                "cache": "pip",
                "cache-dependency-path": NATIVE_RUNTIME_CACHE_PATHS
                + "requirements/provenance.txt\n",
            },
        },
        {
            "name": "Install hash-locked native environment",
            "shell": "bash",
            "run": NATIVE_LOCK_INSTALL.format(
                locks="-r ${{ matrix.test-lock }} -r requirements/provenance.txt"
            ),
        },
        {
            "name": "Run complete source-bound native profile",
            "run": "python -m tools.run_native_tests --role ordinary",
        },
        {
            "name": "Verify installed dependency provenance",
            "if": "matrix.platform != 'darwin'",
            "run": "python -m pytest -p no:cacheprovider -q "
            "tests/test_provenance_scan.py tests/test_provenance_attestation.py",
        },
        {
            "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
            "if": "${{ always() }}",
            "with": {
                "name": "native-python-ordinary-${{ matrix.platform }}-${{ matrix.python-version }}-${{ github.run_attempt }}",
                "path": ".rigor-native-coverage/",
                "include-hidden-files": True,
                "if-no-files-found": "error",
                "retention-days": 14,
            },
        },
    ],
}
PRIMARY_METADATA_DOWNLOAD = {
    **NATIVE_METADATA_DOWNLOAD,
    "with": {
        "name": f"native-python-primary-win32-{PRIMARY_PYTHON}-${{{{ github.run_attempt }}}}",
        "path": "${{ runner.temp }}/rigor-native-primary",
    },
}
PRIMARY_JOB = {
    "env": NATIVE_JOB["env"],
    "runs-on": "windows-latest",
    "timeout-minutes": 20,
    "steps": [
        HARDEN_RUNNER_STEP,
        NATIVE_JOB["steps"][1],
        {
            **NATIVE_JOB["steps"][2],
            "with": {
                **NATIVE_JOB["steps"][2]["with"],
                "python-version": PRIMARY_PYTHON,
                "cache-dependency-path": NATIVE_RUNTIME_CACHE_PATHS,
            },
        },
        {
            **NATIVE_JOB["steps"][3],
            "run": NATIVE_LOCK_INSTALL.format(locks="-r requirements/test-windows.txt"),
        },
        {
            "name": "Run separate required primary acceptance",
            "run": "python -m tools.run_native_tests --role primary",
        },
        {
            "name": "Enforce complete primary test-owner coverage",
            "run": "python -m tools.check_full_file_coverage --data-file .rigor-native-primary/.coverage tests/test_windows_bootstrap_hostile.py tests/test_windows_hostile_controls.py",
        },
        {
            **NATIVE_JOB["steps"][-1],
            "with": {
                **NATIVE_JOB["steps"][-1]["with"],
                "name": f"native-python-primary-win32-{PRIMARY_PYTHON}-${{{{ github.run_attempt }}}}",
                "path": ".rigor-native-primary/",
            },
        },
    ],
}
NATIVE_QUALITY_STEP = {
    "name": "Qualify complete native tools and maintained tests",
    "shell": "bash",
    "env": NATIVE_METADATA_ENV,
    "run": """python -m pytest tests/test_run_native_tests.py tests/test_native_test_evidence.py tests/test_pytest_native_tests.py tests/test_native_coverage.py tests/test_native_test_profiles.py tests/test_ordinary_coverage.py tests/test_native_coverage_ownership.py tests/test_native_observation_identity.py --cov=tools.run_native_tests --cov=tools.native_test_evidence --cov=tools.pytest_native_tests --cov=tools.native_coverage --cov=test_run_native_tests --cov=test_native_test_evidence --cov=test_pytest_native_tests --cov=test_native_coverage --cov=tools.native_test_profiles --cov=tools.ordinary_coverage --cov=test_native_test_profiles --cov=test_ordinary_coverage --cov=test_native_coverage_ownership --cov=test_native_observation_identity --cov-branch --cov-report=term-missing --cov-fail-under=100
python -m tools.check_full_file_coverage --data-file .coverage tools/native_test_evidence.py tools/run_native_tests.py tools/pytest_native_tests.py tools/native_coverage.py tests/test_native_test_evidence.py tests/test_run_native_tests.py tests/test_pytest_native_tests.py tests/test_native_coverage.py tools/native_test_profiles.py tools/ordinary_coverage.py tests/test_native_test_profiles.py tests/test_ordinary_coverage.py tests/test_native_coverage_ownership.py tests/test_native_observation_identity.py
""",
}
NATIVE_QUALITY_JOB = {
    "if": "${{ always() }}",
    "needs": ["native", "native-primary"],
    "runs-on": "ubuntu-24.04",
    "timeout-minutes": 15,
    "env": {
        "PYTHONPATH": "${{ github.workspace }}/src",
        "NATIVE_RESULT": "${{ needs.native.result }}",
        "PRIMARY_RESULT": "${{ needs['native-primary'].result }}",
    },
    "steps": [
        HARDEN_RUNNER_STEP,
        {
            "name": "Require complete native producers",
            "shell": "bash",
            "run": 'set -euo pipefail\ntest "$NATIVE_RESULT" = success\ntest "$PRIMARY_RESULT" = success\n',
        },
        {
            "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "with": {"persist-credentials": False},
        },
        {
            "uses": "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
            "with": {
                "python-version": PRIMARY_PYTHON,
                "cache": "pip",
                "cache-dependency-path": "requirements/bootstrap.txt\nrequirements/test.txt\nrequirements/runtime.txt\n",
            },
        },
        {
            "name": "Install hash-locked native qualification environment",
            "run": "python -m pip install --require-hashes -r requirements/bootstrap.txt\n"
            "python -m pip install --require-hashes --no-build-isolation "
            "-r requirements/test.txt -r requirements/runtime.txt\n"
            + PACKAGE_INSTALL
            + "python -m pip check\n",
        },
        NATIVE_METADATA_DOWNLOAD,
        PRIMARY_METADATA_DOWNLOAD,
        NATIVE_QUALITY_STEP,
    ],
}
UNION_PREREQUISITE_STEP = {
    "name": "Require complete interpreter and native producers",
    "shell": "bash",
    "run": 'set -euo pipefail\ntest "$TEST_RESULT" = success\ntest "$NATIVE_RESULT" = success\ntest "$NATIVE_QUALITY_RESULT" = success\ntest "$PRIMARY_RESULT" = success\n',
}
NATIVE_WHOLE_FILE_STEP = {
    "name": "Enforce complete native backend and maintained-test coverage",
    "if": f"matrix.python-version == '{PRIMARY_PYTHON}'",
    "shell": "bash",
    "run": """set -euo pipefail
ordinary=()
for path in tests/test_windows_*.py; do
  case "$path" in
    tests/test_windows_bootstrap_hostile.py|tests/test_windows_hostile_controls.py) ;;
    *) ordinary+=("$path") ;;
  esac
done
python -m tools.check_full_file_coverage --data-file .coverage \
  src/rigor_foundry/windows_abi.py src/rigor_foundry/windows_bootstrap.py \
  src/rigor_foundry/windows_directory_inventory.py \
  src/rigor_foundry/windows_file_io.py src/rigor_foundry/windows_git.py \
  src/rigor_foundry/windows_handles.py src/rigor_foundry/windows_ignored_inventory.py \
  src/rigor_foundry/windows_permissions.py \
  src/rigor_foundry/windows_process.py src/rigor_foundry/bootstrap.py \
  src/rigor_foundry/git_provenance.py src/rigor_foundry/git_inventory.py \
  src/rigor_foundry/stable_reads.py \
  src/rigor_foundry/ignored_inventory.py \
  src/rigor_foundry/internal_storage.py src/rigor_foundry/safe_output.py \
  tests/test_darwin_git_trust.py \
  "${ordinary[@]}"
""",
}


def check_native_jobs(jobs: Mapping[str, Any]) -> None:
    """Require full native production and qualification before exhaustive Linux shards.

    Parameters
    ----------
    jobs : Mapping[str, Any]
        Actual parsed test-workflow jobs after the ordinary graph reader has
        validated category ownership and job mapping structure.

    Raises
    ------
    ValueError
        A native producer, its qualification or the actual metadata download is
        absent, selective, conditional or configured differently.
    """
    if (
        jobs["native"] != NATIVE_JOB
        or jobs["native-primary"] != PRIMARY_JOB
        or jobs["native-quality"] != NATIVE_QUALITY_JOB
    ):
        raise ValueError("incomplete native CI workflow contract")
    if any(
        jobs["test"]["steps"].count(step) != 1
        for step in (NATIVE_METADATA_DOWNLOAD, PRIMARY_METADATA_DOWNLOAD)
    ):
        raise ValueError("missing native metadata producer input")
