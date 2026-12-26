# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Dependency-waiver guard tests
"""Verify that only expiring npm development waivers are accepted and every other exception fails."""

import json
import subprocess
from datetime import date
from pathlib import Path
from shutil import copy2

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_dependency_audits import (
    EXPORTED_LOCK,
    NODE_LOCK,
    PYTHON_LOCKS,
    SEMGREP_LOCK,
)
from tools.check_dependency_waivers import MAX_WAIVER_DAYS, dependency_waiver_errors, main
from tools.ci_workflows import CI_WORKFLOWS


def _waiver_root(tmp_path: Path) -> Path:
    for relative in (
        ".github/dependency-waivers.json",
        ".github/workflows/security.yml",
        ".github/workflows/ci.yml",
        *CI_WORKFLOWS.values(),
        *PYTHON_LOCKS,
        EXPORTED_LOCK,
        SEMGREP_LOCK,
        NODE_LOCK,
    ):
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        copy2(ROOT / relative, target)
    subprocess.run(
        ["git", "init", "--quiet", str(tmp_path)], check=True, timeout=HANG_GUARD_SECONDS
    )
    return tmp_path


def _npm_waiver(**changes: object) -> dict[str, object]:
    waiver: dict[str, object] = {
        "advisory": "GHSA-g3hv-75wg-m249",
        "ecosystem": "npm",
        "expires": "2026-12-11",
        "granted": "2026-12-04",
        "lock": NODE_LOCK,
        "node": "node_modules/minimatch",
        "package": "minimatch",
        "reason": "The newest documentation tool release needs this copy.",
        "required_by": "node_modules/typedoc",
        "version": "10.2.6",
    }
    waiver.update(changes)
    return waiver


def _errors_for(tmp_path: Path, waivers: list[object], today: date) -> list[str]:
    root = _waiver_root(tmp_path)
    document = {"schema_version": "1.1", "waivers": waivers}
    (root / ".github/dependency-waivers.json").write_text(json.dumps(document), encoding="utf-8")
    return dependency_waiver_errors(root, today)


def test_repository_waivers_are_valid_until_they_expire() -> None:
    """The canonical register passes today and fails the day its waivers expire."""
    assert dependency_waiver_errors() == []
    assert main() == 0
    register = json.loads((ROOT / ".github/dependency-waivers.json").read_text(encoding="utf-8"))
    for waiver in register["waivers"]:
        expired = date.fromisoformat(waiver["expires"])
        assert any(
            f"for {waiver['advisory']} expired on {expired.isoformat()}" in error
            for error in dependency_waiver_errors(ROOT, expired)
        )


def test_an_npm_development_waiver_applies_until_its_expiry_day(tmp_path: Path) -> None:
    """A complete waiver of one to seven days is accepted before its expiry day only."""
    seven = _npm_waiver(expires="2026-12-11")
    one = _npm_waiver(advisory="GHSA-c859-jr93-m5j4", expires="2026-12-05")
    assert _errors_for(tmp_path, [seven, one], date(2026, 12, 4)) == []
    assert _errors_for(tmp_path / "later", [seven], date(2026, 12, 10)) == []
    assert _errors_for(tmp_path / "expired", [seven], date(2026, 12, 11)) == [
        "dependency waiver 0 for GHSA-g3hv-75wg-m249 expired on 2026-12-11"
    ]


@pytest.mark.parametrize(
    ("waiver", "expected"),
    (
        (None, "must contain exactly"),
        ({"advisory_id": "PYSEC-2026-2132"}, "must contain exactly"),
        (_npm_waiver(ecosystem="pypi"), f"may only cover development packages of {NODE_LOCK}"),
        (_npm_waiver(lock="requirements/ci.txt"), "may only cover development packages of"),
        (_npm_waiver(advisory="PYSEC-2026-2132"), "must name a GitHub advisory identifier"),
        (_npm_waiver(advisory=7), "must name a GitHub advisory identifier"),
        (_npm_waiver(reason="  "), "must name its package, version and reason"),
        (_npm_waiver(version=""), "must name its package, version and reason"),
        (_npm_waiver(node="node_modules/glob"), "must name a lock path of its package"),
        (
            _npm_waiver(node="node_modules/typedoc/node_modules/minimatch"),
            None,
        ),
        (_npm_waiver(required_by="typedoc"), "must name the lock path of the requiring tool"),
        (_npm_waiver(granted="2026-12-04", expires="2026-12-04"), "must last 1 to 7 days"),
        (_npm_waiver(granted="2026-12-03", expires="2026-12-11"), "must last 1 to 7 days"),
        (_npm_waiver(granted="20261204"), "must last 1 to 7 days"),
        (_npm_waiver(expires="2026-13-01"), "must last 1 to 7 days"),
    ),
)
def test_waiver_outside_the_npm_development_scope_fails_closed(
    tmp_path: Path, waiver: object, expected: str | None
) -> None:
    """Python waivers, other locks, malformed identities and long or empty spans are refused."""
    errors = _errors_for(tmp_path, [waiver], date(2026, 12, 5))
    if expected is None:
        assert errors == []
    else:
        assert any(expected in error for error in errors), errors
    assert MAX_WAIVER_DAYS == 7


def test_a_repeated_waiver_fails_closed(tmp_path: Path) -> None:
    """One advisory on one package copy is waived at most once."""
    errors = _errors_for(tmp_path, [_npm_waiver(), _npm_waiver()], date(2026, 12, 5))
    assert errors == ["dependency waiver 1 repeats another waiver"]


@pytest.mark.parametrize("flag", ["--ignore-vuln PYSEC-2026-2132", "--ignore-vuln=ID"])
def test_workflow_cannot_ignore_findings(tmp_path: Path, flag: str) -> None:
    """Both supported pip-audit exclusion syntaxes are rejected."""
    root = _waiver_root(tmp_path)
    workflow = root / ".github/workflows/security.yml"
    workflow.write_text(workflow.read_text(encoding="utf-8") + f"\n# {flag}\n")
    assert "security workflow must not ignore vulnerability findings" in (
        dependency_waiver_errors(root)
    )


@pytest.mark.parametrize(
    ("content", "expected"),
    (
        ("{", "cannot read dependency waivers:"),
        ("[]", "dependency-waiver document must be a JSON object"),
        ('{"schema_version":"1.0","waivers":[]}', "schema_version must be '1.1'"),
        ('{"schema_version":"1.1","waivers":{}}', "set must be a list"),
        ('{"schema_version":"1.1","waivers":[],"extra":1}', "must contain only"),
    ),
)
def test_malformed_document_fails_closed(tmp_path: Path, content: str, expected: str) -> None:
    """Malformed or expanded waiver documents do not disable the guard."""
    root = _waiver_root(tmp_path)
    (root / ".github/dependency-waivers.json").write_text(content, encoding="utf-8")
    assert any(expected in error for error in dependency_waiver_errors(root))


def test_missing_document_fails_closed(tmp_path: Path) -> None:
    """An absent waiver document cannot silently remove governance."""
    root = _waiver_root(tmp_path)
    (root / ".github/dependency-waivers.json").unlink()
    assert any(
        "cannot read dependency waivers:" in error for error in dependency_waiver_errors(root)
    )


@pytest.mark.parametrize(
    "fragment",
    (
        "python -m tools.check_dependency_waivers",
        "python -m pytest tests/test_semgrep_runtime.py --cov=test_semgrep_runtime --cov-branch --cov-report=term-missing --cov-fail-under=100",
        "python -m pip_audit -r requirements/ci.txt",
        "python -m pip_audit -r requirements/security.txt",
        "python -m tools.check_semgrep_isolation",
    ),
)
def test_workflow_keeps_all_guarded_commands(tmp_path: Path, fragment: str) -> None:
    """Both dependency audits, the guard and the scanner remain enrolled.

    Parameters
    ----------
    tmp_path : Path
        Temporary directory supplied by pytest for repository inputs.
    fragment : str
        Required scanner or audit command removed from the workflow.
    """
    root = _waiver_root(tmp_path)
    workflow = root / ".github/workflows/security.yml"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(fragment, ""), encoding="utf-8"
    )
    assert any(fragment in error for error in dependency_waiver_errors(root))


@pytest.mark.parametrize("replacement", ["# {command}", "echo '{command}'"])
def test_workflow_rejects_nonexecuting_command_text(tmp_path: Path, replacement: str) -> None:
    """Comments and echo output cannot stand in for the scanner step."""
    root = _waiver_root(tmp_path)
    workflow = root / ".github/workflows/security.yml"
    command = "python -m tools.check_semgrep_isolation"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(
            f"run: {command}", f"run: {replacement.format(command=command)}"
        ),
        encoding="utf-8",
    )
    assert any(command in error for error in dependency_waiver_errors(root))


def test_workflow_rejects_command_in_unrelated_job(tmp_path: Path) -> None:
    """Only the enrolled scan job can satisfy the required command set.

    Parameters
    ----------
    tmp_path : Path
        Temporary directory supplied by pytest for repository inputs.
    """
    root = _waiver_root(tmp_path)
    workflow = root / ".github/workflows/security.yml"
    command = "python -m tools.check_semgrep_isolation"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(
            f"run: {command}", f"run: true\n  decoy:\n    steps:\n      - run: {command}"
        ),
        encoding="utf-8",
    )
    assert any(command in error for error in dependency_waiver_errors(root))


@pytest.mark.parametrize("condition", ["if: false", "continue-on-error: true"])
def test_workflow_rejects_disabled_scanner_step(tmp_path: Path, condition: str) -> None:
    """An enrolled command must run and propagate its failure.

    Parameters
    ----------
    tmp_path : Path
        Temporary directory supplied by pytest for repository inputs.
    condition : str
        Step setting that skips scanning or permits scanner failure.
    """
    root = _waiver_root(tmp_path)
    workflow = root / ".github/workflows/security.yml"
    command = "python -m tools.check_semgrep_isolation"
    workflow.write_text(
        workflow.read_text(encoding="utf-8").replace(
            f"run: {command}", f"run: {command}\n        {condition}"
        ),
        encoding="utf-8",
    )
    assert any(command in error for error in dependency_waiver_errors(root))


def test_missing_security_workflow_refuses(tmp_path: Path) -> None:
    """The composed public guard refuses an absent scanner workflow.

    Parameters
    ----------
    tmp_path : Path
        Temporary directory supplied by pytest for repository inputs.
    """
    root = _waiver_root(tmp_path)
    (root / ".github/workflows/security.yml").unlink()
    assert any(
        "cannot read security workflow" in error for error in dependency_waiver_errors(root)
    )


@pytest.mark.parametrize("content", ["[", "[]", "jobs: []", "jobs: {scan: {steps: wrong}}"])
def test_malformed_security_workflow_refuses(tmp_path: Path, content: str) -> None:
    """Malformed YAML and absent or malformed scanner steps remain failures.

    Parameters
    ----------
    tmp_path : Path
        Temporary directory supplied by pytest for repository inputs.
    content : str
        Malformed YAML or an invalid scanner-job step structure.
    """
    root = _waiver_root(tmp_path)
    (root / ".github/workflows/security.yml").write_text(content)
    assert dependency_waiver_errors(root)


@pytest.mark.parametrize("condition", ["if: false", "continue-on-error: true"])
def test_disabled_scan_job_refuses(tmp_path: Path, condition: str) -> None:
    """The owning scanner job cannot be skipped or allowed to ignore errors.

    Parameters
    ----------
    tmp_path : Path
        Temporary directory supplied by pytest for repository inputs.
    condition : str
        Job setting that skips scanning or permits scanner failure.
    """
    root = _waiver_root(tmp_path)
    path = root / ".github/workflows/security.yml"
    path.write_text(path.read_text().replace("  scan:\n", f"  scan:\n    {condition}\n"))
    assert (
        "security workflow scan job must be unconditional and fail-closed"
        in dependency_waiver_errors(root)
    )


def test_invalid_scanner_shell_quoting_refuses(tmp_path: Path) -> None:
    """A malformed real run step cannot satisfy the public scanner guard.

    Parameters
    ----------
    tmp_path : Path
        Temporary directory supplied by pytest for repository inputs.
    """
    root = _waiver_root(tmp_path)
    path = root / ".github/workflows/security.yml"
    path.write_text(path.read_text().replace("bash tools/run_policy", 'bash "tools/run_policy'))
    assert any(
        "cannot parse security workflow run step" in error
        for error in dependency_waiver_errors(root)
    )


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("--property=PrivateNetwork=yes ", ""),
        ("ProtectSystem=strict", "ProtectSystem=full"),
        ("--property=PrivateTmp=yes ", ""),
        ("--property=NoNewPrivileges=yes ", ""),
        ("--property=CapabilityBoundingSet=", ""),
        ("--property=LimitSTACK=8388608 ", ""),
        ('--uid="$(id -u)" ', ""),
        ("sudo systemd-run", "echo sudo systemd-run"),
        ("bash tools/run_policy_scan.sh", "bash tools/run_policy_scan.sh || true"),
        ("bash tools/run_policy_scan.sh", "semgrep scan --config .semgrep.yml src tools"),
    ],
)
def test_policy_scan_keeps_its_isolated_profile(tmp_path: Path, old: str, new: str) -> None:
    """The scan stays offline, read-only, unprivileged, bounded and blocking.

    Parameters
    ----------
    tmp_path : Path
        Temporary directory supplied by pytest for repository inputs.
    old : str
        Part of the actual policy-scan command that the change removes or weakens.
    new : str
        Replacement that drops an isolation, hides failures or leaves the script out.
    """
    root = _waiver_root(tmp_path)
    workflow = root / ".github/workflows/security.yml"
    text = workflow.read_text(encoding="utf-8")
    assert text.count(old) == 1
    workflow.write_text(text.replace(old, new), encoding="utf-8")
    assert "security workflow is missing the isolated Semgrep policy scan" in (
        dependency_waiver_errors(root)
    )
