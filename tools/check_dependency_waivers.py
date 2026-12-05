# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Dependency-waiver guard
"""Allow only expiring development waivers of the npm lock; refuse every other audit exception."""

from __future__ import annotations

import json
import re
import shlex
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

from tools._repository import ROOT, redacted_guard_exit_code
from tools.check_dependency_audits import NODE_LOCK, SEMGREP_IMAGE, dependency_audit_errors

WAIVER_PATH = Path(".github/dependency-waivers.json")
WAIVER_SCHEMA = "1.1"
# An npm waiver lasts at most seven days from the owner's grant; renewing it needs a new grant.
MAX_WAIVER_DAYS = 7
WAIVER_FIELDS = frozenset(
    {"advisory", "ecosystem", "expires", "granted", "lock", "node", "package", "reason"}
    | {"required_by", "version"}
)
_ADVISORY = re.compile(r"GHSA(?:-[a-z0-9]{4}){3}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
SECURITY_WORKFLOW = Path(".github/workflows/security.yml")
REQUIRED_COMMANDS = (
    "python -m tools.check_dependency_waivers",
    "python -m tools.check_semgrep_isolation",
    "python -m pytest tests/test_semgrep_runtime.py --cov=test_semgrep_runtime --cov-branch --cov-report=term-missing --cov-fail-under=100",
    "python -m pip_audit -r requirements/ci.txt --require-hashes --disable-pip --strict",
    "python -m pip_audit -r requirements/security.txt --require-hashes --disable-pip --strict",
)
# The repository policy scan runs offline from the digest-pinned image: no network, a
# read-only root and workspace, an explicit finite stack and no metrics or version check.
SEMGREP_SCAN_PREFIX = tuple(
    shlex.split(
        "docker run --rm --network none --read-only --tmpfs /tmp:rw,size=256m "
        '--ulimit stack=8388608:8388608 --user "$(id -u):$(id -g)" --env HOME=/tmp '
        "--env SEMGREP_SEND_METRICS=off --env SEMGREP_ENABLE_VERSION_CHECK=0 "
        '--volume "$PWD:/src:ro" --workdir /src'
    )
)
SEMGREP_SCAN_SUFFIX = tuple(
    shlex.split("semgrep scan --error --metrics off --config .semgrep.yml src tools")
)


def _semgrep_policy_scan(command: tuple[str, ...]) -> bool:
    prefix, suffix = len(SEMGREP_SCAN_PREFIX), len(SEMGREP_SCAN_SUFFIX)
    return (
        len(command) == prefix + 1 + suffix
        and command[:prefix] == SEMGREP_SCAN_PREFIX
        and command[prefix + 1 :] == SEMGREP_SCAN_SUFFIX
        and SEMGREP_IMAGE.fullmatch(command[prefix]) is not None
    )


def _day(value: str) -> date | None:
    if not _DAY.fullmatch(value):
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        return None


def waiver_errors(waivers: list[object], today: date) -> list[str]:
    """Check each npm development waiver's scope, identity and expiry.

    Parameters
    ----------
    waivers:
        Parsed ``waivers`` list of the register.
    today:
        Current UTC day; a waiver applies only before its ``expires`` day.

    Returns
    -------
    list[str]
        Findings for waivers outside the npm lock, malformed identities, spans outside
        one to seven days, repeated waivers and expired waivers. Whether a waiver matches
        an actual finding is checked by the npm audit gate in CI.
    """
    errors: list[str] = []
    seen: set[tuple[str, str]] = set()
    for index, waiver in enumerate(waivers):
        label = f"dependency waiver {index}"
        if not isinstance(waiver, dict) or set(waiver) != WAIVER_FIELDS:
            errors.append(f"{label} must contain exactly {', '.join(sorted(WAIVER_FIELDS))}")
            continue
        value = {
            key: item.strip() if isinstance(item, str) else "" for key, item in waiver.items()
        }
        if value["ecosystem"] != "npm" or value["lock"] != NODE_LOCK:
            errors.append(f"{label} may only cover development packages of {NODE_LOCK}")
        if not _ADVISORY.fullmatch(value["advisory"]):
            errors.append(f"{label} must name a GitHub advisory identifier")
        if not (value["package"] and value["version"] and value["reason"]):
            errors.append(f"{label} must name its package, version and reason")
        package, node = value["package"], value["node"]
        if node != f"node_modules/{package}" and not node.endswith(f"/node_modules/{package}"):
            errors.append(f"{label} must name a lock path of its package")
        if not value["required_by"].startswith("node_modules/"):
            errors.append(f"{label} must name the lock path of the requiring tool")
        key = (value["advisory"], node)
        if key in seen:
            errors.append(f"{label} repeats another waiver")
        seen.add(key)
        granted, expires = _day(value["granted"]), _day(value["expires"])
        if (
            granted is None
            or expires is None
            or not 1 <= (expires - granted).days <= MAX_WAIVER_DAYS
        ):
            errors.append(f"{label} must last 1 to {MAX_WAIVER_DAYS} days from its grant")
        elif today >= expires:
            errors.append(f"{label} for {value['advisory']} expired on {expires.isoformat()}")
    return errors


def dependency_waiver_errors(root: Path = ROOT, today: date | None = None) -> list[str]:
    """Check audit waivers, scanner commands and complete lock enrolment.

    Parameters
    ----------
    root:
        Actual repository containing the waiver document, dependency locks and CI.
    today:
        UTC day used for waiver expiry; the current UTC day when omitted.

    Returns
    -------
    list[str]
        Findings for malformed documents, waivers outside the npm development scope,
        expired waivers, disabled scanners or missing blocking audit enrolment.
        Advisory queries are performed by CI scanners.
    """
    errors: list[str] = []
    try:
        document = json.loads((root / WAIVER_PATH).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return [f"cannot read dependency waivers: {error}"]
    if not isinstance(document, dict):
        return ["dependency-waiver document must be a JSON object"]
    if set(document) != {"schema_version", "waivers"}:
        errors.append("dependency-waiver document must contain only schema_version and waivers")
    if document.get("schema_version") != WAIVER_SCHEMA:
        errors.append(f"dependency-waiver schema_version must be '{WAIVER_SCHEMA}'")
    waivers = document.get("waivers")
    if not isinstance(waivers, list):
        errors.append("dependency-waiver set must be a list")
    else:
        errors.extend(waiver_errors(waivers, today or datetime.now(UTC).date()))

    try:
        workflow = (root / SECURITY_WORKFLOW).read_text(encoding="utf-8")
    except OSError as error:
        return [*errors, f"cannot read security workflow: {error}"]
    try:
        parsed = yaml.safe_load(workflow)
    except yaml.YAMLError as error:
        return [*errors, f"cannot parse security workflow: {error}"]
    jobs = parsed.get("jobs") if isinstance(parsed, dict) else None
    scan = jobs.get("scan") if isinstance(jobs, dict) else None
    steps = scan.get("steps") if isinstance(scan, dict) else None
    if not isinstance(scan, dict) or not isinstance(steps, list):
        return [*errors, "security workflow scan job must contain steps"]
    if "if" in scan or scan.get("continue-on-error") not in (None, False):
        errors.append("security workflow scan job must be unconditional and fail-closed")
    commands: list[tuple[str, ...]] = []
    for step in steps:
        if (
            not isinstance(step, dict)
            or not isinstance(step.get("run"), str)
            or "if" in step
            or step.get("continue-on-error") not in (None, False)
        ):
            continue
        try:
            commands.append(tuple(shlex.split(step["run"], comments=True)))
        except ValueError as error:
            errors.append(f"cannot parse security workflow run step: {error}")
    for command in REQUIRED_COMMANDS:
        if tuple(shlex.split(command)) not in commands:
            errors.append(f"security workflow is missing guarded command: {command}")
    if not any(_semgrep_policy_scan(command) for command in commands):
        errors.append("security workflow is missing the digest-pinned Semgrep policy scan")
    if re.search(r"--ignore-vuln(?:\s|=|$)", workflow):
        errors.append("security workflow must not ignore vulnerability findings")
    return [*errors, *dependency_audit_errors(root)]


def main() -> int:
    """Validate the audit waivers and scanner enrolment and return a process exit code."""
    return redacted_guard_exit_code("Dependency-waiver guard", dependency_waiver_errors)


if __name__ == "__main__":
    raise SystemExit(main())
