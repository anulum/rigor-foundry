# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Repository conformance audit
"""Audit the repository's own portable governance and authoring boundaries."""

from __future__ import annotations

import argparse
import os
import re
import stat
from pathlib import Path

from rigor_foundry.coverage_residuals import coverage_residual_errors
from rigor_foundry.group_workspace import GROUP_WORKSPACE
from tools._repository import (
    ROOT,
    files_read_once,
    read_text,
    redacted_guard_exit_code,
    run,
    visible_files,
)
from tools.check_action_pins import action_pin_errors
from tools.check_data_boundary import data_boundary_errors
from tools.check_dependency_waivers import dependency_waiver_errors
from tools.check_descriptive_production_naming import descriptive_naming_errors
from tools.check_headers import agpl_paths, header_errors
from tools.check_metadata import metadata_errors
from tools.check_project_memory_privacy import project_memory_privacy_errors
from tools.check_public_identity import public_identity_errors
from tools.check_secrets import secret_errors

EXPECTED_ORIGIN = "https://github.com/anulum/rigor-foundry.git"
REQUIRED_PATHS = (
    ".github/CODEOWNERS",
    ".github/dependency-waivers.json",
    ".github/dependabot.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/pull_request_template.md",
    ".github/release.yml",
    ".github/workflows/ci.yml",
    ".github/workflows/build-release.yml",
    ".github/workflows/codeql.yml",
    ".github/workflows/dependency-review.yml",
    ".github/workflows/clusterfuzzlite.yml",
    ".github/workflows/compatibility.yml",
    ".github/workflows/devcontainer.yml",
    ".github/workflows/docker.yml",
    ".github/workflows/docs.yml",
    ".github/workflows/formal.yml",
    ".github/workflows/links.yml",
    ".github/workflows/mutation.yml",
    ".github/workflows/pre-commit.yml",
    ".github/workflows/publish.yml",
    ".github/workflows/release.yml",
    ".github/workflows/scorecard.yml",
    ".github/workflows/security.yml",
    ".github/workflows/stale.yml",
    ".github/workflows/upstream-advisories.yml",
    ".pre-commit-config.yaml",
    "changelog.d/README.md",
    "ARCHITECTURE.md",
    "CHANGELOG.md",
    "CITATION.cff",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "coverage-residuals.json",
    "Dockerfile",
    "GOVERNANCE.md",
    "LICENSE",
    "Makefile",
    "README.md",
    "REUSE.toml",
    "rigor-foundry-policy.json",
    "SECURITY.md",
    "SUPPORT.md",
    "VALIDATION.md",
    "docker-compose.yml",
    "mkdocs.yml",
    "pyproject.toml",
    "requirements/build.txt",
    "requirements/ci.txt",
    "requirements/runtime.txt",
    "requirements/security.txt",
    "requirements/test.txt",
    "tools/check_dependency_waivers.py",
    "tools/check_descriptive_production_naming.py",
    "tools/check_distribution_metadata.py",
)
FORBIDDEN_PUBLIC_PARTS = {".coordination", ".rigor"}
FORBIDDEN_PUBLIC_TERMS = tuple(
    "".join(parts)
    for parts in (
        ("SC", chr(80), chr(78), "-QUANTUM-CONTROL"),
        ("tools/", "repository_audit"),
        ("AGPL-", "3.0"),
        ("Commercial ", "license available"),
    )
)
# The release document generator names an adopter's licence. These two files may
# carry that one identifier (owner decision, 2026-12-14); every other term stays
# forbidden in them, and the identifier stays forbidden everywhere else.
ADOPTER_LICENCE_TERM = "".join(("AGPL-", "3.0"))
ADOPTER_LICENCE_FILES = frozenset({"src/rigor_foundry/conformance.py", "tests/test_addendum_g.py"})
# The hybrid licence (owner decision, 2026-12-16): the modules REUSE.toml declares
# AGPL-3.0-or-later carry that identifier and the commercial-licence line of their
# header. The licence declarations, the guards that check the hybrid split with their
# tests, the packaging contract that holds the published expression, and the Tier 0
# foundation tests, whose fixtures declare other repositories' licences, may name
# the identifier. So may the StandardPack admission, whose licence policy admits
# that identifier as the packs' baseline licence. SECURITY-INSIGHTS.yml declares
# the published expression like codemeta.json and CITATION.cff, and so does the label of
# the container image in Dockerfile and docker.yml. Both terms stay forbidden everywhere
# else.
COMMERCIAL_LICENCE_TERM = "".join(("Commercial ", "license available"))
UNRELEASED_CHANGES = "changelog.d/+"
"""Where the texts start that a release moves into ``CHANGELOG.md``."""
LICENCE_IDENTIFIER_FILES = frozenset(
    {
        ".github/workflows/docker.yml",
        "CHANGELOG.md",
        "CITATION.cff",
        "CONTRIBUTING.md",
        "Dockerfile",
        "NOTICE",
        "README.md",
        "REUSE.toml",
        "SECURITY-INSIGHTS.yml",
        "codemeta.json",
        "pyproject.toml",
        "src/rigor_foundry/standards_admission.py",
        "tests/test_check_headers.py",
        "tests/test_check_metadata.py",
        "tests/test_packaging_contract.py",
        "tests/test_tier0_rules_f.py",
        "tools/check_headers.py",
        "tools/check_metadata.py",
    }
)
COMMERCIAL_LINE_FILES = frozenset({"tools/check_headers.py"})
FORBIDDEN_QUALITY_LABELS = tuple(
    "".join(parts) for parts in (("el", "ite"), ("sup", "erior"), ("str", "ong"), ("eta", "lon"))
)


# The one link a checkout may use for ``.venv``: the environment its project group
# shares, in the workspace beside the group's ``repositories`` directory.
GROUP_ENVIRONMENT_LINK = f"../../{GROUP_WORKSPACE}/.venv"


def group_environment_linked(root: Path, uid: int) -> bool:
    """Report whether a linked ``.venv`` is the project group's own environment.

    Parameters
    ----------
    root : Path
        The worktree, whose ``.venv`` is a symbolic link.
    uid : int
        The account that must own the environment.

    Returns
    -------
    bool
        True only for the exact relative link from a checkout in ``repositories``,
        resolving without another link to a directory that ``uid`` owns and that
        neither its group nor others can write.
    """
    link = root / ".venv"
    checkout = root.resolve()
    target = checkout.parent.parent / GROUP_WORKSPACE / ".venv"
    if os.readlink(link) != GROUP_ENVIRONMENT_LINK or checkout.parent.name != "repositories":
        return False
    try:
        status = os.lstat(target)
    except OSError:
        return False
    # A directory first: Python before 3.13 raises RuntimeError on resolving a link loop.
    return (
        stat.S_ISDIR(status.st_mode)
        and link.resolve() == target
        and status.st_uid == uid
        and not status.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    )


@files_read_once()
def audit_errors(root: Path = ROOT, *, strict_authoring: bool = False) -> list[str]:
    """Return repository conformance failures.

    Parameters
    ----------
    root:
        Worktree to validate.
    strict_authoring:
        Also enforce local-authoring branch, filesystem, and virtualenv rules.
    """
    errors: list[str] = []
    visible = visible_files(root)
    # A glob in an AGPL annotation is refused by the header guard below; the
    # exact paths it declares are the hybrid modules.
    agpl, _globs = agpl_paths(root)
    visible_set = {path.as_posix() for path in visible}
    for required in REQUIRED_PATHS:
        if required not in visible_set:
            errors.append(f"missing required repository surface: {required}")
    for path in visible:
        if FORBIDDEN_PUBLIC_PARTS.intersection(path.parts):
            errors.append(f"internal state is Git-visible: {path.as_posix()}")
        text = read_text(path, root)
        if text is None:
            continue
        errors.extend(
            f"{error} in {path.as_posix()}" for error in public_identity_errors(text, path=path)
        )
        if path == Path("tools/audit.py"):
            continue
        posix = path.as_posix()
        for term in FORBIDDEN_PUBLIC_TERMS:
            if term == ADOPTER_LICENCE_TERM and (
                posix in ADOPTER_LICENCE_FILES
                or posix in LICENCE_IDENTIFIER_FILES
                or posix.startswith(UNRELEASED_CHANGES)
                or posix in agpl
            ):
                continue
            if term == COMMERCIAL_LICENCE_TERM and (
                posix in COMMERCIAL_LINE_FILES or posix in agpl
            ):
                continue
            if term in text:
                errors.append(f"legacy or incompatible public term in {path.as_posix()}: {term}")
        lowered = text.casefold()
        for label in FORBIDDEN_QUALITY_LABELS:
            if label in lowered and re.search(rf"\b{re.escape(label)}\b", lowered):
                errors.append(f"internal quality label is public in {path.as_posix()}")

    origin = run("git", "remote", "get-url", "origin", cwd=root)
    if origin.returncode != 0:
        errors.append("canonical origin remote is missing")
    else:
        origin_url = origin.stdout.strip().removesuffix(".git")
        if not origin_url.endswith("/rigor-foundry"):
            errors.append("origin does not identify the rigor-foundry repository")
        if strict_authoring and origin.stdout.strip() != EXPECTED_ORIGIN:
            errors.append(f"strict authoring requires origin {EXPECTED_ORIGIN!r}")

    virtualenv = root / ".venv"
    if virtualenv.is_symlink() and not group_environment_linked(root, os.geteuid()):
        errors.append(".venv must be a physical directory, not a symlink")
    if strict_authoring:
        branch = run("git", "branch", "--show-current", cwd=root)
        if branch.returncode != 0 or branch.stdout.strip() != "main":
            errors.append("strict authoring requires the main branch")
        filesystem = run("findmnt", "-T", str(root), "-n", "-o", "FSTYPE", cwd=root)
        if filesystem.returncode != 0 or filesystem.stdout.strip() != "ext4":
            errors.append("strict authoring requires the Samsung ext4 worktree")
        if virtualenv.exists() and os.stat(virtualenv).st_dev != os.stat(root).st_dev:
            errors.append(".venv must reside on the same filesystem as the worktree")

    errors.extend(header_errors(root))
    errors.extend(action_pin_errors(root))
    errors.extend(descriptive_naming_errors(root))
    errors.extend(metadata_errors(root))
    errors.extend(secret_errors(root))
    errors.extend(data_boundary_errors(root))
    errors.extend(dependency_waiver_errors(root))
    errors.extend(coverage_residual_errors(root))
    errors.extend(project_memory_privacy_errors(root, allow_absent=True))
    return errors


def main() -> int:
    """Run the repository audit and return a process exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict-authoring", action="store_true")
    arguments = parser.parse_args()
    return redacted_guard_exit_code(
        "Repository audit",
        lambda: audit_errors(strict_authoring=arguments.strict_authoring),
    )


if __name__ == "__main__":
    raise SystemExit(main())
