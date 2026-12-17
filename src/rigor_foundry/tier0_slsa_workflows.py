# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 SLSA Build L3 signer workflows
"""Find the SLSA Build L3 signer workflows of a released repository (R02).

Ported from the ecosystem's reviewed Tier 0 v2 checker (its R02 workflow rules;
sha256 ``78c962c9…``), rule for rule. A signer workflow is either the SLSA
GitHub generator, called at a full commit id, or a reusable build-and-attest
workflow of the repository itself, called locally or at a full commit id. A
caller may not hold write permissions; the attesting job holds exactly the
attestation scopes; every external action is pinned to a full commit id; and the
build-provenance attestation names its subject. The module stays
AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid modules, by the rights
holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import re

from .tier0_view import Tier0View
from .tier0_workflow_yaml import Workflow, WorkflowStep, parse_workflow, workflow_map

Permissions = dict[str, str] | str | None

FULL_SHA_USES_RE = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})$")
REUSABLE_CALL_RE = re.compile(
    r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/\.github/workflows/([A-Za-z0-9_.-]+\.ya?ml)@([0-9a-f]{40})$"
)
LOCAL_REUSABLE_CALL_RE = re.compile(r"^\./\.github/workflows/([A-Za-z0-9_.-]+\.ya?ml)$")
SLSA_GENERATOR_CALL_RE = re.compile(
    r"^slsa-framework/slsa-github-generator/\.github/workflows/([A-Za-z0-9_.-]+\.ya?ml)@([0-9a-f]{40})$"
)
ATTEST_PROVENANCE_SHA_RE = re.compile(r"^actions/attest-build-provenance@([0-9a-f]{40})$")
ATTEST_GENERIC_SHA_RE = re.compile(r"^actions/attest@([0-9a-f]{40})$")
ATTEST_CUSTOM_PREDICATE_KEYS = frozenset({"predicate", "predicate-path", "predicate-type"})
BUILD_DIST_RUN_RE = re.compile(
    r"\b(?:python3?\s+-m\s+build|uv\s+build|hatch\s+build|flit\s+build|pdm\s+build|poetry\s+build"
    r"|pyproject-build|maturin\s+build|cibuildwheel|cargo\s+build|pip\s+wheel|build_release_payload)\b"
)
BUILD_DIST_ACTION_RE = re.compile(r"^(?:pypa/cibuildwheel|PyO3/maturin-action)@[0-9a-f]{40}$")
DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
ATTEST_SUBJECT_KEYS = frozenset({"subject-path", "subject-checksums", "subject-digest"})
EXACT_ATTEST_JOB_PERMS = {"id-token": "write", "attestations": "write", "contents": "read"}
OPTIONAL_ATTEST_JOB_PERMS = {"actions": "read", "artifact-metadata": "write"}
EXPECTED_OWNER = "anulum"
_WORKFLOWS = ".github/workflows/"


def _no_write_permissions(permissions: Permissions) -> bool:
    """Return whether permissions grant no write scope (absent, ``read-all`` or read/none)."""
    if permissions is None:
        return True
    if isinstance(permissions, str):
        return permissions == "read-all"
    return all(value in {"read", "none"} for value in permissions.values())


def _valid_generator_job_permissions(permissions: Permissions) -> bool:
    """Return whether a generator call holds ``id-token: write`` and ``contents: read`` only."""
    if not isinstance(permissions, dict):
        return False
    if permissions.get("id-token") != "write" or permissions.get("contents") != "read":
        return False
    if not set(permissions) <= {"id-token", "contents", "actions", "attestations"}:
        return False
    if permissions.get("actions", "read") not in {"read", "none"}:
        return False
    return permissions.get("attestations", "none") in {"write", "read", "none"}


def _all_external_uses_sha_pinned(workflow: Workflow) -> bool:
    """Return whether every external action and reusable call is pinned to a full commit id."""
    for job in workflow.jobs.values():
        if job.uses and not job.uses.startswith("./") and not FULL_SHA_USES_RE.fullmatch(job.uses):
            return False
        for step in job.steps:
            if not step.uses or step.uses.startswith("./"):
                continue
            if step.uses.startswith("docker://"):
                if not DOCKER_DIGEST_RE.search(step.uses):
                    return False
            elif not FULL_SHA_USES_RE.fullmatch(step.uses):
                return False
    return True


def _valid_attest_job_permissions(permissions: Permissions) -> bool:
    """Return whether a job holds exactly the attestation scopes, plus only the optional ones."""
    if not isinstance(permissions, dict):
        return False
    for key, value in EXACT_ATTEST_JOB_PERMS.items():
        if permissions.get(key) != value:
            return False
    return all(
        key in EXACT_ATTEST_JOB_PERMS or OPTIONAL_ATTEST_JOB_PERMS.get(key) == value
        for key, value in permissions.items()
    )


def _is_build_provenance_attest_step(step: WorkflowStep) -> bool:
    """Return whether a step attests build provenance (never a custom-predicate attestation)."""
    action = step.uses.split("@", 1)[0]
    if action == "actions/attest-build-provenance":
        return True
    return action == "actions/attest" and not (step.with_keys & ATTEST_CUSTOM_PREDICATE_KEYS)


def _is_valid_reusable_build_attest_target(target: Workflow) -> bool:
    """Return whether a reusable workflow builds and attests under the L3 constraints."""
    if "workflow_call" not in target.triggers:
        return False
    if not _no_write_permissions(target.permissions):
        return False
    if not _all_external_uses_sha_pinned(target):
        return False
    has_build = False
    attest_jobs = 0
    for job in target.jobs.values():
        attest_steps = [step for step in job.steps if _is_build_provenance_attest_step(step)]
        if any(
            BUILD_DIST_RUN_RE.search(step.run) or BUILD_DIST_ACTION_RE.fullmatch(step.uses)
            for step in job.steps
        ):
            has_build = True
        if attest_steps:
            attest_jobs += 1
            if not _valid_attest_job_permissions(job.permissions):
                return False
            for step in attest_steps:
                pinned = bool(
                    ATTEST_PROVENANCE_SHA_RE.fullmatch(step.uses)
                    or ATTEST_GENERIC_SHA_RE.fullmatch(step.uses)
                )
                if not pinned or not (step.with_keys & ATTEST_SUBJECT_KEYS):
                    return False
        elif not _no_write_permissions(job.permissions):
            return False
    return has_build and attest_jobs >= 1


def _resolve_reusable_target(
    view: Tier0View, reusable_file: str, pinned_sha: str, parsed: dict[str, Workflow]
) -> Workflow | None:
    """Return the reusable workflow at its pinned commit, or at the audited revision.

    The pinned commit is read when the repository holds it; a commit it holds
    without that workflow yields no target. A commit it does not hold falls back
    to the workflow at the audited revision.
    """
    if view.committed.contains_commit(pinned_sha):
        data = view.committed.blob_at(pinned_sha, _WORKFLOWS + reusable_file) or b""
        text = data.decode("utf-8", errors="replace")
        return parse_workflow(text) if text.strip() else None
    return parsed.get(_WORKFLOWS + reusable_file)


def matching_l3_signer_workflows(view: Tier0View) -> list[tuple[str, str]]:
    """Return the repository's SLSA Build L3 signer workflows.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    list[tuple[str, str]]
        ``("generator", workflow)`` for each conforming call of the SLSA GitHub
        generator and ``("reusable", owner/repository/workflow)`` for each
        conforming call of the repository's own build-and-attest workflow.
    """
    # Every key of the workflow map already lies under .github/workflows/.
    parsed = {relative: parse_workflow(body) for relative, body in workflow_map(view).items()}
    name = view.committed.name
    matches: list[tuple[str, str]] = []
    for caller in parsed.values():
        if not (caller.triggers - {"workflow_call"}):
            continue
        if not _no_write_permissions(caller.permissions):
            continue
        for job in caller.jobs.values():
            generator = SLSA_GENERATOR_CALL_RE.fullmatch(job.uses)
            if generator and _valid_generator_job_permissions(job.permissions):
                matches.append(
                    (
                        "generator",
                        "slsa-framework/slsa-github-generator/" + _WORKFLOWS + generator.group(1),
                    )
                )
                continue
            local = LOCAL_REUSABLE_CALL_RE.fullmatch(job.uses)
            if local:
                reusable_file = local.group(1)
                if not name or not _valid_attest_job_permissions(job.permissions):
                    continue
                target = parsed.get(_WORKFLOWS + reusable_file)
                if target is not None and _is_valid_reusable_build_attest_target(target):
                    matches.append(
                        (
                            "reusable",
                            f"{EXPECTED_OWNER}/{name.lower()}/{_WORKFLOWS}{reusable_file}",
                        )
                    )
                continue
            reusable = REUSABLE_CALL_RE.fullmatch(job.uses)
            if not reusable:
                continue
            owner, slug, reusable_file, pinned_sha = reusable.groups()
            if owner.lower() != EXPECTED_OWNER:
                continue
            if not name or slug.lower() != name.lower():
                continue
            if not _valid_attest_job_permissions(job.permissions):
                continue
            target = _resolve_reusable_target(view, reusable_file, pinned_sha, parsed)
            if target is not None and _is_valid_reusable_build_attest_target(target):
                matches.append(("reusable", f"{owner}/{slug}/{_WORKFLOWS}{reusable_file}"))
    return matches
