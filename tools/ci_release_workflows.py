# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — The contract of the workflows that build, sign and draft a release
"""Hold the release workflows to the conditions that the release gate sets.

A release qualifies only when its files were built and signed in a reusable workflow whose
signing job is apart from the build. The gate reads that at the commit of a release, when
it is too late to repair. This check reads the same workflow with the same code at every
commit, and it allows one caller with exactly the scopes that a signature needs.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Final

from rigor_foundry.same_repository_signer import signer_conditions
from rigor_foundry.workflow_yaml import WorkflowValue, parse_workflow_yaml

BUILD_RELEASE_WORKFLOW: Final = ".github/workflows/build-release.yml"
RELEASE_WORKFLOW: Final = ".github/workflows/release.yml"
RELEASE_FILES_CALL: Final = {
    "needs": "checks",
    "if": "startsWith(github.ref, 'refs/tags/v') && github.actor == github.repository_owner",
    "permissions": {"attestations": "write", "contents": "read", "id-token": "write"},
    "uses": f"./{BUILD_RELEASE_WORKFLOW}",
}
"""The one call of the build workflow: a version tag of the owner on a commit whose hosted
checks succeeded, and nothing passed in."""
_FIELDS: Final = {"name", "on", "permissions", "concurrency", "jobs"}
_CALLED: Final = {"workflow_call": "scalar"}
"""The only trigger; inputs, outputs or secrets would make it a mapping."""


def _jobs_with_a_cache(jobs: Mapping[str, WorkflowValue]) -> Iterator[str]:
    """Yield each job that can restore files which another run has stored."""
    for name, job in jobs.items():
        steps = job.mapping().get("steps")
        for step in () if steps is None else steps.sequence():
            fields = step.mapping()
            uses, inputs = fields.get("uses"), fields.get("with")
            restores = uses is not None and uses.scalar().startswith("actions/cache")
            if restores or (inputs is not None and "cache" in inputs.mapping()):
                yield name


def check_release_build(text: str) -> None:
    """Refuse a build workflow that the release gate does not accept, or that is not alone.

    The workflow takes no input, and none of its jobs restores a cache: another run of the
    repository could have stored a changed file there.

    Parameters
    ----------
    text : str
        The text of :data:`BUILD_RELEASE_WORKFLOW`.

    Raises
    ------
    ValueError
        The build workflow has another trigger or a field that is not expected, one of the
        gate's conditions does not hold, or a job restores a cache; the message names the
        condition or the job.
    """
    build = parse_workflow_yaml(text).mapping()
    triggers = build["on"].mapping() if set(build) == _FIELDS else {}
    if {name: value.kind for name, value in triggers.items()} != _CALLED:
        raise ValueError("the build workflow of a release has another form")
    failed = [condition.name for condition in signer_conditions(build) if condition.problems]
    if failed:
        raise ValueError(f"the build workflow of a release does not hold {', '.join(failed)}")
    cached = sorted(set(_jobs_with_a_cache(build["jobs"].mapping())))
    if cached:
        raise ValueError(
            f"the build workflow of a release restores a cache in {', '.join(cached)}"
        )
