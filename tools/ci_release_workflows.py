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
commit, and it allows one caller with exactly the scopes that a signature needs. No job that
can run for a release or for a version tag restores a cache, in any workflow.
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
_NOT_FOR_A_RELEASE: Final = "github.event_name != 'release'"
"""The one condition that keeps a job out of the runs of a published release."""


def _restores_a_cache(step: WorkflowValue) -> bool:
    """Return whether a step can restore files which another run has stored.

    Many setup actions restore a cache without being asked. ``actions/setup-python`` does it
    only with an input.
    """
    fields = step.mapping()
    uses, inputs = fields.get("uses"), fields.get("with")
    action = "" if uses is None else uses.scalar().partition("@")[0].lower()
    if action.startswith("actions/cache"):
        return True
    if action.rpartition("/")[2].startswith("setup-") and action != "actions/setup-python":
        return True
    return inputs is not None and any(name.startswith("cache") for name in inputs.mapping())


def _jobs_with_a_cache(jobs: Mapping[str, WorkflowValue]) -> Iterator[str]:
    """Yield each job with a step that can restore a cache."""
    for name, job in jobs.items():
        steps = job.mapping().get("steps")
        if steps is not None and any(_restores_a_cache(step) for step in steps.sequence()):
            yield name


def _runs_for_tags(triggers: Mapping[str, WorkflowValue | None]) -> bool:
    """Return whether a pushed or created tag starts the workflow.

    GitHub runs a ``push`` workflow for tags too, unless it names branches and no tags.
    """
    if "push" not in triggers:
        return "create" in triggers
    push = triggers["push"]
    filters = set() if push is None or push.kind != "mapping" else set(push.mapping())
    branches_alone = filters & {"branches", "branches-ignore"} and not filters & {
        "tags",
        "tags-ignore",
    }
    return "create" in triggers or not branches_alone


def check_caches_at_a_release(name: str, text: str) -> None:
    """Refuse a job that can run for a release or a version tag and restores a cache.

    Another run of the repository could have stored a changed file there. A job of a workflow
    that also runs for other events may restore one when its condition leaves releases out.

    Parameters
    ----------
    name : str
        The path of the workflow, for the message.
    text : str
        The text of the workflow.

    Raises
    ------
    ValueError
        Such a job restores a cache; the message names the workflow and the job.
    """
    workflow = parse_workflow_yaml(text).mapping()
    on = workflow["on"]
    triggers: dict[str, WorkflowValue | None] = (
        dict(on.mapping())
        if on.kind == "mapping"
        else {event.scalar(): None for event in on.items or (on,)}
    )
    tags = _runs_for_tags(triggers)
    if not tags and "release" not in triggers:
        return
    jobs = workflow["jobs"].mapping()
    for job in _jobs_with_a_cache(jobs):
        condition = jobs[job].mapping().get("if")
        if tags or condition is None or condition.scalar() != _NOT_FOR_A_RELEASE:
            raise ValueError(f"{name} restores a cache at a release in {job}")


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
    cached = sorted(_jobs_with_a_cache(build["jobs"].mapping()))
    if cached:
        raise ValueError(
            f"the build workflow of a release restores a cache in {', '.join(cached)}"
        )
