# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — real registries and transactions at the registry's byte bounds
"""Build real registries large enough to meet the registry's byte bounds.

Two bounds need large real inputs rather than lowered limits:

- ``PROJECT_REGISTRY_MAX_BYTES`` (2 MiB) caps one registry document. Projects
  with many long historical aliases reach it within every per-field bound.
- ``PROJECT_REGISTRY_MAX_TRANSACTION_BYTES`` (32 MiB) caps a cutover. A global
  consumer, such as an ``audit-selector``, carries a payload its caller
  supplies of up to ``PROJECT_REGISTRY_MAX_CONSUMER_BYTES``, so a registry
  with a few hundred of them makes a real transaction over the bound.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

from test_project_registry_cutover import REGISTRY_PATH
from test_project_registry_models import authority, consumers, group, project

from rigor_foundry.project_registry_cutover import (
    PROJECT_REGISTRY_CUTOVER_JOURNAL_SCHEMA,
    ProjectRegistryConsumerUpdate,
    ProjectRegistryCutoverPlan,
)
from rigor_foundry.project_registry_models import (
    PROJECT_REGISTRY_MAX_ALIASES,
    ProjectRegistration,
    ProjectRegistry,
    ProjectRegistryAlias,
    ProjectRegistryConsumer,
)
from rigor_foundry.project_registry_primitives import project_registry_canonical_json
from rigor_foundry.project_registry_views import (
    ProjectRegistryConsumerOutput,
    build_registry_consumer_outputs,
)

# Each payload stays under the 256 KiB consumer bound with its envelope.
SELECTOR_PAYLOAD_BYTES = 250_000
# Selectors sit beside the registry the cutover tests write.
SELECTOR_DIRECTORY = PurePosixPath(REGISTRY_PATH).parent.as_posix()
# The longest alias path a registry admits (its relative path bound).
ALIAS_PATH_BYTES = 512


def audit_selectors(count: int) -> tuple[ProjectRegistryConsumer, ...]:
    """Return ``count`` global ``audit-selector`` consumers with distinct targets.

    Parameters
    ----------
    count : int
        Consumers to declare.

    Returns
    -------
    tuple[ProjectRegistryConsumer, ...]
        The consumers, in identity order.
    """
    return tuple(
        ProjectRegistryConsumer.from_dict(
            {
                "consumer_id": f"audit-selector-{index:04d}",
                "kind": "audit-selector",
                "path": f"{SELECTOR_DIRECTORY}/selector-{index:04d}.json",
                "group_id": None,
                "project_id": None,
            },
            "consumer",
        )
        for index in range(count)
    )


def selector_payloads(
    registry: ProjectRegistry, fill: str, sizes: Sequence[int] = ()
) -> dict[str, dict[str, object]]:
    """Return a payload for every audit selector of ``registry``.

    Parameters
    ----------
    registry : ProjectRegistry
        The registry whose selectors receive payloads.
    fill : str
        One printable character repeated to fill each payload, so two
        generations' outputs differ.
    sizes : Sequence[int]
        The length of each selector's payload in consumer order; empty gives
        every selector ``SELECTOR_PAYLOAD_BYTES``.

    Returns
    -------
    dict[str, dict[str, object]]
        Each selector's payload by consumer id.
    """
    selectors = [item.consumer_id for item in registry.consumers if item.kind == "audit-selector"]
    lengths = list(sizes) if sizes else [SELECTOR_PAYLOAD_BYTES] * len(selectors)
    return {
        consumer_id: {"selector": fill * length}
        for consumer_id, length in zip(selectors, lengths, strict=True)
    }


def selector_registry(
    count: int,
    *,
    generated_at: str = "2026-09-04T12:00:00.000000Z",
    previous: ProjectRegistry | None = None,
) -> ProjectRegistry:
    """Return the standard fixture registry with ``count`` global audit selectors.

    Parameters
    ----------
    count : int
        Global ``audit-selector`` consumers to declare.
    generated_at : str
        The generation's timestamp.
    previous : ProjectRegistry | None
        The predecessor this registry succeeds, if any.

    Returns
    -------
    ProjectRegistry
        A valid registry.
    """
    groups = (group(),)
    projects = (project(),)
    return ProjectRegistry.build(
        generated_at=generated_at,
        previous_registry_sha256=None if previous is None else previous.registry_sha256,
        authority=authority(),
        groups=groups,
        projects=projects,
        consumers=tuple(
            sorted(
                consumers(projects, groups) + audit_selectors(count),
                key=lambda item: item.consumer_id,
            )
        ),
    )


def selector_outputs(
    candidate: ProjectRegistry, fill: str
) -> tuple[ProjectRegistryConsumerOutput, ...]:
    """Return every consumer output, each selector carrying a full-size payload.

    Parameters
    ----------
    candidate : ProjectRegistry
        The registry the outputs belong to.
    fill : str
        The character that fills each selector's payload.

    Returns
    -------
    tuple[ProjectRegistryConsumerOutput, ...]
        The outputs, in the registry's consumer order.
    """
    return build_registry_consumer_outputs(candidate, selector_payloads(candidate, fill))


def selector_plan(
    candidate: ProjectRegistry,
    outputs: tuple[ProjectRegistryConsumerOutput, ...],
    previous: tuple[ProjectRegistryConsumerOutput, ...] = (),
) -> ProjectRegistryCutoverPlan:
    """Return the cutover plan that writes ``outputs`` over ``previous``.

    Parameters
    ----------
    candidate : ProjectRegistry
        The registry to commit.
    outputs : tuple[ProjectRegistryConsumerOutput, ...]
        Its consumer outputs.
    previous : tuple[ProjectRegistryConsumerOutput, ...]
        The outputs now on disk, whose digests each update requires.

    Returns
    -------
    ProjectRegistryCutoverPlan
        The plan.
    """
    prior = {output.consumer_id: output.output_sha256 for output in previous}
    updates = tuple(
        ProjectRegistryConsumerUpdate.build(output, expected_sha256=prior.get(output.consumer_id))
        for output in outputs
    )
    return ProjectRegistryCutoverPlan.build(
        candidate,
        expected_registry_sha256=candidate.previous_registry_sha256,
        updates=updates,
    )


def aliased_registry(project_count: int) -> ProjectRegistry:
    """Return a registry of ``project_count`` extra projects, each with the most aliases.

    Every alias path has the longest admitted length, so the document grows by
    about 44 KB per project while each field stays within its own bound.

    Parameters
    ----------
    project_count : int
        Projects added beside the standard fixture project.

    Returns
    -------
    ProjectRegistry
        The registry, built without its aggregate byte check being bypassed.
    """
    projects = [project()]
    for index in range(project_count):
        prefix = f"aliases/{index:03d}/"
        aliases = tuple(
            ProjectRegistryAlias.from_dict(
                {
                    "path": f"{prefix}{alias:02d}/".ljust(ALIAS_PATH_BYTES, "a"),
                    "valid_from": "2026-01-01T00:00:00.000000Z",
                    "retired_at": "2026-02-01T00:00:00.000000Z",
                    "source_sha256": "c" * 64,
                },
                "alias",
            )
            for alias in range(PROJECT_REGISTRY_MAX_ALIASES)
        )
        projects.append(project(f"PROJECT-Z{index:03d}", memory_state="absent", aliases=aliases))
    selected: tuple[ProjectRegistration, ...] = tuple(projects)
    groups = (group(),)
    return ProjectRegistry.build(
        generated_at="2026-09-04T12:00:00.000000Z",
        previous_registry_sha256=None,
        authority=authority(),
        groups=groups,
        projects=selected,
        consumers=consumers(selected, groups),
    )


def foreign_transaction(
    transactions: Path,
    cutover: ProjectRegistryCutoverPlan,
    registry_prior: bytes | None,
    priors: dict[str, bytes],
) -> Path:
    """Write a prepared transaction for ``cutover`` as a writer other than apply would.

    The layout, modes and journal are the ones apply writes: owner-only
    candidate and prior snapshots, and a journal closed by its own SHA-256.
    Apply itself refuses a snapshot over its byte bound before writing
    anything, so only another writer (an earlier tool, a second process, a
    damaged or tampered disk) leaves a larger transaction for recovery to read.

    Parameters
    ----------
    transactions : Path
        The private transaction root.
    cutover : ProjectRegistryCutoverPlan
        The plan whose transaction is written.
    registry_prior : bytes | None
        The registry bytes on disk before the cutover.
    priors : dict[str, bytes]
        Each consumer's output bytes on disk before the cutover, by consumer id.

    Returns
    -------
    Path
        The transaction directory.
    """
    candidate = cutover.candidate
    directory = transactions / f"{candidate.generation_id}_{candidate.registry_sha256}"
    directory.mkdir(mode=0o700)
    (directory / "candidate").mkdir(mode=0o700)
    (directory / "prior").mkdir(mode=0o700)
    files = {Path("candidate/registry.json"): candidate.to_bytes()}
    if registry_prior is not None:
        files[Path("prior/registry.json")] = registry_prior
    snapshots: list[dict[str, object]] = []
    for index, update in enumerate(cutover.updates):
        name = f"{index:04d}_{update.consumer_id}.json"
        payload = update.output.to_bytes()
        files[Path("candidate") / name] = payload
        prior = priors.get(update.consumer_id)
        if prior is not None:
            files[Path("prior") / name] = prior
        snapshots.append(
            {
                "consumer_id": update.consumer_id,
                "target_path": update.output.target_path,
                "expected_sha256": update.expected_sha256,
                "candidate_sha256": hashlib.sha256(payload).hexdigest(),
                "snapshot_name": name,
                "was_present": prior is not None,
            }
        )
    journal: dict[str, object] = {
        "schema_version": PROJECT_REGISTRY_CUTOVER_JOURNAL_SCHEMA,
        "state": "prepared",
        "generation_id": candidate.generation_id,
        "registry_sha256": candidate.registry_sha256,
        "expected_registry_sha256": cutover.expected_registry_sha256,
        "consumers": snapshots,
    }
    journal["journal_sha256"] = hashlib.sha256(
        project_registry_canonical_json(journal)
    ).hexdigest()
    files[Path("journal.json")] = project_registry_canonical_json(journal)
    for relative, payload in files.items():
        path = directory / relative
        path.write_bytes(payload)
        path.chmod(0o600)
    return directory
