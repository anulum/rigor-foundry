# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — registry byte bounds met by real registries and transactions
"""Meet each registry byte bound with real inputs at its real value.

No bound is lowered: every refusal comes from a registry, plan or transaction
directory that is really larger than the bound. The document and plan bounds
are each paired with an input inside them that passes; the snapshot and
recovery cases show that a refusal leaves every live target as it was.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from project_registry_large import (
    aliased_registry,
    foreign_transaction,
    selector_outputs,
    selector_plan,
    selector_registry,
)
from test_project_registry_cutover import REGISTRY_PATH, filesystem

from rigor_foundry.project_registry_cutover import (
    PROJECT_REGISTRY_MAX_TRANSACTION_BYTES,
    ProjectRegistryCutoverInvalid,
    apply_project_registry_cutover,
)
from rigor_foundry.project_registry_models import (
    PROJECT_REGISTRY_MAX_BYTES,
    ProjectRegistry,
    ProjectRegistryInvalid,
)
from rigor_foundry.project_registry_recovery import recover_project_registry_cutover


def test_registry_document_bound_refuses_a_real_registry_over_two_mebibytes() -> None:
    """A registry whose every field is in bounds is still refused above 2 MiB in all.

    Thirty projects with the most and longest aliases make a document of about
    1.3 MB, which parses; sixty make one of about 2.7 MB, which the aggregate
    check refuses after every record has passed its own bound.
    """
    inside = aliased_registry(30)
    assert len(inside.to_bytes()) <= PROJECT_REGISTRY_MAX_BYTES
    assert ProjectRegistry.from_bytes(inside.to_bytes()) == inside

    with pytest.raises(ProjectRegistryInvalid, match="exceeds its byte bound"):
        aliased_registry(60)


def test_plan_bound_refuses_a_real_candidate_transaction_over_thirty_two_mebibytes() -> None:
    """A plan whose registry and outputs together pass 32 MiB is refused at build.

    120 selectors of 250 000-byte payloads make a candidate of about 30 MB,
    which builds; 140 make one of about 35 MB, which does not.
    """
    inside = selector_registry(120)
    built = selector_plan(inside, selector_outputs(inside, "a"))
    candidate_bytes = len(inside.to_bytes()) + sum(
        len(update.output.to_bytes()) for update in built.updates
    )
    assert candidate_bytes <= PROJECT_REGISTRY_MAX_TRANSACTION_BYTES

    over = selector_registry(140)
    with pytest.raises(ProjectRegistryCutoverInvalid, match="candidate transaction exceeds"):
        selector_plan(over, selector_outputs(over, "a"))


def test_snapshot_bound_refuses_a_real_successor_and_leaves_every_target_untouched(
    tmp_path: Path,
) -> None:
    """A successor whose own plan fits, but whose prior and candidate do not, writes nothing.

    The first cutover writes 70 selectors of about 250 KB each. The successor
    replaces every one with another payload of the same size: its plan is about
    17.5 MB, while its snapshot of prior and candidate together is about 35 MB.
    """
    first = selector_registry(70)
    root, transactions = filesystem(tmp_path, first)
    first_outputs = selector_outputs(first, "a")
    apply_project_registry_cutover(
        root, REGISTRY_PATH, transactions, selector_plan(first, first_outputs)
    )
    second = selector_registry(70, generated_at="2026-09-04T12:01:00.000000Z", previous=first)
    successor = selector_plan(second, selector_outputs(second, "b"), first_outputs)
    before = {
        path: path.read_bytes()
        for path in [
            root / REGISTRY_PATH,
            *(root / output.target_path for output in first_outputs),
        ]
    }

    with pytest.raises(ProjectRegistryCutoverInvalid, match="snapshot exceeds its byte bound"):
        apply_project_registry_cutover(root, REGISTRY_PATH, transactions, successor)

    assert {path: path.read_bytes() for path in before} == before
    assert not (transactions / f"{second.generation_id}_{second.registry_sha256}").exists()


def test_recovery_bound_refuses_a_real_oversized_transaction_written_by_another_writer(
    tmp_path: Path,
) -> None:
    """Recovery refuses a prepared transaction over 32 MiB before restoring anything.

    Apply cannot leave such a directory: it measures prior plus candidate and
    refuses before it writes a single snapshot (the test above). The bound in
    recovery guards the other writers a transaction root can have, an earlier
    tool, a second process or a tampered disk, so this test writes the
    directory itself, with apply's layout, modes and self-closing journal, for
    the same successor apply refused.
    """
    first = selector_registry(70)
    root, transactions = filesystem(tmp_path, first)
    first_outputs = selector_outputs(first, "a")
    apply_project_registry_cutover(
        root, REGISTRY_PATH, transactions, selector_plan(first, first_outputs)
    )
    second = selector_registry(70, generated_at="2026-09-04T12:01:00.000000Z", previous=first)
    successor = selector_plan(second, selector_outputs(second, "b"), first_outputs)
    registry_before = (root / REGISTRY_PATH).read_bytes()
    priors = {
        output.consumer_id: (root / output.target_path).read_bytes() for output in first_outputs
    }
    foreign_transaction(transactions, successor, registry_before, priors)

    with pytest.raises(
        ProjectRegistryCutoverInvalid, match="recovery transaction exceeds its byte bound"
    ):
        recover_project_registry_cutover(
            root,
            REGISTRY_PATH,
            transactions,
            second.generation_id,
            second.registry_sha256,
        )

    assert (root / REGISTRY_PATH).read_bytes() == registry_before
    assert all(
        (root / output.target_path).read_bytes() == priors[output.consumer_id]
        for output in first_outputs
    )
