# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — rules of the states of a work lane
"""Try every pair of work states, and every end of a lane, through the public event builder."""

from __future__ import annotations

from itertools import product
from typing import get_args

import pytest
from test_work_models import COMMIT, COMMIT_TREE, event_kwargs, evidence

from rigor_foundry.work_models import (
    ALLOWED_TRANSITIONS,
    ARCHIVABLE_STATES,
    TERMINAL_STATES,
    WorkEvent,
    WorkState,
)

STATES: tuple[WorkState, ...] = get_args(WorkState)
FOLLOWING: dict[WorkState, set[WorkState]] = {
    "proposed-task": {"revalidated", "needs-evidence", "superseded", "invalid"},
    "needs-evidence": {"revalidated", "superseded", "invalid"},
    "revalidated": {"claimed", "needs-evidence", "superseded", "invalid"},
    "claimed": {"in-progress", "revalidated", "needs-evidence"},
    "in-progress": {"resolved-pending-verification", "needs-evidence"},
    "resolved-pending-verification": {
        "independently-verified",
        "in-progress",
        "needs-evidence",
    },
    "independently-verified": {"closed", "in-progress"},
    "closed": {"archived"},
    "superseded": {"archived"},
    "invalid": {"archived"},
    "archived": set(),
}


def _event(previous: WorkState, state: WorkState, *, explained: bool = True) -> WorkEvent:
    """Build a second event that holds every field, or all but its reason and evidence."""
    return WorkEvent.build(
        sequence=2,
        previous_state=previous,
        state=state,
        owner="implementation-owner",
        candidate_id="7" * 64,
        report_digest="8" * 64,
        commit_sha=COMMIT,
        commit_tree=COMMIT_TREE,
        verifier="independent-verifier",
        reason="the lane has ended" if explained else "",
        evidence=(evidence("focused"),) if explained else (),
        previous_event_digest="9" * 64,
        **event_kwargs(),
    )


@pytest.mark.parametrize(("previous", "state"), tuple(product(STATES, STATES)))
def test_an_event_is_admitted_exactly_along_the_table(
    previous: WorkState, state: WorkState
) -> None:
    """The table written out here and the builder agree on each of the 121 pairs."""
    if state in FOLLOWING[previous]:
        assert _event(previous, state).state == state
    else:
        with pytest.raises(ValueError, match="not an allowed forward transition"):
            _event(previous, state)


def test_the_names_of_the_ended_states_follow_the_table() -> None:
    """Only an ended lane is archived, and no work goes on from a terminal state."""
    assert FOLLOWING == ALLOWED_TRANSITIONS
    assert (
        {state for state in STATES if "archived" in FOLLOWING[state]}
        == ARCHIVABLE_STATES
        == {"closed", "superseded", "invalid"}
    )
    assert (
        {state for state in STATES if FOLLOWING[state] <= {"archived"}}
        == TERMINAL_STATES
        == {"closed", "superseded", "invalid", "archived"}
    )


@pytest.mark.parametrize(
    ("previous", "state"),
    [
        ("proposed-task", "needs-evidence"),
        ("proposed-task", "superseded"),
        ("proposed-task", "invalid"),
        ("closed", "archived"),
        ("superseded", "archived"),
        ("invalid", "archived"),
    ],
)
def test_an_end_without_a_reason_and_evidence_is_refused(
    previous: WorkState, state: WorkState
) -> None:
    """Neither a dropped lane nor an archived one ends without saying why."""
    with pytest.raises(ValueError, match=f"^{state} requires a reason and evidence$"):
        _event(previous, state, explained=False)


def test_a_closure_rests_on_its_verification_instead_of_a_reason() -> None:
    """The verifier and the resolving commit stand for the reason of a closed lane."""
    closed = _event("independently-verified", "closed", explained=False)
    assert (closed.reason, closed.evidence) == ("", ())
