# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — judge of one attempt of an operation
"""Judge attempts from signed bundles of journals, real ones and ones made by hand.

Three refusals rest on rows that no hub writes, because the hub refuses them first. The
judge does not rely on that: it reads what the bundle says.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from hub_bundle_support import (
    ATTEMPT,
    EFFECT_SHA256,
    OPERATION,
    HubSigner,
    Row,
    about_the_attempt,
    admission,
    bundle,
    decision,
    declared,
    digest,
    ended,
    intent,
    journal,
    observed,
    opened,
)

from rigor_foundry.attempt_judge import NoJudgementError, judge_attempt
from rigor_foundry.attempt_statement import REFUSAL_REASONS, AttemptJudgement
from rigor_foundry.hub_evidence_bundle import (
    EvidenceBundle,
    read_evidence_bundle,
    read_hub_trust,
)

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures/hub-settlement/settlement_v2_vectors.json").read_bytes()
)
NOW = "2026-12-24T22:00:00Z"
SIGNER = HubSigner()
REVISION = "c" * 40
OTHER = "f" * 64


def _bundle(rows: list[Row], scope: str | None = None) -> EvidenceBundle:
    """Sign a journal and read it back as the caller does."""
    document = json.dumps(bundle(rows, SIGNER, scope=scope)).encode()
    return read_evidence_bundle(document, read_hub_trust(SIGNER.trust()))


def _judge(rows: list[Row], scope: str | None = None) -> AttemptJudgement:
    """Judge the attempt of a journal."""
    return judge_attempt(
        _bundle(rows, scope),
        operation_id=OPERATION,
        attempt_id=ATTEMPT,
        issued_at_utc=NOW,
        rigor_foundry_version="1.1.0",
    )


def _replaced(**rows: Row) -> list[Row]:
    """Return the journal of a good attempt with some of its rows replaced."""
    names = ("declared", "decision", "opened", "ended", "observed")
    return [rows.get(name, row) for name, row in zip(names, journal(), strict=True)]


def _about(kind: str, sender: str = "P/worker", **values: Any) -> Row:
    """Return another row about the attempt."""
    return kind, {**about_the_attempt(sender), **values}


def test_the_evidence_of_a_good_attempt_is_admitted() -> None:
    """Every value of the judgement comes from the bundle or from the caller."""
    read = _bundle(journal())
    assert _judge(journal()) == AttemptJudgement(
        operation_id=OPERATION,
        attempt_id=ATTEMPT,
        intent_sha256=digest(intent()),
        observation_seq=5,
        parent_generation=0,
        verdict="admitted",
        reason="",
        evidence_bundle_sha256=read.digest,
        issued_at_utc=NOW,
        rigor_foundry_version="1.1.0",
    )


@pytest.mark.parametrize(
    ("vector", "observation_seq"),
    list(zip(VECTORS["journals"], (11, 14), strict=True)),
    ids=lambda value: str(value["name"]) if isinstance(value, dict) else str(value),
)
def test_the_journals_of_a_real_hub_are_judged(
    vector: dict[str, Any], observation_seq: int
) -> None:
    """Both end with a verified effect; the second one was unclear and refused before."""
    keys = read_hub_trust(json.dumps(VECTORS["trust"]).encode())
    read = read_evidence_bundle(json.dumps(vector["bundle"]).encode(), keys)
    judged = judge_attempt(
        read,
        operation_id="op-1",
        attempt_id=vector["attempt_id"],
        issued_at_utc=NOW,
        rigor_foundry_version="1.1.0",
    )
    rows = {row.kind: row.payload for row in read.rows}
    opening = rows["operation_attempt_answered"]
    assert isinstance(opening, dict)
    assert (judged.verdict, judged.observation_seq) == ("admitted", observation_seq)
    assert judged.intent_sha256 == opening["intent_sha256"]


REFUSED: dict[str, tuple[str, list[Row]]] = {
    "observed before the end": (
        "rows_out_of_order",
        [declared(), decision(), opened(), observed(), ended()],
    ),
    "approved after the opening": (
        "rows_out_of_order",
        [declared(), opened(3), decision(), ended(), observed()],
    ),
    "declared after the approval": (
        "rows_out_of_order",
        [decision(), declared(), opened(1), ended(), observed()],
    ),
    "opened for another intent": (
        "intent_not_the_declared_one",
        _replaced(opened=opened(intent_sha256=OTHER)),
    ),
    "approved for another intent": (
        "approval_for_another_intent",
        _replaced(decision=decision(subject=f"sha256:{OTHER}")),
    ),
    "approved for something else": (
        "approval_for_another_intent",
        _replaced(decision=decision(subject="T1")),
    ),
    "rejected before the opening": (
        "approval_replaced_before_opening",
        [declared(), decision(), decision("rejected"), opened(), ended(), observed()],
    ),
    **{
        f"replaced before the opening by {name}": (
            "approval_replaced_before_opening",
            [declared(), decision(), note, opened(), ended(), observed()],
        )
        for name, note in {
            "a request to a named approver": decision("requested approver=P/other"),
            "an urgent request with its reason": decision("requested urgency=emergency :: now"),
            "a rejection of the bare digest": decision("rejected", subject=digest(intent())),
            "a rejection after another state": decision("approved state=rejected"),
            "a rejection beside a value with equals signs": decision("rejected proof=YQ=="),
        }.items()
    },
    "approved by the declarer": (
        "approver_not_independent",
        _replaced(decision=decision(author="P/worker")),
    ),
    "approved by the executor of another attempt": (
        "approver_not_independent",
        [
            *journal(),
            _about(
                "operation_attempt_answered",
                "P/approver",
                attempt_id="b" * 32,
                answer="approved_fresh",
            ),
        ],
    ),
    "not started": ("attempt_without_effect", _replaced(ended=ended("not_started"))),
    "failed": ("attempt_without_effect", _replaced(ended=ended("confirmed_failed"))),
    "sealed": ("attempt_without_effect", _replaced(ended=_about("operation_sealed", "S/seal"))),
    "read back as sealed": (
        "attempt_without_effect",
        _replaced(ended=_about("operation_stop_readback", "S/seal", result="sealed")),
    ),
    "done, and sealed all the same": (
        "attempt_without_effect",
        [*journal()[:4], _about("operation_sealed", "S/seal"), observed()],
    ),
    "observed by the executor": (
        "observer_not_independent",
        _replaced(observed=observed(sender="P/worker")),
    ),
    "seen, not verified": (
        "observation_not_positive",
        _replaced(observed=observed("observed", "not_verified")),
    ),
    "seen, not checked": (
        "observation_not_positive",
        _replaced(observed=observed("observed", "not_checked")),
    ),
    "unclear at last": (
        "observation_not_positive",
        [*journal(), observed("unknown", "not_checked")],
    ),
    "closed for good": (
        "closed_by_the_hub",
        [*journal(), _about("operation_fail_closed", "HUB", reason="capacity_refusal")],
    ),
    "absent after the admission": (
        "contradicted_after_admission",
        [*journal(), admission("admitted"), observed("absent", "not_checked"), observed()],
    ),
    "not verified after the admission": (
        "contradicted_after_admission",
        [*journal(), admission("admitted"), observed("observed", "not_verified"), observed()],
    ),
    "seen without a digest": (
        "observed_effect_not_named",
        _replaced(observed=observed(evidence={"requested_sha256": EFFECT_SHA256})),
    ),
    "another file": (
        "observed_effect_differs",
        _replaced(observed=observed(evidence={"observed_sha256": OTHER})),
    ),
}


@pytest.mark.parametrize(("reason", "rows"), REFUSED.values(), ids=REFUSED)
def test_a_refusal_names_the_first_reason_that_applies(reason: str, rows: list[Row]) -> None:
    """One condition fails in each journal, and the verdict says which."""
    judged = _judge(rows)
    assert (judged.verdict, judged.reason) == ("refused", reason)


def test_every_published_reason_has_a_journal() -> None:
    """A reason that no journal reaches would be a promise without a rule."""
    assert {reason for reason, _ in REFUSED.values()} == set(REFUSAL_REASONS)


def test_the_first_of_two_reasons_is_named() -> None:
    """The order of the conditions is part of what the statement says."""
    rows = [
        declared(),
        decision(author="P/worker", subject=f"sha256:{OTHER}"),
        opened(),
        ended("not_started"),
        observed("absent", "not_verified", evidence={}),
    ]
    reasons = []
    for place, repaired in (
        (1, decision(author="P/worker")),
        (1, decision()),
        (3, ended()),
        (4, observed(evidence={})),
        (4, observed()),
    ):
        reasons.append(_judge(rows).reason)
        rows[place] = repaired
    assert reasons == [
        "approval_for_another_intent",
        "approver_not_independent",
        "attempt_without_effect",
        "observation_not_positive",
        "observed_effect_not_named",
    ]
    assert _judge(rows).verdict == "admitted"


ADMITTED: dict[str, list[Row]] = {
    "a contradiction before the admission": [
        *journal()[:4],
        observed("absent", "not_verified"),
        observed(),
    ],
    "a refusal, a contradiction and then a clear sight": [
        *journal()[:4],
        observed("unknown", "not_checked"),
        admission("refused"),
        observed("absent", "not_verified"),
        observed(),
    ],
    "an unclear sight after the admission": [
        *journal(),
        admission("admitted"),
        observed("unknown", "not_verified"),
        observed(),
    ],
    "a rejection of another intent before the opening": [
        declared(),
        decision(),
        decision("rejected", subject=f"sha256:{OTHER}"),
        opened(),
        ended(),
        observed(),
    ],
    "a rejection before the approval": [
        declared(),
        decision("rejected"),
        decision(),
        opened(3),
        ended(),
        observed(),
    ],
    "a rejection after the opening": [*journal()[:3], decision("rejected"), ended(), observed()],
    "a message and a note of another kind with the words of a rejection": [
        declared(),
        decision(),
        ("chat", decision("rejected")[1]),
        ("ledger_progress", {**decision("rejected")[1], "kind": "verdict"}),
        ("ledger_progress", ["approval"]),
        opened(),
        ended(),
        observed(),
    ],
    "an approval with its reason": _replaced(decision=decision("approved :: read\nin full")),
    "an approval of the bare digest": _replaced(decision=decision(subject=digest(intent()))),
    "notes that the hub does not take for a decision": [
        declared(),
        decision(),
        decision("refused"),
        decision("rejected", subject=""),
        ("ledger_progress", {**decision("rejected")[1], "text": "approvals state=rejected"}),
        ("ledger_progress", {**decision("rejected")[1], "text": " :: state=rejected"}),
        opened(),
        ended(),
        observed(),
    ],
    "a start before the end": [*journal()[:3], ended("started"), ended(), observed()],
    "an end that the stop chain read back": _replaced(
        ended=_about("operation_stop_readback", "S/seal", result="applied")
    ),
    "a read-back that read nothing": [
        *journal()[:3],
        _about("operation_stop_readback", "S/seal", result="unread"),
        ended(),
        observed(),
    ],
    "an answer that opened nothing": [
        *journal(),
        _about("operation_attempt_answered", "Q/checker", answer="attempt_exists"),
    ],
    "an observation of an earlier form": [
        *journal(),
        observed("absent", "not_verified", schema="synapse.result-verification.v1"),
    ],
    "rows about other operations and other notes": [
        *journal(),
        ("operation_declared", {"operation_id": "op-2", "sender": "Q/checker"}),
        ("operation_verified", {"operation_id": "op-2", "attempt_id": ATTEMPT}),
        ("operation_declared", {}),
        ("ledger_progress", {"kind": "approval", "author": "A", "text": 1}),
        ("ledger_progress", {"kind": "approval", "author": 1, "text": "x"}),
        ("ledger_progress", {"kind": "approval", "author": "A", "text": "approval"}),
        ("ledger_progress", {"kind": "verdict", "author": "A", "text": "x"}),
    ],
}


@pytest.mark.parametrize("rows", ADMITTED.values(), ids=ADMITTED)
def test_what_does_not_count_against_the_attempt_does_not_refuse_it(rows: list[Row]) -> None:
    """These rows look like a reason and are none."""
    assert _judge(rows).verdict == "admitted"


EFFECTS: list[tuple[str, dict[str, str], dict[str, str]]] = [
    ("file", {"path": "a", "sha256": EFFECT_SHA256}, {"observed_sha256": EFFECT_SHA256}),
    (
        "git_publication",
        {"repository": "r", "branch": "main", "revision": REVISION},
        {"requested_commit": REVISION},
    ),
    (
        "deployment",
        {"chain": "c", "artefact_sha256": EFFECT_SHA256, "revision": REVISION},
        {
            "slot_artefact_sha256": EFFECT_SHA256,
            "observed_start_artefact_sha256": EFFECT_SHA256,
        },
    ),
    ("deployment", {"report": "r", "revision": REVISION}, {"observed_revision": REVISION}),
    (
        "migration",
        {"database": "d", "migration": "m", "schema_sha256": EFFECT_SHA256},
        {"observed_schema_sha256": EFFECT_SHA256},
    ),
    (
        "component_state",
        {"host": "h", "expected_sha256": EFFECT_SHA256},
        {"observed_sha256": EFFECT_SHA256},
    ),
]


@pytest.mark.parametrize(("effect", "target", "evidence"), EFFECTS)
def test_each_effect_is_compared_with_its_own_digests(
    effect: str, target: dict[str, str], evidence: dict[str, str]
) -> None:
    """Every digest that the effect needs is read, and each one can fail alone."""
    changes = {"effect": effect, "effect_target": target}
    named = digest(intent(**changes))

    def judged(seen: dict[str, str]) -> str:
        """Return the reason for an observation with this evidence."""
        return _judge(
            [
                declared(**changes),
                decision(subject=f"sha256:{named}"),
                opened(intent_sha256=named),
                ended(),
                observed(evidence=seen),
            ]
        ).reason

    assert judged(evidence) == ""
    for name in evidence:
        less = {other: value for other, value in evidence.items() if other != name}
        assert judged(less) == "observed_effect_not_named"
        assert judged({**evidence, name: "0" * 64}) == "observed_effect_differs"


WITHOUT: dict[str, tuple[str, list[Row]]] = {
    "no declaration": ("0 rows for the declaration", [decision(), opened(1), ended(), observed()]),
    "two declarations": ("2 rows for the declaration", [*journal(), declared()]),
    "no opening": ("0 rows for the opening", [declared(), decision(), ended(), observed()]),
    "two openings": ("2 rows for the opening", [*journal(), opened()]),
    "no end": ("no end or no observation", [declared(), decision(), opened(), observed()]),
    "an end without its state": (
        "the row 4 has no text state",
        _replaced(ended=_about("operation_outcome")),
    ),
    "no observation": ("no end or no observation", journal()[:4]),
    "no approval": ("the approval that opened", [declared(), opened(1), ended(), observed()]),
    "an approval that was a rejection": (
        "the approval that opened",
        _replaced(decision=decision("rejected")),
    ),
    "an approval without a place": (
        "the approval that opened",
        _replaced(opened=_about("operation_attempt_answered", answer="approved_fresh")),
    ),
    "an approval at a place that is no number": (
        "the approval that opened",
        _replaced(opened=opened(approval_seq=[2])),
    ),
    "another task": (
        "a row about the attempt names another task",
        _replaced(ended=ended(task_id="T2")),
    ),
    "another actor": ("name another actor", _replaced(declared=declared(actor="Q/other"))),
    "another operation": (
        "name another operation_id",
        _replaced(declared=declared(operation_id="op-2")),
    ),
    "another task of the intent": (
        "name another task_id",
        _replaced(declared=declared(task_id="T2")),
    ),
    "no intent": (
        "the row 1 has no object intent",
        _replaced(declared=("operation_declared", {"operation_id": OPERATION, "task_id": "T1"})),
    ),
    "compiled rules": (
        "the intent names compiled rules",
        _replaced(declared=declared(rule_generation=f"sha256:{OTHER}")),
    ),
    "no rules": (
        "the intent names compiled rules",
        _replaced(declared=declared(rule_generation=None)),
    ),
    "an unknown effect": (
        "an effect that this judge does not know",
        _replaced(
            declared=declared(effect="valve"),
            decision=decision(subject=f"sha256:{digest(intent(effect='valve'))}"),
            opened=opened(intent_sha256=digest(intent(effect="valve"))),
        ),
    ),
    "no target": (
        "the intent names no target",
        _replaced(
            declared=declared(effect_target="x"),
            decision=decision(subject=f"sha256:{digest(intent(effect_target='x'))}"),
            opened=opened(intent_sha256=digest(intent(effect_target="x"))),
        ),
    ),
    "an observation without evidence": (
        "the row 5 has no object evidence",
        _replaced(
            observed=_about(
                "operation_verified",
                "Q/checker",
                effect="observed",
                result="verified",
                schema="synapse.result-verification.v2",
            )
        ),
    ),
    "an intent without a canonical form": (
        "no canonical form",
        _replaced(declared=declared(deadline=2**53)),
    ),
}


@pytest.mark.parametrize(("message", "rows"), WITHOUT.values(), ids=WITHOUT)
def test_missing_or_contradictory_rows_give_no_judgement(message: str, rows: list[Row]) -> None:
    """There is no statement, not even a refusal, about evidence that is not there."""
    with pytest.raises(NoJudgementError, match=message):
        _judge(rows)


@pytest.mark.parametrize(
    "scope", ["", "T1", f"attempt:{OPERATION}", f"attempt:op-2:{ATTEMPT}", ATTEMPT]
)
def test_a_bundle_for_something_else_gives_no_judgement(scope: str) -> None:
    """The rows would do, but the exporter made the bundle for another purpose."""
    with pytest.raises(NoJudgementError, match="was exported for another attempt"):
        _judge(journal(), scope)
